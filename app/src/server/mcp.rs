//! MCP (Model Context Protocol) endpoint backed by `rmcp` over Streamable HTTP.
//!
//! `POST /mcp` is served by rmcp's [`StreamableHttpService`] (JSON-RPC in,
//! SSE/JSON out). Tools live on [`McpTools`] via the `#[tool_router]` / `#[tool]`
//! macros and pull the authenticated user from the request headers using the
//! shared [`api_auth::authenticate`] logic.
//!
//! Auth is two-layered: [`mcp_auth_challenge`] does a presence-only check at the
//! edge (no credential → `401` + `WWW-Authenticate` pointing at the
//! protected-resource metadata, which triggers the OAuth discovery flow); each
//! tool then performs the real API-key / JWT validation.

use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::handler::server::tool::{Extension, ToolRouter};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerInfo};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::models::AppError;
use crate::server::api_auth::{self, Caller};
use crate::server::security::{IpRateLimiter, ip_rate_limit};
use crate::server::state::AppState;
use enveil_core::identity::Capability;

/// The MCP server: holds app state and the generated tool router.
#[derive(Clone)]
pub struct McpTools {
    state: AppState,
    tool_router: ToolRouter<Self>,
}

impl McpTools {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    /// Resolve the caller from the request headers, or an MCP error.
    ///
    /// Either an `evl_` machine identity or a person's credential. For the
    /// latter, a token an OAuth client obtained is good for the scope it was
    /// granted and nothing else; `mcp` is the one this server is (see the
    /// metadata's `scopes_supported`). User-created keys and JWTs are unscoped.
    /// A machine identity carries no OAuth scope — its own scope list is what
    /// bounds it, and that is checked per call.
    async fn authenticate(&self, parts: &Parts) -> Result<Caller, McpError> {
        let caller = api_auth::authenticate_caller(&self.state, &parts.headers)
            .await
            .map_err(|_| {
                McpError::invalid_request(
                    "Missing or invalid credential. Provide 'Authorization: Bearer <token>' or 'X-API-Key: <token>'.",
                    None,
                )
            })?;
        if let Caller::User(auth) = &caller
            && !auth.allows("mcp")
        {
            return Err(McpError::invalid_request(
                "This credential was not granted the 'mcp' scope.",
                None,
            ));
        }
        Ok(caller)
    }
}

/// Projects and environments are addressed by slug, never by UUID: an agent has
/// the name a human used, not an id, and a slug is what appears in the CLI and
/// the dashboard too.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectInput {
    /// Project slug, e.g. "acme-api". Use list_projects to discover it.
    pub project: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EnvironmentInput {
    /// Project slug, e.g. "acme-api".
    pub project: String,
    /// Environment slug: "dev", "staging" or "prod" unless the project renamed them.
    pub environment: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSecretInput {
    /// Project slug, e.g. "acme-api".
    pub project: String,
    /// Environment slug, e.g. "prod".
    pub environment: String,
    /// Secret key, e.g. "DATABASE_URL".
    pub key: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RollbackInput {
    /// Project slug, e.g. "acme-api".
    pub project: String,
    /// Environment slug, e.g. "prod".
    pub environment: String,
    /// Secret key, e.g. "DATABASE_URL".
    pub key: String,
    /// The version to restore, from secret_history.
    pub version: i32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetSecretInput {
    /// Project slug, e.g. "acme-api".
    pub project: String,
    /// Environment slug, e.g. "dev".
    pub environment: String,
    /// Secret key. Must be a shell identifier: letters, digits and underscores,
    /// not starting with a digit.
    pub key: String,
    /// The secret value. Stored encrypted; it is never logged.
    pub value: String,
    /// Optional: replace the hosts `enveil run --proxy` may send this secret
    /// to, in every environment, e.g. ["api.stripe.com"]. An empty list stops
    /// proxying it. Needs write access to the whole project.
    pub proxy_hosts: Option<Vec<String>>,
}

#[tool_router]
impl McpTools {
    /// Return the authenticated user's account.
    #[tool(
        description = "Return the authenticated user's account: email, id, and how the request authenticated.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn whoami(
        &self,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        // Reporting the organization matters: an agent holding a key needs to
        // know which tenant it is acting in, and a wrong answer here is how a
        // user ends up surprised about where their data went.
        let org = crate::server::org::get(&self.state.db, caller.org())
            .await
            .map_err(|e| McpError::internal_error(format!("failed to read org: {e}"), None))?;

        let mut text = format!(
            "Authenticated as {}, acting in organization {} ({}).",
            caller.label(),
            org.name,
            org.id,
        );

        if let Caller::User(auth) = &caller {
            let via = auth.via_label();
            // A client-issued token names the client it was granted to, so a
            // user can tell which connector is asking.
            let on_behalf = match &auth.client_id {
                Some(client) => format!(" (client {client})"),
                None => String::new(),
            };
            text.push_str(&format!(
                "\nCredential: {via}{on_behalf}; organization role {}.",
                auth.org.role().label()
            ));
        }

        // A scoped identity should be able to discover its own limits without
        // probing for them one denied call at a time.
        if let Caller::Machine(auth) = &caller {
            let scopes = if auth.identity.scopes.is_empty() {
                "none".to_string()
            } else {
                auth.identity
                    .scopes
                    .iter()
                    .map(|scope| {
                        let environment = scope
                            .environment_id
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| "all environments".to_string());
                        format!(
                            "{:?} on {}/{}",
                            scope.capability, scope.project_id, environment
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            text.push_str(&format!("\nScopes: {scopes}."));
            if let Some(expiry) = auth.identity.expires_at {
                text.push_str(&format!("\nExpires: {}.", expiry.to_rfc3339()));
            }
        }

        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// List the projects the credential can reach.
    #[tool(
        description = "List the projects in the authenticated organization, with the slug to pass to the other tools.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_projects(
        &self,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let projects = crate::server::project::list(&self.state.db, caller.org())
            .await
            .map_err(to_mcp_error)?;
        let projects: Vec<_> = projects
            .into_iter()
            .filter(|p| caller.can_see_project(p.id))
            .collect();

        if projects.is_empty() {
            return Ok(CallToolResult::success(vec![ContentBlock::text(
                "No projects in this organization yet.".to_string(),
            )]));
        }

        let text = projects
            .iter()
            .map(|p| match &p.description {
                Some(description) => format!("{} — {} ({})", p.slug, p.name, description),
                None => format!("{} — {}", p.slug, p.name),
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// List a project's environments.
    #[tool(
        description = "List the environments of a project, by slug. Protected environments are marked: only admins can read or change their values there.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_environments(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<ProjectInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let project = self.resolve_project(&caller, &params.0.project).await?;
        let envs = crate::server::project::environments(&self.state.db, caller.org(), project.id)
            .await
            .map_err(to_mcp_error)?;

        let text = envs
            .iter()
            .map(|e| {
                if e.protected {
                    format!(
                        "{} — {} (protected: only admins can read or change values)",
                        e.slug, e.name
                    )
                } else {
                    format!("{} — {}", e.slug, e.name)
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// List secret keys without disclosing any value.
    #[tool(
        description = "List the secret keys in a project, which environments have a value, and any allowed proxy hosts. Returns key names only, never values. A secret with allowed hosts is used through `enveil run --proxy` and never disclosed to the child process.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_secrets(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<ProjectInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let project = self.resolve_project(&caller, &params.0.project).await?;
        let envs = crate::server::project::environments(&self.state.db, caller.org(), project.id)
            .await
            .map_err(to_mcp_error)?;
        let secrets = crate::server::secret::list(&self.state.db, caller.org(), project.id)
            .await
            .map_err(to_mcp_error)?;

        if secrets.is_empty() {
            return Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                "No secrets in project {}.",
                project.slug
            ))]));
        }

        let text = secrets
            .iter()
            .map(|s| {
                let set_in = envs
                    .iter()
                    .filter(|e| s.set_in.contains(&e.id))
                    .map(|e| e.slug.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let set_in = if set_in.is_empty() {
                    "not set".to_string()
                } else {
                    set_in
                };
                if s.proxy_hosts.is_empty() {
                    format!("{} [{}]", s.key, set_in)
                } else {
                    format!("{} [{}] → {}", s.key, set_in, s.proxy_hosts.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Read one secret value. Recorded in the audit trail.
    #[tool(
        description = "Read one secret value. This discloses a credential and is recorded in the audit trail with the caller's identity.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    pub async fn get_secret(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<GetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Read,
            )
            .await?;

        let value = crate::server::secret::get(
            &self.state.db,
            caller.org(),
            caller.principal(),
            project.id,
            environment.id,
            &params.0.key,
            &self.state.secrets.encryption_key,
            None,
        )
        .await
        .map_err(to_mcp_error)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(value)]))
    }

    /// Create or update one secret value.
    #[tool(
        description = "Create or replace a secret value in one environment. The previous value is archived, not discarded. Optionally set proxy_hosts: a secret with allowed hosts is used through `enveil run --proxy` and never disclosed to the child process.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    pub async fn set_secret(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<SetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Write,
            )
            .await?;
        // The hosts apply in every environment, so a grant on this one
        // environment is not enough to change them. Checked before the value
        // is written, so a refusal does not leave half the call applied.
        if params.0.proxy_hosts.is_some() {
            caller
                .require_project(project.id, Capability::Write)
                .map_err(|_| denied(&caller, "change proxy hosts of", &project.slug, "*"))?;
        }

        let version = crate::server::secret::set(
            &self.state.db,
            caller.org(),
            caller.principal(),
            project.id,
            environment.id,
            &params.0.key,
            &params.0.value,
            &self.state.secrets.encryption_key,
            None,
        )
        .await
        .map_err(to_mcp_error)?;

        let mut text = format!(
            "Wrote {} in {}/{} as version {}.",
            params.0.key, project.slug, environment.slug, version
        );
        if let Some(hosts) = &params.0.proxy_hosts {
            crate::server::secret::set_proxy_hosts(
                &self.state.db,
                caller.org(),
                caller.principal(),
                project.id,
                &params.0.key,
                hosts,
                None,
            )
            .await
            .map_err(to_mcp_error)?;
            text.push_str(&format!(" Proxy hosts: {}.", hosts.join(", ")));
        }

        // The value is deliberately not echoed back: a tool result is written
        // into a transcript, and this one would put the secret there.
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// A secret's history. Metadata only — no values.
    #[tool(
        description = "List a secret's version history in one environment: version number, when it changed and who changed it. Returns no values, so it discloses nothing.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn secret_history(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<GetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Read,
            )
            .await?;

        let versions = crate::server::secret::versions(
            &self.state.db,
            caller.org(),
            project.id,
            environment.id,
            &params.0.key,
        )
        .await
        .map_err(to_mcp_error)?;

        let text = versions
            .iter()
            .map(|v| {
                format!(
                    "v{} — {} by {} {}{}",
                    v.version,
                    v.created_at.to_rfc3339(),
                    v.created_by.kind_str(),
                    v.created_by.id(),
                    if v.is_current { " (current)" } else { "" }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Restore a previous version without disclosing it.
    #[tool(
        description = "Restore a previous version of a secret as the current value. Does not return the value — recovering from a bad rotation never requires being shown the credential. Use secret_history to find the version number.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn rollback_secret(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<RollbackInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Write,
            )
            .await?;

        let restored = crate::server::secret::rollback(
            &self.state.db,
            caller.org(),
            caller.principal(),
            project.id,
            environment.id,
            &params.0.key,
            params.0.version,
            None,
        )
        .await
        .map_err(to_mcp_error)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "Restored {} in {}/{} from v{} as v{}.",
            params.0.key, project.slug, environment.slug, params.0.version, restored
        ))]))
    }

    /// List recently deleted secrets in one environment. Metadata only — no values.
    #[tool(
        description = "List recently deleted secrets in one environment that can still be restored with undelete_secret. Returns key names and deletion timestamps only, never values.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_deleted_secrets(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<EnvironmentInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Read,
            )
            .await?;

        let deleted = crate::server::secret::deleted(
            &self.state.db,
            caller.org(),
            project.id,
            Some(environment.id),
        )
        .await
        .map_err(to_mcp_error)?;

        if deleted.is_empty() {
            return Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                "No recently deleted secrets in {}/{}.",
                project.slug, environment.slug
            ))]));
        }

        let text = deleted
            .iter()
            .map(|d| {
                format!(
                    "{} (v{}) — deleted {}, purges {}",
                    d.key,
                    d.version,
                    d.deleted_at.to_rfc3339(),
                    d.purge_at.to_rfc3339()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Restore a recently deleted secret without disclosing it.
    #[tool(
        description = "Restore a recently deleted secret in one environment. Does not return the value — undoing an accidental deletion never requires seeing the credential.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    pub async fn undelete_secret(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<GetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Write,
            )
            .await?;

        let version = crate::server::secret::undelete(
            &self.state.db,
            caller.org(),
            caller.principal(),
            project.id,
            environment.id,
            &params.0.key,
            None,
        )
        .await
        .map_err(to_mcp_error)?;

        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "Restored {} in {}/{} (v{}).",
            params.0.key, project.slug, environment.slug, version
        ))]))
    }

    /// Export a whole environment as .env text. Recorded in the audit trail.
    #[tool(
        description = "Export every secret in one environment as .env text. This discloses every credential in that environment and is recorded as a single export event.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    pub async fn export_environment(
        &self,
        Extension(parts): Extension<Parts>,
        params: Parameters<EnvironmentInput>,
    ) -> Result<CallToolResult, McpError> {
        let caller = self.authenticate(&parts).await?;
        let (project, environment) = self
            .resolve_environment(
                &caller,
                &params.0.project,
                &params.0.environment,
                Capability::Read,
            )
            .await?;

        let values = crate::server::secret::export(
            &self.state.db,
            caller.org(),
            caller.principal(),
            project.id,
            environment.id,
            &self.state.secrets.encryption_key,
            None,
        )
        .await
        .map_err(to_mcp_error)?;

        let text = values
            .iter()
            .map(|(key, value)| format!("{key}={}", dotenv_quote(value)))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }
}

/// Refusal text for a scope the caller does not hold.
///
/// Names the capability and the environment rather than saying "forbidden", so
/// an agent reports something its operator can act on — the fix is a scope on
/// the identity, and the message says which one.
fn denied(caller: &Caller, capability: &str, project: &str, environment: &str) -> McpError {
    McpError::invalid_request(
        format!(
            "This credential may not {capability} {project}/{environment}. \
             The {} holds no matching scope; an organization admin can grant one.",
            match caller {
                Caller::Machine(_) => "machine identity",
                Caller::User(_) => "credential",
            }
        ),
        None,
    )
}

/// Map a store error onto the MCP error the client should see.
///
/// `NotFound` stays `invalid_request` rather than becoming an internal error:
/// asking for a project in another tenant and asking for one that does not
/// exist must look the same from outside.
fn to_mcp_error(error: AppError) -> McpError {
    let details = Some(error.details());
    match error {
        AppError::NotFound => McpError::invalid_request("Not found.", details),
        AppError::Validation(message) => McpError::invalid_params(message, details),
        AppError::Unauthorized => {
            McpError::invalid_request("This credential may not perform that action.", details)
        }
        AppError::Conflict(_)
        | AppError::Forbidden(_)
        | AppError::LimitExceeded(_)
        | AppError::ReadBudgetExceeded(_)
        | AppError::VerificationRequired
        | AppError::ApprovalPending { .. } => McpError::invalid_request(error.to_string(), details),
        AppError::Internal(_) => McpError::internal_error("Internal error.", details),
    }
}

/// Quote a value for `.env` output when it would not survive unquoted.
fn dotenv_quote(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '$' | '`' | '\\'));
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

impl McpTools {
    /// Resolve a project slug the caller may see.
    async fn resolve_project(
        &self,
        caller: &Caller,
        slug: &str,
    ) -> Result<enveil_core::project::Project, McpError> {
        crate::server::access::project_by_slug(&self.state.db, caller, slug)
            .await
            .map_err(|e| match e {
                AppError::NotFound => McpError::invalid_request(
                    format!("No project with slug '{slug}'. Use list_projects to see them."),
                    None,
                ),
                other => to_mcp_error(other),
            })
    }

    /// Resolve a project and environment, confirming the caller holds
    /// `capability` there.
    async fn resolve_environment(
        &self,
        caller: &Caller,
        project_slug: &str,
        environment_slug: &str,
        capability: Capability,
    ) -> Result<
        (
            enveil_core::project::Project,
            enveil_core::project::Environment,
        ),
        McpError,
    > {
        // Resolve the project first so a missing one is reported as a missing
        // project rather than as a missing environment.
        self.resolve_project(caller, project_slug).await?;
        crate::server::access::environment_for(
            &self.state.db,
            caller,
            project_slug,
            environment_slug,
            capability,
        )
        .await
        .map_err(|e| match e {
            AppError::NotFound => McpError::invalid_request(
                format!(
                    "Project '{project_slug}' has no environment '{environment_slug}'. Use list_environments to see them."
                ),
                None,
            ),
            AppError::Unauthorized => denied(
                caller,
                match capability {
                    Capability::Proxy => "proxy",
                    Capability::Read => "read",
                    Capability::Write => "write",
                },
                project_slug,
                environment_slug,
            ),
            other => to_mcp_error(other),
        })
    }
}

/// `#[tool_handler]` generates `list_tools` and `get_tool`; `call_tool` below
/// translates budget and conflict refusals into visible tool results. The
/// explicit `router = self.tool_router` matters: the attribute otherwise defaults
/// to `Self::tool_router()`, which rebuilds the router — re-deriving every tool's
/// JSON schema — on every `tools/list` and `tools/call`. Pointing it at the field
/// reuses the one built in [`McpTools::new`].
///
/// The remaining trait methods — notably `initialize` — keep their defaults, which
/// negotiate the protocol version against what the client asked for and record the
/// peer info. That negotiation matters under the `2026-07-28` spec: per SEP-2567
/// the version decides whether a request is served statelessly, so pinning it to
/// the server's own default (as a hand-written `initialize` would) breaks older
/// clients.
#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpTools {
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        let call = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        match self.tool_router.call(call).await {
            // These are tool execution refusals, not malformed MCP requests.
            // Put the reason in content as well as structuredContent so clients
            // show it to the agent instead of hiding a JSON-RPC error.
            Err(error)
                if matches!(
                    error.data.as_ref().and_then(|d| d["reason"].as_str()),
                    Some("read_budget_exceeded" | "rate_limit_exceeded" | "conflict")
                ) =>
            {
                Ok(CallToolResult::structured_error(serde_json::json!({
                    "error": error.message,
                    "reason": error.data.as_ref().unwrap()["reason"],
                    "retryable": error.data.as_ref().unwrap()["retryable"],
                }))
                .into())
            }
            result => result,
        }
    }

    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("enveil", env!("CARGO_PKG_VERSION")).with_title("enveil MCP"),
            )
            .with_instructions(
                "enveil stores secrets per project and environment. Authenticate with an \
                 API key via 'Authorization: Bearer <token>' or 'X-API-Key: <token>'.\n\n\
                 Start with list_projects to get a project slug, then list_environments and \
                 list_secrets — neither discloses a value. get_secret and export_environment \
                 return credentials and are recorded in the audit trail against the calling \
                 identity, so read only what the task needs. set_secret archives the value it \
                 replaces rather than discarding it.\n\n\
                 A secret's past values are still credentials: secret_history is \
                 free to call, but rollback_secret restores one without ever \
                 returning it, which is the safer way to undo a bad rotation.\n\n\
                 A tool error includes a stable reason and retryable flag. For \
                 read_budget_exceeded or rate_limit_exceeded, wait for the budget \
                 window to reset; do not retry in a loop. Conflicts require changed input.\n\n\
                 Tools: whoami, list_projects, list_environments, list_secrets, \
                 list_deleted_secrets, get_secret, set_secret, export_environment, \
                 secret_history, rollback_secret, undelete_secret.",
            )
    }
}

/// Presence-only OAuth challenge for `/mcp` (RFC 9728).
///
/// Any `Bearer`/`X-API-Key` credential passes through here; the actual validation
/// happens inside each tool. With no credential we return `401` plus a
/// `WWW-Authenticate` header pointing at the protected-resource metadata, which
/// is what makes an MCP client (e.g. Claude) start its OAuth discovery flow.
pub async fn mcp_auth_challenge(
    axum::Extension(state): axum::Extension<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let has_bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|t| !t.trim().is_empty());
    let has_x_api_key = headers
        .get("x-api-key")
        .is_some_and(|v| v.to_str().is_ok_and(|s| !s.trim().is_empty()));

    if has_bearer || has_x_api_key {
        return next.run(request).await;
    }

    let metadata_url = format!(
        "{}/.well-known/oauth-protected-resource",
        state.config.base_url.trim_end_matches('/')
    );
    let challenge = format!("Bearer resource_metadata=\"{metadata_url}\"");
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
    )
        .into_response()
}

/// Hosts accepted in the `Host` header of `/mcp` requests.
///
/// rmcp validates `Host` to block DNS rebinding, and its default allowlist is
/// loopback-only — which would reject every request to a deployed instance. The
/// deployment's own hostname comes from `BASE_URL`; loopback stays on the list so
/// local development and container health checks keep working.
///
/// Entries are bare hostnames, without a port, because rmcp treats a portless
/// entry as "any port": the public URL and the port the process actually listens
/// on differ behind a reverse proxy.
fn allowed_hosts(base_url: &str) -> Vec<String> {
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(host) = url::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        && !hosts.contains(&host)
    {
        hosts.push(host);
    }
    hosts
}

/// Build the `/mcp` router: rmcp Streamable-HTTP service + auth challenge + rate
/// limit.
///
/// The service factory builds a fresh [`McpTools`] per session — and, for clients
/// negotiating `2026-07-28`, per request, since SEP-2567 drops sessions from that
/// version. Keep the factory cheap for that reason: it clones [`AppState`]
/// (pool handles behind `Arc`) and builds the tool router, nothing more.
pub fn mcp_router(state: AppState, trust_proxy_headers: bool) -> Router {
    let limiter =
        IpRateLimiter::shared_per_minute(state.db.pool.clone(), "mcp", 120, trust_proxy_headers);
    let session_manager = Arc::new(LocalSessionManager::default());
    let server_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts(&state.config.base_url));

    let service = StreamableHttpService::new(
        move || Ok(McpTools::new(state.clone())),
        session_manager,
        server_config,
    );

    Router::new()
        .route_service("/mcp", service)
        .layer(axum::middleware::from_fn(mcp_auth_challenge))
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(axum::Extension(limiter))
}

#[cfg(test)]
mod tests {
    use super::allowed_hosts;

    /// Clients decide what to auto-approve from these hints, so a disclosing
    /// tool must not claim to be read-only.
    #[test]
    fn tools_carry_annotations_and_echo_is_gone() {
        let tools = super::McpTools::tool_router().list_all();
        let annotations = |name: &str| {
            tools
                .iter()
                .find(|t| t.name == name)
                .and_then(|t| t.annotations.clone())
                .unwrap_or_else(|| panic!("{name} has no annotations"))
        };

        let history = annotations("secret_history");
        assert_eq!(history.read_only_hint, Some(true));
        assert_eq!(history.open_world_hint, Some(false));

        let get = annotations("get_secret");
        assert_eq!(get.read_only_hint, Some(false));
        assert_eq!(get.open_world_hint, Some(false));

        assert!(tools.iter().all(|t| t.name != "echo"));
    }

    #[test]
    fn business_refusals_are_actionable_and_not_server_faults() {
        use crate::models::AppError;
        use rmcp::model::ErrorCode;
        for (error, reason, retryable) in [
            (
                AppError::ReadBudgetExceeded("wait".into()),
                "read_budget_exceeded",
                true,
            ),
            (
                AppError::LimitExceeded("wait".into()),
                "rate_limit_exceeded",
                true,
            ),
            (AppError::Conflict("exists".into()), "conflict", false),
            (AppError::Forbidden("protected".into()), "forbidden", false),
            (
                AppError::VerificationRequired,
                "verification_required",
                false,
            ),
        ] {
            let mapped = super::to_mcp_error(error);
            assert_eq!(mapped.code, ErrorCode::INVALID_REQUEST);
            assert_eq!(
                mapped.data,
                Some(serde_json::json!({"reason": reason, "retryable": retryable}))
            );
        }
        let internal = super::to_mcp_error(AppError::Internal("private detail".into()));
        assert_eq!(internal.code, ErrorCode::INTERNAL_ERROR);
        assert!(!internal.message.contains("private detail"));
    }

    #[test]
    fn deployment_host_is_derived_from_base_url() {
        let hosts = allowed_hosts("https://app.example.com");
        assert!(hosts.contains(&"app.example.com".to_string()));
    }

    #[test]
    fn port_is_stripped_so_any_port_matches() {
        // rmcp treats a portless entry as "any port"; keeping the port would
        // reject requests whose Host carries the proxy's port instead.
        let hosts = allowed_hosts("https://app.example.com:8443");
        assert!(hosts.contains(&"app.example.com".to_string()));
        assert!(!hosts.iter().any(|h| h.contains(':') && h != "::1"));
    }

    #[test]
    fn loopback_is_always_allowed() {
        let hosts = allowed_hosts("https://app.example.com");
        for expected in ["localhost", "127.0.0.1", "::1"] {
            assert!(hosts.contains(&expected.to_string()), "missing {expected}");
        }
    }

    #[test]
    fn local_base_url_does_not_duplicate_loopback() {
        let hosts = allowed_hosts("http://localhost:8080");
        assert_eq!(hosts.iter().filter(|h| *h == "localhost").count(), 1);
    }

    #[test]
    fn unparseable_base_url_still_leaves_loopback() {
        let hosts = allowed_hosts("not a url");
        assert_eq!(hosts, vec!["localhost", "127.0.0.1", "::1"]);
    }
}
