//! HTTP client for the enveil token API.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use enveil_core::identity::Capability;
use serde::{Deserialize, Serialize};

use crate::login::{self, Credential};

/// Clones share the credential, so a renewal by one is seen by all.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    /// Replaced when a keychain login renews itself mid-command.
    credential: Arc<Mutex<Credential>>,
    /// When an early renewal last failed, so the next requests do not retry it.
    early_renewal_failed: Arc<Mutex<Option<std::time::Instant>>>,
}

/// After an early renewal fails, wait this long before trying again. Every
/// request would otherwise retry it, and `/oauth` shares one rate limit per
/// address. A refused token still renews at once.
const RENEW_RETRY_SECONDS: u64 = 300;

/// Whether a refusal of `refused` calls for a renewal: only of a keychain
/// login, and only while it still holds that token. A machine identity or OIDC
/// token stays refused rather than turning into the person's login.
fn renews_after_refusal(held: &Credential, refused: Option<&str>) -> bool {
    held.refresh.is_some() && refused.is_some_and(|token| token == held.access)
}

// `Serialize` is what `--json` prints, so the field names are part of the
// CLI's interface. None of these types holds a value.

#[derive(Debug, Serialize, Deserialize)]
pub struct Project {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Environment {
    pub slug: String,
    pub name: String,
    /// Absent from servers that predate protected environments.
    #[serde(default)]
    pub protected: bool,
}

// Servers predating slots inject into any header, path or query.
fn legacy_slots() -> Vec<String> {
    enveil_core::proxy::LEGACY_SLOTS.map(String::from).into()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Secret {
    pub key: String,
    pub note: Option<String>,
    /// Absent from servers that predate the proxy.
    #[serde(default)]
    pub proxy_hosts: Vec<String>,
    /// Absent from servers that predate proxy approvals.
    #[serde(default)]
    pub proxy_approval: bool,
    #[serde(default = "legacy_slots")]
    pub proxy_slots: Vec<String>,
    /// Absent from servers that predate expiry.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Set when the key is a link here: `project/environment:KEY`, where its
    /// value is read from. Absent from servers that predate links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// Only the proxy manifest can be read with a proxy-only credential.
/// Older servers report hosts but omit the rules and approval requirement.
#[derive(Debug, Serialize, Deserialize)]
pub struct ProxySecret {
    pub key: String,
    pub proxy_hosts: Vec<String>,
    pub proxy_rules: Option<Vec<String>>,
    pub proxy_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_slots: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct SecretValue {
    value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Version {
    pub version: i32,
    pub created_at: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub is_current: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedSecret {
    pub key: String,
    pub version: i32,
    pub deleted_at: DateTime<Utc>,
    pub purge_at: DateTime<Utc>,
    pub actor_kind: Option<String>,
    pub actor_id: Option<String>,
}

/// The token exists only in this response.
#[derive(Deserialize)]
pub struct NewIdentity {
    pub token: String,
    pub id: String,
    pub expires_at: Option<String>,
}

/// `GET /api/v1/whoami`: who the credential is and what it may do.
#[derive(Debug, Serialize, Deserialize)]
pub struct Whoami {
    /// `user` or `machine`.
    pub kind: String,
    pub id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub via: String,
    pub oauth_client: Option<String>,
    pub role: Option<String>,
    pub org: Org,
    /// `None` for a person, whose reach is the organization role.
    pub scopes: Option<Vec<Scope>>,
    pub expires_at: Option<String>,
    pub read_limits: Option<ReadLimits>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Org {
    pub id: String,
    pub name: String,
    /// What `ENVEIL_ORG` takes. Absent from servers older than this field.
    #[serde(default)]
    pub slug: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Scope {
    pub project: String,
    /// `None` grants every environment of the project.
    pub environment: Option<String>,
    pub capability: Capability,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReadLimits {
    pub per_minute: i32,
    pub per_hour: i32,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    retryable: Option<bool>,
}

/// A request the server answered with an error. Typed, rather than a bare
/// message, so `main` can pick an exit code a script can branch on.
#[derive(Debug)]
pub struct ApiError {
    pub context: String,
    pub status: reqwest::StatusCode,
    /// The server's message, or its raw body when that was not JSON.
    pub message: String,
    /// `read_budget_exceeded`, `not_found`, … where the server sent one.
    pub reason: Option<String>,
    pub retryable: Option<bool>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.trim().is_empty() {
            write!(f, "{}: {}", self.context, self.status)
        } else {
            write!(f, "{}: {}", self.context, self.message)
        }
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// The process exit code for this failure; see the `--help` epilogue.
    pub fn exit_code(&self) -> i32 {
        let throttled = self.status == reqwest::StatusCode::TOO_MANY_REQUESTS
            || self.retryable == Some(true)
            || matches!(
                self.reason.as_deref(),
                Some("read_budget_exceeded" | "rate_limit_exceeded")
            );
        match self.status.as_u16() {
            _ if throttled => 4,
            401 | 403 => 3,
            404 => 5,
            _ => 1,
        }
    }
}

impl Client {
    pub fn new(base: &str, credential: Credential) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .user_agent(concat!("enveil-cli/", env!("CARGO_PKG_VERSION")))
                // Without these, a server that drops packets hangs every
                // command, including a `run` that someone is waiting on.
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(60))
                .build()?,
            base: base.trim_end_matches('/').to_string(),
            credential: Arc::new(Mutex::new(credential)),
            early_renewal_failed: Arc::new(Mutex::new(None)),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn credential(&self) -> Credential {
        self.credential.lock().expect("credential lock").clone()
    }

    async fn renew(&self) -> Result<()> {
        let renewed = login::renew(&self.http, &self.base, &self.credential()).await?;
        *self.credential.lock().expect("credential lock") = renewed;
        Ok(())
    }

    /// The access token to send. A keychain login renews first when it is
    /// about to expire, so a long-lived process never sees the 401, and when
    /// the server refused `refused` and no other request has replaced it since.
    ///
    /// Any other credential comes back as it is, refused or not, and the caller
    /// then fails with the server's 401.
    async fn fresh_access(&self, refused: Option<&str>) -> Result<String> {
        if renews_after_refusal(&self.credential(), refused) {
            self.renew().await?;
        } else if login::needs_refresh(&self.credential(), chrono::Utc::now())
            && self.early_renewal_due()
        {
            // Not fatal while the old token still works; a 401 renews again.
            if self.renew().await.is_err() {
                *self.early_renewal_failed.lock().expect("renewal lock") =
                    Some(std::time::Instant::now());
            }
        }
        Ok(self.credential().access.clone())
    }

    /// Whether an early renewal may be tried: not again within
    /// [`RENEW_RETRY_SECONDS`] of one that failed.
    fn early_renewal_due(&self) -> bool {
        self.early_renewal_failed
            .lock()
            .expect("renewal lock")
            .is_none_or(|failed| failed.elapsed().as_secs() >= RENEW_RETRY_SECONDS)
    }

    /// Send with a fresh access token, and if the server refuses it anyway,
    /// renew and retry once.
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let retry = request.try_clone();
        let access = self.fresh_access(None).await?;
        let response = request
            .bearer_auth(&access)
            .send()
            .await
            .context("contacting the server")?;
        if response.status() != reqwest::StatusCode::UNAUTHORIZED
            || self.credential().refresh.is_none()
        {
            return Ok(response);
        }
        let Some(retry) = retry else {
            return Ok(response);
        };
        let access = self.fresh_access(Some(&access)).await?;
        retry
            .bearer_auth(&access)
            .send()
            .await
            .context("contacting the server")
    }

    /// Turn a non-2xx response into the message the server sent.
    ///
    /// The server's text names the missing scope, which is the one thing that
    /// tells an operator what to change; replacing it with "request failed"
    /// would throw that away.
    async fn check(response: reqwest::Response, context: &str) -> Result<reqwest::Response> {
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        let (message, reason, retryable) = match serde_json::from_str::<ErrorBody>(&body) {
            Ok(e) => (e.error, e.reason, e.retryable),
            Err(_) => (body, None, None),
        };
        Err(ApiError {
            context: context.to_string(),
            status,
            message,
            reason,
            retryable,
        }
        .into())
    }

    pub async fn whoami(&self) -> Result<Whoami> {
        let response = self.send(self.http.get(self.url("/api/v1/whoami"))).await?;
        Ok(Self::check(response, "reading the credential")
            .await?
            .json()
            .await?)
    }

    pub async fn projects(&self) -> Result<Vec<Project>> {
        let response = self
            .send(self.http.get(self.url("/api/v1/projects")))
            .await?;
        Ok(Self::check(response, "listing projects")
            .await?
            .json()
            .await?)
    }

    /// Create a project; the server picks the slug, which it returns.
    pub async fn create_project(&self, name: &str) -> Result<Project> {
        let response = self
            .send(
                self.http
                    .post(self.url("/api/v1/projects"))
                    .json(&serde_json::json!({ "name": name })),
            )
            .await?;
        Ok(Self::check(response, &format!("creating project {name}"))
            .await?
            .json()
            .await?)
    }

    pub async fn environments(&self, project: &str) -> Result<Vec<Environment>> {
        let response = self
            .send(
                self.http
                    .get(self.url(&format!("/api/v1/projects/{project}/environments"))),
            )
            .await?;
        Ok(Self::check(response, "listing environments")
            .await?
            .json()
            .await?)
    }

    pub async fn secrets(&self, project: &str, environment: &str) -> Result<Vec<Secret>> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets"
            ))))
            .await?;
        Ok(Self::check(response, "listing secrets")
            .await?
            .json()
            .await?)
    }

    /// Every value in an environment, as a map.
    ///
    /// Uses the export endpoint, so the server records one export event rather
    /// than one read per key.
    pub async fn export(
        &self,
        project: &str,
        environment: &str,
    ) -> Result<BTreeMap<String, String>> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/export"
            ))))
            .await?;
        let text = Self::check(response, "exporting the environment")
            .await?
            .text()
            .await?;
        crate::dotenv::parse(&text)
    }

    /// Metadata only: this endpoint never returns plaintext values.
    pub async fn proxy_secrets(
        &self,
        project: &str,
        environment: &str,
    ) -> Result<Vec<ProxySecret>> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/proxy"
            ))))
            .await?;
        Ok(Self::check(response, "reading proxy metadata")
            .await?
            .json()
            .await?)
    }

    /// The relay asks this client for a token per request, so a child that
    /// outlives the access token keeps working on a renewed one.
    pub fn remote_proxy(
        &self,
        project: &str,
        environment: &str,
        allowed_keys: Option<Vec<String>>,
    ) -> Result<enveil_proxy::relay::Remote> {
        let client = self.clone();
        let source: enveil_proxy::relay::TokenSource = Arc::new(move |refused| {
            let client = client.clone();
            Box::pin(async move {
                client
                    .fresh_access(refused.as_deref())
                    .await
                    .map_err(std::io::Error::other)
            })
        });
        let remote = enveil_proxy::relay::Remote::new(
            &self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/proxy"
            )),
            source,
        )?;
        Ok(match allowed_keys {
            Some(keys) => remote.with_allowed_keys(keys),
            None => remote,
        })
    }

    /// Omitted settings keep their current values.
    pub async fn set_proxy_settings(
        &self,
        project: &str,
        key: &str,
        hosts: Option<&[String]>,
        slots: Option<&[String]>,
        approval: Option<bool>,
    ) -> Result<()> {
        // Keep single edits compatible with older servers. Never retry a
        // combined edit as two writes if the server lacks this endpoint.
        let (endpoint, body) = match (hosts, slots, approval) {
            (hosts, Some(slots), approval) => {
                let mut body = serde_json::json!({ "slots": slots });
                if let Some(hosts) = hosts {
                    body["hosts"] = serde_json::json!(hosts);
                }
                if let Some(required) = approval {
                    body["required"] = serde_json::json!(required);
                }
                ("proxy-slots", body)
            }
            (Some(hosts), None, Some(required)) => (
                "proxy-settings",
                serde_json::json!({ "hosts": hosts, "required": required }),
            ),
            (Some(hosts), None, None) => ("proxy-hosts", serde_json::json!({ "hosts": hosts })),
            (None, None, Some(required)) => (
                "proxy-approval",
                serde_json::json!({ "required": required }),
            ),
            (None, None, None) => return Ok(()),
        };
        let response = self
            .send(
                self.http
                    .put(self.url(&format!(
                        "/api/v1/projects/{project}/secrets/{key}/{endpoint}"
                    )))
                    .json(&body),
            )
            .await?;
        let response = match Self::check(response, &format!("updating proxy settings for {key}"))
            .await
        {
            // Only enveil's own answer names a reason. Without one the server
            // does not know the endpoint.
            Err(error)
                if slots.is_some()
                    && error.downcast_ref::<ApiError>().is_some_and(|e| {
                        matches!(e.status.as_u16(), 404 | 405) && e.reason.is_none()
                    }) =>
            {
                return Err(error.context(
                    "The server cannot save injection slots. Nothing was changed; upgrade the enveil server.",
                ));
            }
            other => other?,
        };
        if (slots.is_some() || hosts.is_some() && approval.is_some())
            && response.status() != reqwest::StatusCode::NO_CONTENT
        {
            anyhow::bail!(
                "Server did not confirm the proxy update for {key}. Check the server version."
            );
        }
        Ok(())
    }

    pub async fn get(&self, project: &str, environment: &str, key: &str) -> Result<String> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            ))))
            .await?;
        let value: SecretValue = Self::check(response, &format!("reading {key}"))
            .await?
            .json()
            .await?;
        Ok(value.value)
    }

    /// Write a value. `expires_at` of `None` leaves the secret's expiry alone,
    /// `Some(None)` clears it.
    pub async fn set(
        &self,
        project: &str,
        environment: &str,
        key: &str,
        value: &str,
        expires_at: Option<Option<DateTime<Utc>>>,
        proxy_hosts: Option<&[String]>,
    ) -> Result<()> {
        let mut path =
            format!("/api/v1/projects/{project}/environments/{environment}/secrets/{key}");
        let mut body = serde_json::json!({ "value": value });
        if let Some(hosts) = proxy_hosts {
            // A legacy server could ignore an extra field on the plain PUT.
            path.push_str("/with-proxy-hosts");
            body["proxy_hosts"] = serde_json::json!(hosts);
        }
        if let Some(expires_at) = expires_at {
            body["expires_at"] = serde_json::json!(expires_at.map(|t| t.to_rfc3339()));
        }
        let response = self
            .send(self.http.put(self.url(&path)).json(&body))
            .await?;
        Self::check(response, &format!("writing {key}")).await?;
        Ok(())
    }

    pub async fn versions(
        &self,
        project: &str,
        environment: &str,
        key: &str,
    ) -> Result<Vec<Version>> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/versions"
            ))))
            .await?;
        Ok(
            Self::check(response, &format!("reading the history of {key}"))
                .await?
                .json()
                .await?,
        )
    }

    pub async fn rollback(
        &self,
        project: &str,
        environment: &str,
        key: &str,
        version: i32,
    ) -> Result<i32> {
        #[derive(Deserialize)]
        struct Restored {
            version: i32,
        }
        let response = self
            .send(
                self.http
                    .post(self.url(&format!(
                        "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/rollback"
                    )))
                    .json(&serde_json::json!({ "version": version })),
            )
            .await?;
        let restored: Restored = Self::check(response, &format!("rolling back {key}"))
            .await?
            .json()
            .await?;
        Ok(restored.version)
    }

    /// Mint a machine identity; `scopes` are (project, environment) pairs, all
    /// granted `capability`.
    pub async fn create_identity(
        &self,
        name: &str,
        scopes: &[(String, Option<String>)],
        capability: &str,
        expires_at: Option<DateTime<Utc>>,
        budget: Option<(i32, i32)>,
    ) -> Result<NewIdentity> {
        let scopes: Vec<_> = scopes
            .iter()
            .map(|(project, environment)| {
                serde_json::json!({
                    "project": project,
                    "environment": environment,
                    "capability": capability,
                })
            })
            .collect();
        let mut body = serde_json::json!({ "name": name, "scopes": scopes });
        if let Some(at) = expires_at {
            body["expires_at"] = serde_json::json!(at.to_rfc3339());
        }
        if let Some((per_minute, per_hour)) = budget {
            body["read_budget"] =
                serde_json::json!({ "per_minute": per_minute, "per_hour": per_hour });
        }
        let response = self
            .send(self.http.post(self.url("/api/v1/identities")).json(&body))
            .await?;
        Ok(Self::check(response, &format!("creating identity {name}"))
            .await?
            .json()
            .await?)
    }

    pub async fn revoke_identity(&self, id: &str) -> Result<()> {
        let response = self
            .send(
                self.http
                    .delete(self.url(&format!("/api/v1/identities/{id}"))),
            )
            .await?;
        Self::check(response, &format!("revoking identity {id}")).await?;
        Ok(())
    }

    /// Make `key` a link to a value in `source_project`; the environment and
    /// key there default, on the server, to this environment and key.
    #[allow(clippy::too_many_arguments)]
    pub async fn link(
        &self,
        project: &str,
        environment: &str,
        key: &str,
        source_project: &str,
        source_environment: Option<&str>,
        source_key: Option<&str>,
        replace: bool,
    ) -> Result<()> {
        let response = self
            .send(
                self.http
                    .put(self.url(&format!(
                        "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/link"
                    )))
                    .json(&serde_json::json!({
                        "project": source_project,
                        "environment": source_environment,
                        "key": source_key,
                        "replace": replace,
                    })),
            )
            .await?;
        Self::check(response, &format!("linking {key}")).await?;
        Ok(())
    }

    /// Delete one secret in an environment. Returns the retention window in
    /// days when the server supports soft-delete, or `None` for older servers
    /// that delete permanently.
    pub async fn delete(&self, project: &str, environment: &str, key: &str) -> Result<Option<u32>> {
        let response = self
            .send(self.http.delete(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            ))))
            .await?;
        let response = Self::check(response, &format!("deleting {key}")).await?;
        let days = response
            .headers()
            .get("x-enveil-soft-delete-days")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u32>().ok());
        Ok(days)
    }

    pub async fn deleted(&self, project: &str, environment: &str) -> Result<Vec<DeletedSecret>> {
        let response = self
            .send(self.http.get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/deleted"
            ))))
            .await?;
        Ok(Self::check(response, "listing deleted secrets")
            .await?
            .json()
            .await?)
    }

    pub async fn undelete(&self, project: &str, environment: &str, key: &str) -> Result<i32> {
        #[derive(Deserialize)]
        struct Restored {
            version: i32,
        }
        let response = self
            .send(self.http.post(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/undelete"
            ))))
            .await?;
        let restored: Restored = Self::check(response, &format!("restoring {key}"))
            .await?
            .json()
            .await?;
        Ok(restored.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_machine_identity_is_not_renewed() {
        let agent = Credential::bare("evl_agent".to_string());
        assert!(!renews_after_refusal(&agent, Some("evl_agent")));
    }

    #[test]
    fn a_refused_login_renews_while_it_still_holds_that_token() {
        let login = Credential {
            access: "oat_new".to_string(),
            refresh: Some("refresh".to_string()),
            client_id: Some("client".to_string()),
            expires_at: None,
        };
        assert!(renews_after_refusal(&login, Some("oat_new")));
        // Another request already renewed it.
        assert!(!renews_after_refusal(&login, Some("oat_old")));
        assert!(!renews_after_refusal(&login, None));
    }

    fn api_error(status: u16, reason: Option<&str>) -> ApiError {
        ApiError {
            context: "listing secrets".to_string(),
            status: reqwest::StatusCode::from_u16(status).unwrap(),
            message: "refused".to_string(),
            reason: reason.map(str::to_string),
            retryable: None,
        }
    }

    #[test]
    fn server_errors_map_to_their_exit_codes() {
        assert_eq!(api_error(401, Some("unauthorized")).exit_code(), 3);
        assert_eq!(api_error(403, None).exit_code(), 3);
        assert_eq!(api_error(429, Some("read_budget_exceeded")).exit_code(), 4);
        assert_eq!(api_error(429, None).exit_code(), 4);
        // The reason decides even if a proxy in between rewrote the status.
        assert_eq!(api_error(503, Some("rate_limit_exceeded")).exit_code(), 4);
        assert_eq!(api_error(404, Some("not_found")).exit_code(), 5);
        assert_eq!(api_error(409, Some("conflict")).exit_code(), 1);
        assert_eq!(api_error(500, None).exit_code(), 1);
    }

    #[test]
    fn an_api_error_keeps_the_servers_message() {
        assert_eq!(api_error(403, None).to_string(), "listing secrets: refused");
        let mut empty = api_error(502, None);
        empty.message = String::new();
        assert_eq!(empty.to_string(), "listing secrets: 502 Bad Gateway");
    }

    #[test]
    fn old_servers_do_not_claim_auth_only() {
        let secret: Secret =
            serde_json::from_str(r#"{"key":"TOKEN","proxy_hosts":["example.test"]}"#).unwrap();
        assert_eq!(secret.proxy_slots, ["header:*", "path", "query"]);
    }

    #[test]
    fn json_output_has_stable_field_names() {
        let secret = Secret {
            key: "STRIPE_KEY".to_string(),
            note: None,
            proxy_hosts: vec!["api.stripe.com".to_string()],
            proxy_approval: true,
            proxy_slots: vec!["auth".into()],
            expires_at: Some("2027-01-01T00:00:00Z".parse().unwrap()),
            link: None,
        };
        assert_eq!(
            serde_json::to_value(&secret).unwrap(),
            serde_json::json!({
                "key": "STRIPE_KEY",
                "note": null,
                "proxy_hosts": ["api.stripe.com"],
                "proxy_approval": true,
                "proxy_slots": ["auth"],
                "expires_at": "2027-01-01T00:00:00Z"
            })
        );
        let version = Version {
            version: 3,
            created_at: "2026-10-01T12:00:00+00:00".to_string(),
            actor_kind: "user".to_string(),
            actor_id: "u1".to_string(),
            is_current: true,
        };
        assert_eq!(
            serde_json::to_value(&version).unwrap(),
            serde_json::json!({
                "version": 3,
                "created_at": "2026-10-01T12:00:00+00:00",
                "actor_kind": "user",
                "actor_id": "u1",
                "is_current": true
            })
        );
        let project = Project {
            slug: "acme".to_string(),
            name: "Acme".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&project).unwrap(),
            serde_json::json!({ "slug": "acme", "name": "Acme" })
        );
        let environment = Environment {
            slug: "prod".to_string(),
            name: "Production".to_string(),
            protected: true,
        };
        assert_eq!(
            serde_json::to_value(&environment).unwrap(),
            serde_json::json!({ "slug": "prod", "name": "Production", "protected": true })
        );
        let old: Environment =
            serde_json::from_value(serde_json::json!({ "slug": "dev", "name": "Development" }))
                .unwrap();
        assert!(!old.protected);
    }

    #[test]
    fn whoami_round_trips_the_servers_shape() {
        let body = serde_json::json!({
            "kind": "machine",
            "id": "i1",
            "email": null,
            "name": "ci",
            "via": "machine_identity",
            "oauth_client": null,
            "role": null,
            "org": { "id": "o1", "name": "Acme", "slug": "acme" },
            "scopes": [{ "project": "acme", "environment": null, "capability": "proxy" }],
            "expires_at": null,
            "read_limits": { "per_minute": 600, "per_hour": 5000 }
        });
        let whoami: Whoami = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            whoami.scopes.as_ref().unwrap()[0].capability,
            Capability::Proxy
        );
        assert_eq!(serde_json::to_value(&whoami).unwrap(), body);
    }
}
