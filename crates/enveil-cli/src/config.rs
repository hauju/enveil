//! Project configuration: `.enveil.toml`, plus the token.
//!
//! The file is committed; it names a project and a default environment, which
//! are not secrets. The token comes from `ENVEIL_TOKEN` or the keychain and is
//! never written to the file — a credential in a repository is the problem this tool exists to
//! solve.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::login::Credential;

pub const FILE_NAME: &str = ".enveil.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    /// Base URL of the enveil deployment.
    pub server: String,
    /// Project slug.
    pub project: String,
    /// Environment used when `--environment` is not given.
    pub environment: String,
    /// Organization slug a CI run exchanges its OIDC token into.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

impl ProjectConfig {
    /// Find `.enveil.toml` in the current directory or any ancestor.
    ///
    /// Walking up matters for monorepos and for running a command from a
    /// subdirectory, which is where people actually are.
    pub fn find(start: &Path) -> Result<Option<(ProjectConfig, PathBuf)>> {
        for dir in start.ancestors() {
            let candidate = dir.join(FILE_NAME);
            if candidate.is_file() {
                let text = std::fs::read_to_string(&candidate)
                    .with_context(|| format!("reading {}", candidate.display()))?;
                let config: ProjectConfig = toml::from_str(&text)
                    .with_context(|| format!("parsing {}", candidate.display()))?;
                return Ok(Some((config, candidate)));
            }
        }
        Ok(None)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// What a project command runs against.
#[derive(Debug, PartialEq)]
pub struct Resolved {
    pub server: String,
    pub project: String,
    pub environment: String,
    /// The file's `org`, when the file applies.
    pub org: Option<String>,
}

/// The file found here, unless `-p` names another project: that file belongs
/// to a different repository, and none of it applies to this command.
pub fn applicable<'a>(
    project: Option<&str>,
    config: Option<&'a ProjectConfig>,
) -> Option<&'a ProjectConfig> {
    config.filter(|c| project.is_none_or(|project| project == c.project))
}

/// The server: `--server`, then `.enveil.toml`, then `ENVEIL_SERVER`. A
/// project's own file wins over the environment so a project pinned to another
/// deployment stays pointed at it.
pub fn server(
    flag: Option<String>,
    config: Option<&ProjectConfig>,
    env: Option<String>,
) -> Result<String> {
    flag.or_else(|| config.map(|c| c.server.clone()))
        .or(env)
        .context("pass --server, set ENVEIL_SERVER, or run this inside a project with .enveil.toml")
}

/// Resolve a project command's target: the command line, then `.enveil.toml`.
///
/// The file is optional, so a command launched from an unrelated directory,
/// such as an MCP server, can name its project with `-p`. A file for the same
/// project still fills in whatever the command line left out; a file for
/// another project is ignored, so its environment, server and org do not leak
/// into this one.
pub fn resolve(
    server_flag: Option<String>,
    project: Option<String>,
    environment: Option<String>,
    config: Option<&ProjectConfig>,
    env_server: Option<String>,
) -> Result<Resolved> {
    let config = applicable(project.as_deref(), config);
    let Some(project) = project.or_else(|| config.map(|c| c.project.clone())) else {
        bail!(
            "No {FILE_NAME} found here or in any parent directory. Pass `-p <project>` or run \
             `enveil init` first."
        );
    };
    Ok(Resolved {
        server: server(server_flag, config, env_server)?,
        project,
        environment: environment
            .or_else(|| config.map(|c| c.environment.clone()))
            .unwrap_or_else(|| "dev".to_string()),
        org: config.and_then(|c| c.org.clone()),
    })
}

/// Resolve the API token.
///
/// `ENVEIL_TOKEN` wins when it is set, so an agent or script given a machine
/// identity uses that rather than the person's login. Next is the token
/// `enveil login` stored in the keychain. Otherwise, inside a CI run that can mint
/// an OIDC token, one is fetched and exchanged for a short-lived identity —
/// which is the point: a workflow then needs no stored credential at all, and
/// the thing this tool manages stops having to be managed by hand in someone
/// else's secret store. Only the keychain login can renew itself.
///
/// `file_org` is the `org` of the `.enveil.toml` that applies, if any.
pub async fn token(server: &str, file_org: Option<&str>) -> Result<Credential> {
    if let Ok(token) = std::env::var("ENVEIL_TOKEN")
        && !token.trim().is_empty()
    {
        return Ok(Credential::bare(token.trim().to_string()));
    }

    if let Some(credential) = crate::login::stored_token(server)? {
        return Ok(credential);
    }

    if let Some(federated) = github_actions_token(server, file_org).await? {
        return Ok(Credential::bare(federated));
    }

    Err(crate::login::LoginNeeded(
        "No credential. Run `enveil login`, set ENVEIL_TOKEN to a machine identity, or run \
         inside a workflow with `permissions: id-token: write` and register a trust policy for it."
            .to_string(),
    )
    .into())
}

/// Audience to request, and to present. Must match the trust policy.
fn audience(server: &str) -> String {
    std::env::var("ENVEIL_AUDIENCE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| server.trim_end_matches('/').to_string())
}

/// Organization to exchange into: `ENVEIL_ORG`, then `org` in the
/// `.enveil.toml` that applies, which a `-p` naming another project rules out.
fn org(file_org: Option<&str>) -> Option<String> {
    std::env::var("ENVEIL_ORG")
        .ok()
        .or_else(|| file_org.map(str::to_string))
        .map(|org| org.trim().to_string())
        .filter(|org| !org.is_empty())
}

/// Mint a GitHub Actions OIDC token and exchange it, when running there.
///
/// Returns `Ok(None)` outside Actions, or when the workflow did not grant
/// `id-token: write` — neither is an error, it just means there is no
/// federated credential to be had and the caller should say so plainly.
async fn github_actions_token(server: &str, file_org: Option<&str>) -> Result<Option<String>> {
    let (Ok(url), Ok(request_token)) = (
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL"),
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    ) else {
        return Ok(None);
    };

    #[derive(serde::Deserialize)]
    struct IdToken {
        value: String,
    }
    #[derive(serde::Deserialize)]
    struct Exchanged {
        token: String,
    }

    let Some(org) = org(file_org) else {
        bail!(
            "Set ENVEIL_ORG, or `org` in {FILE_NAME}, to the organization whose trust policy \
             this workflow should use."
        );
    };
    let audience = audience(server);
    let http = reqwest::Client::new();

    let id_token: IdToken = http
        .get(format!("{url}&audience={}", urlencode(&audience)))
        .bearer_auth(&request_token)
        .send()
        .await
        .context("requesting an OIDC token from GitHub Actions")?
        .error_for_status()
        .context("GitHub Actions refused to mint an OIDC token")?
        .json()
        .await
        .context("GitHub Actions returned an unexpected OIDC response")?;

    let response = http
        .post(format!(
            "{}/api/v1/oidc/token",
            server.trim_end_matches('/')
        ))
        .json(&serde_json::json!({ "token": id_token.value, "org": org }))
        .send()
        .await
        .context("exchanging the OIDC token")?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!(
            "The server would not exchange this workflow's OIDC token ({status}): {body}\n\
             Check that {org} has a trust policy for this repository and that its audience is \
             {audience}."
        );
    }

    let exchanged: Exchanged = response
        .json()
        .await
        .context("the exchange returned an unexpected response")?;
    Ok(Some(exchanged.token))
}

/// Percent-encode the few characters an audience URL can contain.
fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audiences_survive_being_put_in_a_query_string() {
        assert_eq!(
            urlencode("https://enveil.example/"),
            "https%3A%2F%2Fenveil.example%2F"
        );
        assert_eq!(urlencode("plain-value_1.0~"), "plain-value_1.0~");
    }

    fn file() -> ProjectConfig {
        ProjectConfig {
            server: "https://file.example".into(),
            project: "from-file".into(),
            environment: "staging".into(),
            org: Some("file-org".into()),
        }
    }

    fn flag(value: &str) -> Option<String> {
        Some(value.to_string())
    }

    #[test]
    fn the_command_line_beats_the_file() {
        let resolved = resolve(
            flag("https://flag.example"),
            flag("from-file"),
            flag("prod"),
            Some(&file()),
            flag("https://env.example"),
        )
        .unwrap();
        assert_eq!(
            resolved,
            Resolved {
                server: "https://flag.example".into(),
                project: "from-file".into(),
                environment: "prod".into(),
                org: Some("file-org".into()),
            }
        );
    }

    #[test]
    fn the_file_fills_in_what_the_command_line_left_out() {
        for project in [None, flag("from-file")] {
            let resolved = resolve(
                None,
                project,
                None,
                Some(&file()),
                flag("https://env.example"),
            )
            .unwrap();
            assert_eq!(resolved.server, "https://file.example");
            assert_eq!(resolved.project, "from-file");
            assert_eq!(resolved.environment, "staging");
            assert_eq!(resolved.org.as_deref(), Some("file-org"));
        }
    }

    #[test]
    fn a_file_for_another_project_is_ignored() {
        let resolved = resolve(
            None,
            flag("accounts"),
            None,
            Some(&file()),
            flag("https://env.example"),
        )
        .unwrap();
        assert_eq!(
            resolved,
            Resolved {
                server: "https://env.example".into(),
                project: "accounts".into(),
                environment: "dev".into(),
                org: None,
            }
        );

        let error = resolve(None, flag("accounts"), None, Some(&file()), None).unwrap_err();
        assert!(error.to_string().contains("--server"), "{error}");
    }

    #[test]
    fn without_a_file_the_server_comes_from_the_environment() {
        let resolved = resolve(None, flag("p"), None, None, flag("https://env.example")).unwrap();
        assert_eq!(resolved.server, "https://env.example");
        assert_eq!(resolved.environment, "dev");
    }

    #[test]
    fn a_missing_project_or_server_says_how_to_supply_it() {
        let error = resolve(None, None, None, None, flag("https://env.example")).unwrap_err();
        assert!(error.to_string().contains("-p <project>"), "{error}");
        let error = resolve(None, flag("p"), None, None, None).unwrap_err();
        assert!(error.to_string().contains("--server"), "{error}");
        assert!(error.to_string().contains("ENVEIL_SERVER"), "{error}");
        assert!(error.to_string().contains(".enveil.toml"), "{error}");
    }
}
