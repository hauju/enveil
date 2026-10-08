//! HTTP client for the enveil token API.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::Deserialize;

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

#[derive(Debug, Deserialize)]
pub struct Project {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct Environment {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct Secret {
    pub key: String,
    pub note: Option<String>,
    /// Absent from servers that predate the proxy.
    #[serde(default)]
    pub proxy_hosts: Vec<String>,
    /// Absent from servers that predate expiry.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct SecretValue {
    value: String,
}

#[derive(Debug, Deserialize)]
pub struct Version {
    pub version: i32,
    pub created_at: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub is_current: bool,
}

/// The token exists only in this response.
#[derive(Deserialize)]
pub struct NewIdentity {
    pub token: String,
    pub id: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiError {
    error: String,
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
        Ok(self.credential().access)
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
        let message = serde_json::from_str::<ApiError>(&body)
            .map(|e| e.error)
            .unwrap_or(body);
        if message.trim().is_empty() {
            bail!("{context}: {status}");
        }
        bail!("{context}: {message}");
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
    pub async fn proxy_secrets(&self, project: &str, environment: &str) -> Result<Vec<Secret>> {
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
        Ok(enveil_proxy::relay::Remote::new(
            &self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/proxy"
            )),
            source,
        )?)
    }

    /// Replace the hosts a secret may be sent to through the proxy, in every
    /// environment of the project.
    pub async fn set_proxy_hosts(&self, project: &str, key: &str, hosts: &[String]) -> Result<()> {
        let response = self
            .send(
                self.http
                    .put(self.url(&format!(
                        "/api/v1/projects/{project}/secrets/{key}/proxy-hosts"
                    )))
                    .json(&serde_json::json!({ "hosts": hosts })),
            )
            .await?;
        Self::check(response, &format!("setting the proxy hosts of {key}")).await?;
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
    ) -> Result<()> {
        let mut body = serde_json::json!({ "value": value });
        if let Some(expires_at) = expires_at {
            body["expires_at"] = serde_json::json!(expires_at.map(|t| t.to_rfc3339()));
        }
        let response = self
            .send(
                self.http
                    .put(self.url(&format!(
                        "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
                    )))
                    .json(&body),
            )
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

    pub async fn delete(&self, project: &str, environment: &str, key: &str) -> Result<()> {
        let response = self
            .send(self.http.delete(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            ))))
            .await?;
        Self::check(response, &format!("deleting {key}")).await?;
        Ok(())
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
}
