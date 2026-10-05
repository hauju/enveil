//! HTTP client for the enveil token API.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

pub struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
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

#[derive(Debug, Deserialize)]
struct ApiError {
    error: String,
}

impl Client {
    pub fn new(base: &str, token: String) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .user_agent(concat!("enveil-cli/", env!("CARGO_PKG_VERSION")))
                // Without these, a server that drops packets hangs every
                // command, including a `run` that someone is waiting on.
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(60))
                .build()?,
            base: base.trim_end_matches('/').to_string(),
            token,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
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
            .http
            .get(self.url("/api/v1/projects"))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
        Ok(Self::check(response, "listing projects")
            .await?
            .json()
            .await?)
    }

    /// Create a project; the server picks the slug, which it returns.
    pub async fn create_project(&self, name: &str) -> Result<Project> {
        let response = self
            .http
            .post(self.url("/api/v1/projects"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "name": name }))
            .send()
            .await
            .context("contacting the server")?;
        Ok(Self::check(response, &format!("creating project {name}"))
            .await?
            .json()
            .await?)
    }

    pub async fn environments(&self, project: &str) -> Result<Vec<Environment>> {
        let response = self
            .http
            .get(self.url(&format!("/api/v1/projects/{project}/environments")))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
        Ok(Self::check(response, "listing environments")
            .await?
            .json()
            .await?)
    }

    pub async fn secrets(&self, project: &str, environment: &str) -> Result<Vec<Secret>> {
        let response = self
            .http
            .get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets"
            )))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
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
            .http
            .get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/export"
            )))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
        let text = Self::check(response, "exporting the environment")
            .await?
            .text()
            .await?;
        crate::dotenv::parse(&text)
    }

    /// Metadata only: this endpoint never returns plaintext values.
    pub async fn proxy_secrets(&self, project: &str, environment: &str) -> Result<Vec<Secret>> {
        let response = self
            .http
            .get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/proxy"
            )))
            .bearer_auth(&self.token)
            .send()
            .await?;
        Ok(Self::check(response, "reading proxy metadata")
            .await?
            .json()
            .await?)
    }

    pub fn remote_proxy(
        &self,
        project: &str,
        environment: &str,
    ) -> Result<enveil_proxy::relay::Remote> {
        Ok(enveil_proxy::relay::Remote::new(
            &self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/proxy"
            )),
            self.token.clone(),
        )?)
    }

    /// Replace the hosts a secret may be sent to through the proxy, in every
    /// environment of the project.
    pub async fn set_proxy_hosts(&self, project: &str, key: &str, hosts: &[String]) -> Result<()> {
        let response = self
            .http
            .put(self.url(&format!(
                "/api/v1/projects/{project}/secrets/{key}/proxy-hosts"
            )))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "hosts": hosts }))
            .send()
            .await
            .context("contacting the server")?;
        Self::check(response, &format!("setting the proxy hosts of {key}")).await?;
        Ok(())
    }

    pub async fn get(&self, project: &str, environment: &str, key: &str) -> Result<String> {
        let response = self
            .http
            .get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            )))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
        let value: SecretValue = Self::check(response, &format!("reading {key}"))
            .await?
            .json()
            .await?;
        Ok(value.value)
    }

    pub async fn set(
        &self,
        project: &str,
        environment: &str,
        key: &str,
        value: &str,
    ) -> Result<()> {
        let response = self
            .http
            .put(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            )))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "value": value }))
            .send()
            .await
            .context("contacting the server")?;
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
            .http
            .get(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/versions"
            )))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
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
            .http
            .post(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/rollback"
            )))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "version": version }))
            .send()
            .await
            .context("contacting the server")?;
        let restored: Restored = Self::check(response, &format!("rolling back {key}"))
            .await?
            .json()
            .await?;
        Ok(restored.version)
    }

    pub async fn delete(&self, project: &str, environment: &str, key: &str) -> Result<()> {
        let response = self
            .http
            .delete(self.url(&format!(
                "/api/v1/projects/{project}/environments/{environment}/secrets/{key}"
            )))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("contacting the server")?;
        Self::check(response, &format!("deleting {key}")).await?;
        Ok(())
    }
}
