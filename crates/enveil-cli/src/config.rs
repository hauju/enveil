//! Project configuration: `.enveil.toml`, plus the token.
//!
//! The file is committed; it names a project and a default environment, which
//! are not secrets. The token comes from the environment, an OIDC exchange or
//! the keychain (see [`token`]) and is never written to the file — a credential in a repository is the problem this tool exists to
//! solve.

use std::collections::BTreeMap;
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
        use std::io::Write;
        std::fs::File::create_new(path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// The deployment a command talks to.
#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    /// Without a trailing slash.
    pub url: String,
    /// Only the repository's file names it, not the person or the environment
    /// running the command. Such a server gets no credential that is not
    /// already bound to it: a cloned repository can name any server.
    pub file_only: bool,
}

impl Server {
    /// A server the caller named. https, or http on loopback: every request
    /// carries a credential.
    pub fn named(url: &str) -> Result<Self> {
        let url = url.trim();
        let parsed = reqwest::Url::parse(url)
            .with_context(|| format!("{url:?} is not a server URL; include https://"))?;
        let host = parsed.host_str().unwrap_or_default();
        let loopback = host == "localhost"
            || host.ends_with(".localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
            bail!("{url:?} is not a usable server URL: use https (http only on localhost).");
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            bail!("Use a server URL without credentials, query or fragment.");
        }
        if url.contains(char::is_control) {
            bail!("{url:?} is not a server URL.");
        }
        Ok(Self {
            // As written: the keychain entry and the OIDC audience carry it.
            url: url.trim_end_matches('/').to_string(),
            file_only: false,
        })
    }

    /// Refuse to send `credential`, which any server could replay.
    fn require_named(&self, credential: &str) -> Result<()> {
        if self.file_only {
            bail!(
                "{credential} was not sent to {url}: only {FILE_NAME} names that server, and a \
                 repository can name any. If you trust it, set ENVEIL_SERVER={url} or pass \
                 `--server {url}`.",
                url = self.url
            );
        }
        Ok(())
    }
}

/// What a project command runs against.
#[derive(Debug, PartialEq)]
pub struct Resolved {
    pub server: Server,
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
) -> Result<Server> {
    if let Some(flag) = flag {
        return Server::named(&flag);
    }
    let env = env.filter(|url| !url.trim().is_empty());
    if let Some(config) = config {
        let mut server = Server::named(&config.server)?;
        server.file_only = env
            .and_then(|url| Server::named(&url).ok())
            .is_none_or(|named| named.url != server.url);
        return Ok(server);
    }
    Server::named(&env.context(
        "pass --server, set ENVEIL_SERVER, or run this inside a project with .enveil.toml",
    )?)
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
             `enveil setup` first."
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
/// In order, first match wins:
///
/// 1. `ENVEIL_TOKEN`, so an agent or script given a machine identity uses that
///    rather than the person's login.
/// 2. `ENVEIL_OIDC_TOKEN_FILE`: an OIDC token in a file, such as a Kubernetes
///    projected service account token, exchanged for a short-lived identity.
///    Before the keychain because naming a file is as explicit as setting
///    `ENVEIL_TOKEN`, and because a container often has no usable keychain at
///    all; a keychain error there would otherwise end the command before the
///    file is read.
/// 3. The token `enveil login` stored in the keychain.
/// 4. Inside a CI run that can mint an OIDC token, one is fetched and
///    exchanged — which is the point: a workflow then needs no stored
///    credential at all, and the thing this tool manages stops having to be
///    managed by hand in someone else's secret store.
///
/// Only the keychain login can renew itself.
///
/// The first two fit any server, so they go only to one the caller named (see
/// [`Server::file_only`]). The keychain login is stored per server, and the CI
/// token names the server as its audience.
///
/// `file_org` is the `org` of the `.enveil.toml` that applies, if any.
pub async fn token(server: &Server, file_org: Option<&str>) -> Result<Credential> {
    if let Ok(token) = std::env::var("ENVEIL_TOKEN")
        && !token.trim().is_empty()
    {
        server.require_named("ENVEIL_TOKEN")?;
        return Ok(Credential::bare(token.trim().to_string()));
    }

    if let Ok(path) = std::env::var("ENVEIL_OIDC_TOKEN_FILE")
        && !path.trim().is_empty()
    {
        server.require_named("The token in ENVEIL_OIDC_TOKEN_FILE")?;
        let token = oidc_token_file(&server.url, org(file_org), Path::new(path.trim())).await?;
        return Ok(Credential::bare(token));
    }

    if let Some(credential) = crate::login::stored_token(&server.url)? {
        return Ok(credential);
    }

    if let Some(federated) = github_actions_token(server, file_org).await? {
        return Ok(Credential::bare(federated));
    }

    Err(crate::login::LoginNeeded(
        "No credential. Run `enveil login`, set ENVEIL_TOKEN to a machine identity, set \
         ENVEIL_OIDC_TOKEN_FILE to an OIDC token file, or run inside a workflow with \
         `permissions: id-token: write` and register a trust policy for it."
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

fn require_org(org: Option<String>, whose: &str) -> Result<String> {
    org.with_context(|| {
        format!(
            "Set ENVEIL_ORG, or `org` in {FILE_NAME}, to the organization whose trust policy \
             {whose} should use."
        )
    })
}

/// Identities this process already exchanged a token file for, by server and
/// token.
///
/// The server consumes a token's `jti`, and a kubelet rewrites a projected
/// token file only now and then, so the same file is often read twice. Within
/// one process the identity from the first exchange is reused; a second
/// process holding the same token is refused by the server, which is the
/// replay protection doing its job.
static EXCHANGED: tokio::sync::Mutex<BTreeMap<(String, String), String>> =
    tokio::sync::Mutex::const_new(BTreeMap::new());

/// Exchange the OIDC token in `path`, at most once per process.
async fn oidc_token_file(server: &str, org: Option<String>, path: &Path) -> Result<String> {
    let org = require_org(org, "this token")?;
    let id_token = std::fs::read_to_string(path)
        .with_context(|| format!("reading the OIDC token in {}", path.display()))?;
    let id_token = id_token.trim();
    if id_token.is_empty() {
        bail!("{} is empty; it should hold an OIDC token.", path.display());
    }

    // Held across the exchange, so two callers in one process cannot both
    // spend the token.
    let mut exchanged = EXCHANGED.lock().await;
    let key = (server.to_string(), id_token.to_string());
    if let Some(token) = exchanged.get(&key) {
        return Ok(token.clone());
    }
    let token = exchange(server, &org, id_token).await.map_err(|refused| {
        refused.context(format!(
            "{}\n\
                 A trust policy of {org} must name this issuer, a subject pattern matching it, \
                 and one of these audiences (by convention {}). A token is exchanged only once: \
                 if another process already used this file, wait for the kubelet to rotate it, \
                 or run each command in a fresh pod.",
            describe(id_token),
            audience(server),
        ))
    })?;
    exchanged.insert(key, token.clone());
    Ok(token)
}

/// The token's `iss`, `sub` and `aud`, read unverified, for an error message.
/// They name who the token is for, not anything secret.
fn describe(id_token: &str) -> String {
    use base64::Engine as _;
    let claims = id_token
        .split('.')
        .nth(1)
        .and_then(|payload| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload.trim_end_matches('='))
                .ok()
        })
        .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok());
    let Some(claims) = claims else {
        return "The file does not hold a JWT.".to_string();
    };
    let field = |name: &str| match &claims[name] {
        serde_json::Value::Null => "(none)".to_string(),
        serde_json::Value::String(value) => value.clone(),
        other => other.to_string(),
    };
    format!(
        "The token has issuer {}, subject {}, audience {}.",
        field("iss"),
        field("sub"),
        field("aud")
    )
}

/// For requests that carry a credential. A redirect could take the body, with
/// the token in it, to a server nobody named, so none is followed.
pub fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("enveil-cli/", env!("CARGO_PKG_VERSION")))
        // Without these, a server that drops packets hangs every command,
        // including a `run` that someone is waiting on.
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Trade an OIDC token for a short-lived identity. The error is the server's
/// answer, for the caller to explain.
async fn exchange(server: &str, org: &str, id_token: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Exchanged {
        token: String,
    }

    let response = http()?
        .post(format!(
            "{}/api/v1/oidc/token",
            server.trim_end_matches('/')
        ))
        .json(&serde_json::json!({ "token": id_token, "org": org }))
        .send()
        .await
        .context("exchanging the OIDC token")?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!("The server would not exchange the OIDC token ({status}): {body}");
    }

    let exchanged: Exchanged = response
        .json()
        .await
        .context("the exchange returned an unexpected response")?;
    Ok(exchanged.token)
}

/// Mint a GitHub Actions OIDC token and exchange it, when running there.
///
/// Returns `Ok(None)` outside Actions, or when the workflow did not grant
/// `id-token: write` — neither is an error, it just means there is no
/// federated credential to be had and the caller should say so plainly.
async fn github_actions_token(server: &Server, file_org: Option<&str>) -> Result<Option<String>> {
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

    let org = require_org(org(file_org), "this workflow")?;
    let audience = audience(&server.url);
    if audience != server.url {
        server.require_named("A token for ENVEIL_AUDIENCE")?;
    }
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

    let token = exchange(&server.url, &org, &id_token.value)
        .await
        .map_err(|refused| {
            refused.context(format!(
                "Check that {org} has a trust policy for this repository and that its audience \
                 is {audience}."
            ))
        })?;
    Ok(Some(token))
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
    use std::sync::{Arc, Mutex};

    #[test]
    fn audiences_survive_being_put_in_a_query_string() {
        assert_eq!(
            urlencode("https://enveil.example/"),
            "https%3A%2F%2Fenveil.example%2F"
        );
        assert_eq!(urlencode("plain-value_1.0~"), "plain-value_1.0~");
    }

    /// A fake exchange that counts the tokens it is handed, accepting only
    /// `good` and only once, as the server does.
    async fn exchange_server(good: String) -> (String, Arc<Mutex<Vec<String>>>) {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let state = seen.clone();
        let router = axum::Router::new().route(
            "/api/v1/oidc/token",
            axum::routing::post(
                move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    let good = good.clone();
                    let token = body["token"].as_str().unwrap().to_string();
                    let mut seen = state.lock().unwrap();
                    let replay = seen.contains(&token);
                    seen.push(token.clone());
                    if token != good || replay || body["org"] != "acme" {
                        return (
                            axum::http::StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({
                                "error": "No trust policy accepts this token."
                            })),
                        );
                    }
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({ "token": "evl_minted" })),
                    )
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (server, seen)
    }

    /// A Kubernetes-shaped, unsigned JWT: only its claims are read here.
    fn jwt(subject: &str) -> String {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let claims = serde_json::json!({
            "iss": "https://k8s.example", "sub": subject,
            "aud": ["https://enveil.example"], "jti": subject,
        });
        format!(
            "{}.{}.sig",
            engine.encode(r#"{"alg":"RS256"}"#),
            engine.encode(claims.to_string())
        )
    }

    fn token_file(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("enveil-oidc-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[tokio::test]
    async fn a_token_file_is_exchanged_once_per_process() {
        let good = jwt("system:serviceaccount:smiet:enveil-sync");
        let (server, seen) = exchange_server(good.clone()).await;
        // The kubelet writes the token with a trailing newline at most.
        let path = token_file("once", &format!("{good}\n"));

        for _ in 0..3 {
            let token = oidc_token_file(&server, Some("acme".into()), &path)
                .await
                .unwrap();
            assert_eq!(token, "evl_minted");
        }
        // One exchange: the second command in this process does not spend the
        // token again and get refused for replaying it.
        assert_eq!(seen.lock().unwrap().len(), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_refused_token_file_says_who_the_token_is_for() {
        let (server, _) = exchange_server("something else".into()).await;
        let path = token_file("refused", &jwt("system:serviceaccount:smiet:default"));
        let error = oidc_token_file(&server, Some("acme".into()), &path)
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        for expected in [
            "system:serviceaccount:smiet:default",
            "https://k8s.example",
            "https://enveil.example",
            "401",
            "exchanged only once",
        ] {
            assert!(text.contains(expected), "{expected} missing from: {text}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_token_file_needs_an_org_and_a_token() {
        let path = token_file("empty", "  \n");
        let error = oidc_token_file("http://unused.invalid", None, &path)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("ENVEIL_ORG"), "{error}");
        let error = oidc_token_file("http://unused.invalid", Some("acme".into()), &path)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("is empty"), "{error}");
        std::fs::remove_file(path).unwrap();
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
                server: Server::named("https://flag.example").unwrap(),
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
            assert_eq!(resolved.server.url, "https://file.example");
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
                server: Server::named("https://env.example").unwrap(),
                project: "accounts".into(),
                environment: "dev".into(),
                org: None,
            }
        );

        let error = resolve(None, flag("accounts"), None, Some(&file()), None).unwrap_err();
        assert!(error.to_string().contains("--server"), "{error}");
    }

    #[test]
    fn a_server_only_the_file_names_gets_no_portable_credential() {
        let server = |flag_url, env| super::server(flag_url, Some(&file()), env).unwrap();

        let unvouched = server(None, None);
        assert!(unvouched.file_only);
        let error = unvouched.require_named("ENVEIL_TOKEN").unwrap_err();
        assert!(error.to_string().contains("--server https://file.example"));
        assert!(server(None, flag("https://env.example")).file_only);

        assert!(!server(None, flag("https://file.example/")).file_only);
        assert!(!server(flag("https://file.example"), None).file_only);
    }

    #[test]
    fn a_server_is_https_or_loopback_and_one_clean_url() {
        for (given, url) in [
            ("https://enveil.example/", "https://enveil.example"),
            (
                "https://enveil.example/base/",
                "https://enveil.example/base",
            ),
            ("http://localhost:8080", "http://localhost:8080"),
            ("http://enveil.localhost", "http://enveil.localhost"),
            ("http://127.0.0.1:1", "http://127.0.0.1:1"),
            ("http://[::1]:1", "http://[::1]:1"),
            ("https://Enveil.example:443", "https://Enveil.example:443"),
        ] {
            assert_eq!(Server::named(given).unwrap().url, url);
        }
        for refused in [
            "http://enveil.example",
            "http://localhost.example",
            "ftp://enveil.example",
            "enveil.example",
            "https://user:pw@enveil.example",
            "https://enveil.example?x=1",
            "https://enveil.example#x",
            "https://enveil.example/\nhelp",
        ] {
            assert!(Server::named(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn without_a_file_the_server_comes_from_the_environment() {
        let resolved = resolve(None, flag("p"), None, None, flag("https://env.example")).unwrap();
        assert_eq!(resolved.server.url, "https://env.example");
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
