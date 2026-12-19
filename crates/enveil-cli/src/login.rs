//! `enveil login`: sign in through the browser and keep the token in the OS
//! keychain.
//!
//! The browser half is the app's own login (oxidt-auth: email code, passkey or
//! password) in front of its OAuth server. The CLI registers itself as a
//! client with a loopback redirect, sends the browser there with a PKCE
//! challenge, and catches the code on `127.0.0.1`. The token never touches a
//! file or the shell environment, so a child process cannot inherit it by
//! accident.
//!
//! Where no browser can reach a loopback port (SSH, a VPS, a cloud agent),
//! `--device` uses the OAuth device grant instead: the CLI prints a code, the
//! person approves it on the dashboard from any browser, and the CLI polls for
//! the same token pair.
//!
//! Alongside the access token the keychain holds a refresh token, which the
//! client trades for a new pair when the access token is about to expire or is
//! refused. The session therefore lasts while the CLI is used, and only a login
//! left unused for the refresh token's lifetime needs the browser again.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::keychain;

const KEYCHAIN_SERVICE: &str = "enveil";

/// The scope asked for. `api` rather than `mcp`: this token drives the REST
/// API and has no business connecting an MCP client.
const SCOPE: &str = "api";

/// Renew this long before the access token expires, so a process started just
/// before expiry does not run into the 401.
const RENEW_BEFORE: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// There is no usable credential, or the login is over: someone has to sign in
/// again. Typed so `main` can give it its own exit code.
#[derive(Debug)]
pub struct LoginNeeded(pub String);

impl std::fmt::Display for LoginNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoginNeeded {}

/// What a request authenticates with. Only a keychain login carries `refresh`;
/// `ENVEIL_TOKEN` and OIDC tokens are [`Credential::bare`] and never renew.
///
/// Stored in the keychain as JSON. No `Debug`, so a token cannot end up in an
/// error message by formatting this. Token strings are zeroed on drop.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    pub access: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<String>,
    /// The OAuth client the refresh token was issued to; the server checks it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.access.zeroize();
        if let Some(refresh) = &mut self.refresh {
            refresh.zeroize();
        }
    }
}

impl Credential {
    /// A token that cannot be renewed.
    pub fn bare(access: String) -> Self {
        Self {
            access,
            refresh: None,
            client_id: None,
            expires_at: None,
        }
    }
}

/// Read a keychain entry. Logins from before refresh tokens stored the access
/// token as a plain string; those still work until it expires.
fn parse_entry(raw: &str) -> Credential {
    serde_json::from_str(raw).unwrap_or_else(|_| Credential::bare(raw.to_string()))
}

/// Whether to renew before the next request: only a renewable login, and only
/// once its access token is close to expiry.
pub fn needs_refresh(credential: &Credential, now: DateTime<Utc>) -> bool {
    credential.refresh.is_some()
        && credential
            .expires_at
            .is_some_and(|expires_at| expires_at - now < RENEW_BEFORE)
}

/// The keychain account for a server: its URL without a trailing slash.
fn account(server: &str) -> &str {
    server.trim_end_matches('/')
}

/// The credential stored for this server, if any.
pub fn stored_token(server: &str) -> Result<Option<Credential>> {
    let raw = keychain::get(KEYCHAIN_SERVICE, account(server))
        .context("reading the keychain")?
        .map(Zeroizing::new);
    Ok(raw.as_deref().map(|raw| parse_entry(raw)))
}

fn store(server: &str, credential: &Credential) -> Result<()> {
    let encoded = Zeroizing::new(serde_json::to_string(credential)?);
    keychain::set(KEYCHAIN_SERVICE, account(server), &encoded)
        .context("saving the token to the keychain")
}

/// The `/oauth/token` response.
#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
}

impl Token {
    fn into_credential(self, client_id: &str) -> Credential {
        Credential {
            access: self.access_token,
            refresh: self.refresh_token,
            client_id: Some(client_id.to_string()),
            expires_at: self
                .expires_in
                .map(|seconds| Utc::now() + chrono::TimeDelta::seconds(seconds)),
        }
    }
}

/// Serializes renewals and logouts within this process. The lock file does the
/// same across processes, but two handles in one process conflict with each
/// other too, and a task waiting on the file would hold a runtime thread.
static LOGIN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Both locks, released on drop: the file first, then this process's.
struct LoginLock {
    _file: std::fs::File,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

/// Take the login lock. The in-process one comes first, so only one task per
/// process waits on the file, and it waits on a blocking thread.
async fn lock() -> Result<LoginLock> {
    let guard = LOGIN_LOCK.lock().await;
    use etcetera::BaseStrategy;
    let dir = etcetera::choose_base_strategy()
        .context("finding the config directory")?
        .config_dir()
        .join("enveil");
    let file = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join("login.lock"))
            .context("opening the login lock")?;
        file.lock().context("waiting for the login lock")?;
        Ok(file)
    })
    .await
    .context("waiting for the login lock")??;
    Ok(LoginLock {
        _file: file,
        _guard: guard,
    })
}

/// Whether `renew` may act for `held` with the keychain entry `stored`. Only a
/// keychain login renews, and only into the same login: a machine identity or
/// OIDC token the server refused must not turn into the person's session.
fn renews_from(held: &Credential, stored: &Credential) -> bool {
    held.refresh.is_some() && held.client_id.is_some() && held.client_id == stored.client_id
}

/// Whether a failed `/oauth/token` or `/oauth/revoke` call means the server
/// no longer accepts the login, rather than a rate limit or an outage.
fn oauth_refused(status: reqwest::StatusCode, body: &str) -> bool {
    #[derive(Deserialize)]
    struct OAuthError {
        error: String,
    }
    matches!(status.as_u16(), 400 | 401)
        && serde_json::from_str::<OAuthError>(body)
            .is_ok_and(|e| matches!(e.error.as_str(), "invalid_grant" | "invalid_client"))
}

/// Trade the stored refresh token for a new pair and keep it in the keychain.
///
/// Serialized across processes by a lock file: an MCP client starts all its
/// `enveil run` wrappers at once, and two of them presenting the same refresh
/// token looks like a replay to the server, which then ends the session. The
/// one that waited finds the pair the first one stored and uses that.
pub async fn renew(http: &reqwest::Client, server: &str, held: &Credential) -> Result<Credential> {
    let server = server.trim_end_matches('/');
    let expired = || anyhow::Error::new(LoginNeeded("Session expired. Run `enveil login`.".into()));

    let _lock = lock().await?;

    let current = stored_token(server)?.ok_or_else(expired)?;
    if !renews_from(held, &current) {
        return Err(expired());
    }
    if current.access != held.access && !needs_refresh(&current, Utc::now()) {
        return Ok(current);
    }
    let (Some(refresh), Some(client_id)) =
        (current.refresh.as_deref(), current.client_id.as_deref())
    else {
        return Err(expired());
    };

    let response = http
        .post(format!("{server}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", client_id),
        ])
        .send()
        .await
        .context("contacting the server")?;
    let status = response.status();
    if !status.is_success() {
        // Only the server refusing the login ends it. A rate limit or an
        // outage leaves the stored pair as it is for the next attempt.
        if oauth_refused(status, &response.text().await.unwrap_or_default()) {
            return Err(expired());
        }
        bail!("Could not renew the session right now ({status}). Try again shortly.");
    }
    let renewed = response
        .json::<Token>()
        .await
        .map_err(|_| expired())?
        .into_credential(client_id);
    store(server, &renewed)?;
    Ok(renewed)
}

/// Forget the token stored for this server. Returns whether there was one.
///
/// A keychain login is revoked on the server first, which ends its refresh
/// token family. When the server cannot be reached the token is forgotten
/// anyway and the session expires on its own.
///
/// Holds the login lock, so a renewal in another process cannot store a new
/// pair after the entry is gone.
pub async fn logout(server: &str) -> Result<bool> {
    let server = server.trim_end_matches('/');
    let _lock = lock().await?;
    if let Ok(Some(stored)) = stored_token(server)
        && let (Some(refresh), Some(client_id)) =
            (stored.refresh.as_deref(), stored.client_id.as_deref())
    {
        let response = crate::config::http()?
            .post(format!("{server}/oauth/revoke"))
            .form(&[
                ("token", refresh),
                ("token_type_hint", "refresh_token"),
                ("client_id", client_id),
            ])
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
        let answer = match response {
            Ok(response) => Some((response.status(), response.text().await.unwrap_or_default())),
            Err(_) => None,
        };
        match answer {
            Some((status, _)) if status.is_success() => {}
            Some((status, body)) if oauth_refused(status, &body) => {
                eprintln!("enveil: the session had already ended on {server}.");
            }
            _ => eprintln!(
                "enveil: could not reach {server} to revoke the session; it will expire on its own."
            ),
        }
    }
    keychain::delete(KEYCHAIN_SERVICE, account(server))
        .context("removing the token from the keychain")
}

/// Register the CLI as an OAuth client and return its id.
async fn register(
    http: &reqwest::Client,
    server: &str,
    registration: serde_json::Value,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Registered {
        client_id: String,
    }
    let client: Registered = http
        .post(format!("{server}/oauth/register"))
        .json(&registration)
        .send()
        .await
        .with_context(|| format!("contacting {server}"))?
        .error_for_status()
        .context("the server refused to register the CLI")?
        .json()
        .await?;
    Ok(client.client_id)
}

/// Keep the new login in the keychain and say so.
fn save(server: &str, token: Token, client_id: &str) -> Result<()> {
    store(server, &token.into_credential(client_id))?;
    println!(
        "Signed in to {server}. The token is in your keychain; it renews itself while in use \
         and expires after 90 days unused."
    );
    Ok(())
}

pub async fn login(server: &str) -> Result<()> {
    let server = server.trim_end_matches('/');
    let http = crate::config::http()?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("opening a local port for the browser to return to")?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );

    let client_id = register(
        &http,
        server,
        serde_json::json!({
            "client_name": "enveil CLI",
            "redirect_uris": [redirect_uri],
        }),
    )
    .await?;

    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token();

    let mut authorize = reqwest::Url::parse(&format!("{server}/oauth/authorize"))?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", SCOPE)
        .append_pair("state", &state);

    println!("Opening your browser to sign in. If it does not open, visit:\n\n  {authorize}\n");
    if !open_browser(authorize.as_str()) {
        println!("No browser on this machine? Run `enveil login --device` instead.\n");
    }

    let code = wait_for_code(&listener, &state).await?;

    let token: Token = http
        .post(format!("{server}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .context("exchanging the sign-in code")?
        .error_for_status()
        .context("the server refused the sign-in code")?
        .json()
        .await?;

    save(server, token, &client_id)
}

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// `enveil login --device`: sign in by approving a code in a browser on any
/// machine (RFC 8628), for where no local browser can reach a loopback port.
pub async fn login_device(server: &str) -> Result<()> {
    let server = server.trim_end_matches('/');
    let http = crate::config::http()?;

    let client_id = register(
        &http,
        server,
        serde_json::json!({
            "client_name": "enveil CLI",
            "redirect_uris": [],
            "grant_types": [DEVICE_GRANT],
        }),
    )
    .await?;

    #[derive(Deserialize)]
    struct Authorization {
        device_code: String,
        user_code: String,
        verification_uri: String,
        verification_uri_complete: Option<String>,
        interval: Option<u64>,
    }
    let authorization: Authorization = http
        .post(format!("{server}/oauth/device_authorization"))
        .form(&[("client_id", client_id.as_str()), ("scope", SCOPE)])
        .send()
        .await
        .with_context(|| format!("contacting {server}"))?
        .error_for_status()
        .context("the server refused to start a device sign-in")?
        .json()
        .await?;

    println!(
        "To sign in, open {} in any browser and enter the code\n\n  {}\n",
        authorization.verification_uri, authorization.user_code
    );
    if let Some(complete) = &authorization.verification_uri_complete {
        println!("Or open {complete}\n");
    }
    println!("Waiting for approval…");

    let mut interval = std::time::Duration::from_secs(authorization.interval.unwrap_or(5));
    loop {
        tokio::time::sleep(interval).await;
        let response = http
            .post(format!("{server}/oauth/token"))
            .form(&[
                ("grant_type", DEVICE_GRANT),
                ("device_code", authorization.device_code.as_str()),
                ("client_id", client_id.as_str()),
            ])
            .send()
            .await
            .context("contacting the server")?;
        let status = response.status();
        if status.is_success() {
            let token: Token = response.json().await?;
            return save(server, token, &client_id);
        }
        #[derive(Deserialize)]
        struct OAuthError {
            error: String,
        }
        let error = serde_json::from_str::<OAuthError>(&response.text().await.unwrap_or_default())
            .map_err(|_| anyhow!("the server refused the sign-in ({status})"))?
            .error;
        interval = next_poll(&error, interval)?;
    }
}

/// How long to wait before polling again after the token endpoint answered
/// `error`, or why to give up (RFC 8628 §3.5).
fn next_poll(error: &str, interval: std::time::Duration) -> Result<std::time::Duration> {
    match error {
        "authorization_pending" => Ok(interval),
        "slow_down" => Ok(interval + std::time::Duration::from_secs(5)),
        "access_denied" => bail!("sign-in was denied"),
        "expired_token" => {
            bail!("the code expired before it was approved; run `enveil login --device` again")
        }
        other => bail!("sign-in failed: {other}"),
    }
}

/// Accept connections until the browser brings back the code for this login.
async fn wait_for_code(listener: &tokio::net::TcpListener, state: &str) -> Result<String> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await?;
        let request = String::from_utf8_lossy(&buf[..n]);
        // "GET /callback?code=…&state=… HTTP/1.1"
        let Some(target) = request.split_whitespace().nth(1) else {
            continue;
        };
        let Ok(url) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
            continue;
        };
        if url.path() != "/callback" {
            respond(&mut stream, 404, "Not found.").await;
            continue;
        }
        let param = |name: &str| {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
        };

        if param("state").as_deref() != Some(state) {
            respond(
                &mut stream,
                400,
                "This sign-in link does not belong to this login.",
            )
            .await;
            continue;
        }
        if let Some(error) = param("error") {
            respond(
                &mut stream,
                400,
                "Sign-in was not completed. You can close this tab.",
            )
            .await;
            bail!("sign-in failed: {error}");
        }
        let Some(code) = param("code") else {
            respond(&mut stream, 400, "No code in the response.").await;
            continue;
        };
        respond(&mut stream, 200, "Signed in. You can close this tab.").await;
        return Ok(code);
    }
}

async fn respond(stream: &mut tokio::net::TcpStream, status: u16, message: &str) {
    let body = format!("<!doctype html><title>enveil</title><p>{message}</p>");
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        if status == 200 { "OK" } else { "Error" },
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

/// Try to open `url` in a browser. False when there is evidently none: the
/// opener is missing, or a Unix desktop has no display to show it on.
fn open_browser(url: &str) -> bool {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    if !cfg!(any(target_os = "macos", windows))
        && std::env::var_os("DISPLAY").is_none()
        && std::env::var_os("WAYLAND_DISPLAY").is_none()
    {
        return false;
    }
    // Best effort: the URL is printed for when this fails.
    std::process::Command::new(opener)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn renewable(expires_at: DateTime<Utc>) -> Credential {
        Credential {
            access: "oat_access".to_string(),
            refresh: Some("refresh".to_string()),
            client_id: Some("client".to_string()),
            expires_at: Some(expires_at),
        }
    }

    #[test]
    fn the_account_is_the_server_without_a_trailing_slash() {
        assert_eq!(account("https://enveil.dev/"), "https://enveil.dev");
        assert_eq!(account("https://enveil.dev"), "https://enveil.dev");
    }

    #[test]
    fn a_plain_entry_from_an_older_login_loads_as_access_only() {
        let credential = parse_entry("oat_legacy");
        assert_eq!(credential.access, "oat_legacy");
        assert!(credential.refresh.is_none() && credential.expires_at.is_none());
    }

    #[test]
    fn a_json_entry_round_trips_with_its_expiry() {
        let stored = renewable("2026-11-06T12:00:00Z".parse().unwrap());
        let raw = serde_json::to_string(&stored).unwrap();
        assert!(
            raw.contains(r#""expires_at":"2026-11-06T12:00:00Z""#),
            "{raw}"
        );
        assert!(parse_entry(&raw) == stored);

        // The documented shape, without a client id, still parses.
        let minimal = parse_entry(
            r#"{"access":"oat_a","refresh":"r","expires_at":"2026-11-06T12:00:00+00:00"}"#,
        );
        assert_eq!(minimal.refresh.as_deref(), Some("r"));
        assert!(minimal.expires_at.is_some());
    }

    #[test]
    fn renews_only_a_refreshable_login_close_to_expiry() {
        let now = Utc::now();
        assert!(!needs_refresh(
            &renewable(now + chrono::TimeDelta::days(29)),
            now
        ));
        assert!(needs_refresh(
            &renewable(now + chrono::TimeDelta::hours(23)),
            now
        ));
        assert!(needs_refresh(
            &renewable(now - chrono::TimeDelta::hours(1)),
            now
        ));

        // Machine identities, OIDC tokens and pre-refresh logins never renew.
        assert!(!needs_refresh(&Credential::bare("oat_x".to_string()), now));
        let mut no_refresh = renewable(now);
        no_refresh.refresh = None;
        assert!(!needs_refresh(&no_refresh, now));
    }

    #[test]
    fn only_a_keychain_login_renews_and_only_into_itself() {
        let stored = renewable(Utc::now());

        // A machine identity the server refused must not become the person.
        assert!(!renews_from(
            &Credential::bare("evl_agent".to_string()),
            &stored
        ));

        // A login from another client is not this one.
        let mut other = renewable(Utc::now());
        other.client_id = Some("other-client".to_string());
        assert!(!renews_from(&other, &stored));

        let mut held = renewable(Utc::now());
        held.access = "oat_older".to_string();
        assert!(renews_from(&held, &stored));
    }

    #[test]
    fn device_polling_waits_slows_down_or_gives_up() {
        use std::time::Duration;
        let five = Duration::from_secs(5);
        assert_eq!(next_poll("authorization_pending", five).unwrap(), five);
        assert_eq!(
            next_poll("slow_down", five).unwrap(),
            Duration::from_secs(10)
        );
        // Each slow_down adds to the last interval, not to the original one.
        assert_eq!(
            next_poll("slow_down", Duration::from_secs(10)).unwrap(),
            Duration::from_secs(15)
        );
        for error in ["access_denied", "expired_token", "invalid_grant"] {
            assert!(next_poll(error, five).is_err(), "{error}");
        }
    }

    #[test]
    fn only_an_oauth_refusal_ends_the_session() {
        use reqwest::StatusCode;
        let grant = r#"{"error":"invalid_grant"}"#;
        assert!(oauth_refused(StatusCode::BAD_REQUEST, grant));
        assert!(oauth_refused(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_client"}"#
        ));

        assert!(!oauth_refused(StatusCode::TOO_MANY_REQUESTS, grant));
        assert!(!oauth_refused(StatusCode::INTERNAL_SERVER_ERROR, grant));
        assert!(!oauth_refused(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_request"}"#
        ));
        assert!(!oauth_refused(StatusCode::BAD_REQUEST, "Bad Request"));
    }
}
