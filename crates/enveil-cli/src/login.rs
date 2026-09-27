//! `enveil login`: sign in through the browser and keep the token in the OS
//! keychain.
//!
//! The browser half is the app's own login (oxidt-auth: email code, passkey or
//! password) in front of its OAuth server. The CLI registers itself as a
//! client with a loopback redirect, sends the browser there with a PKCE
//! challenge, and catches the code on `127.0.0.1`. The token never touches a
//! file or the shell environment, so a child process cannot inherit it by
//! accident.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEYCHAIN_SERVICE: &str = "enveil";

/// The scope asked for. `api` rather than `mcp`: this token drives the REST
/// API and has no business connecting an MCP client.
const SCOPE: &str = "api";

fn entry(server: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYCHAIN_SERVICE, server.trim_end_matches('/'))
        .context("opening the keychain")
}

/// The token stored for this server, if any.
pub fn stored_token(server: &str) -> Result<Option<String>> {
    match entry(server)?.get_password() {
        Ok(token) => Ok(Some(token)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e).context("reading the keychain"),
    }
}

/// Forget the token stored for this server. Returns whether there was one.
pub fn logout(server: &str) -> Result<bool> {
    match entry(server)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(e).context("removing the token from the keychain"),
    }
}

pub async fn login(server: &str) -> Result<()> {
    let server = server.trim_end_matches('/');
    let http = reqwest::Client::new();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("opening a local port for the browser to return to")?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );

    #[derive(serde::Deserialize)]
    struct Registered {
        client_id: String,
    }
    let client: Registered = http
        .post(format!("{server}/oauth/register"))
        .json(&serde_json::json!({
            "client_name": "enveil CLI",
            "redirect_uris": [redirect_uri],
        }))
        .send()
        .await
        .with_context(|| format!("contacting {server}"))?
        .error_for_status()
        .context("the server refused to register the CLI")?
        .json()
        .await?;

    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token();

    let mut authorize = reqwest::Url::parse(&format!("{server}/oauth/authorize"))?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", SCOPE)
        .append_pair("state", &state);

    println!("Opening your browser to sign in. If it does not open, visit:\n\n  {authorize}\n");
    open_browser(authorize.as_str());

    let code = wait_for_code(&listener, &state).await?;

    #[derive(serde::Deserialize)]
    struct Token {
        access_token: String,
    }
    let token: Token = http
        .post(format!("{server}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", client.client_id.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .context("exchanging the sign-in code")?
        .error_for_status()
        .context("the server refused the sign-in code")?
        .json()
        .await?;

    entry(server)?
        .set_password(&token.access_token)
        .context("saving the token to the keychain")?;
    println!("Signed in to {server}. The token is in your keychain; it expires in 30 days.");
    Ok(())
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

fn open_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    // Best effort: the URL is printed for when this fails.
    let _ = std::process::Command::new(opener)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
