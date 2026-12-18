//! Authenticated HTTPS relay. The local adapter holds placeholders only; the
//! server validates this envelope and injects values just before upstream TLS.

use std::{
    collections::HashSet,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{HeaderMap, Method, Request, Response, Uri, body::Frame};
use serde::{Deserialize, Serialize};

use crate::server::strip_hop_by_hop;

pub const ERROR_HEADER: &str = "x-enveil-error";
pub const HOST_NOT_ALLOWED: &str = "proxy_host_not_allowed";

pub fn host_denied_message(key: &str, host: &str) -> String {
    format!(
        "{key} cannot be used at {host}. Use HTTPS on port 443. A person can review `enveil hosts {key}` and keep all trusted hosts when replacing the list, then restart the command."
    )
}

pub const METADATA_HEADER: &str = "x-enveil-request";

/// Set by the server on a 401 it gives itself, so the relay can tell its token
/// was refused apart from an upstream 401 relayed back. Stripped from upstream
/// responses, so an upstream cannot make the relay renew.
pub const REFUSED_HEADER: &str = "x-enveil-refused";

/// Request bodies up to this size are buffered, so a request the server
/// refused can be sent again with a renewed token. Larger or unsized bodies
/// stream and are not retried.
/// Set by the server on a 403 for a secret that waits for a person's approval,
/// naming the request. The relay tells the person running the command, since
/// the agent may not pass the refusal on. Stripped from upstream responses.
pub const APPROVAL_HEADER: &str = "x-enveil-approval";

const RETRY_BODY_LIMIT: u64 = 1024 * 1024;
pub type Body = UnsyncBoxBody<Bytes, io::Error>;

#[derive(Serialize, Deserialize)]
pub struct Metadata {
    pub host: String,
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub nonce: String,
    /// When set, the server may inject only these secret keys for this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum RequestError {
    Invalid,
    ReservedHeader(String),
}

pub const SLOT_DENIED: &str = "proxy_slot_denied";

/// Check before either hop discards credentials or Connection-nominated headers.
fn reserved_placeholder(headers: &HeaderMap, nonce: &str) -> Option<String> {
    let named = crate::server::connection_headers(headers);
    for (name, value) in headers {
        let name = name.as_str();
        if (enveil_core::proxy::HOP_BY_HOP.contains(&name)
            || name == "content-length"
            || named.iter().any(|n| n == name))
            && let Some(key) =
                disallowed_placeholder("", std::iter::once((name, value.as_bytes())), nonce, |_| {
                    false
                })
        {
            return Some(format!(
                "{key} cannot be injected into header:{name}. Remove the placeholder from this reserved header."
            ));
        }
    }
    None
}

impl Metadata {
    pub fn encode(&self) -> io::Result<String> {
        let encoded = STANDARD.encode(serde_json::to_vec(self).map_err(io::Error::other)?);
        if encoded.len() > 32 * 1024 {
            return Err(io::Error::other("Proxy request headers are too large"));
        }
        Ok(encoded)
    }

    pub fn decode(value: &str) -> io::Result<Self> {
        if value.len() > 32 * 1024 {
            return Err(io::Error::other("Proxy request headers are too large"));
        }
        serde_json::from_slice(&STANDARD.decode(value).map_err(io::Error::other)?)
            .map_err(io::Error::other)
    }

    /// Validate routing before any secret is decrypted. Only HTTPS on 443;
    /// caller-supplied Host headers cannot override the approved destination.
    pub fn request(&self) -> Result<Request<()>, RequestError> {
        let invalid = || RequestError::Invalid;
        let host = enveil_core::proxy::validate_host(&self.host).map_err(|_| invalid())?;
        if host != self.host
            || self.nonce.len() != 32
            || !self.nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        let target: Uri = self.target.parse().map_err(|_| invalid())?;
        if !self.target.starts_with('/')
            || self.target.starts_with("//")
            || target.scheme().is_some()
            || target.authority().is_some()
            || self.target.contains('#')
        {
            return Err(invalid());
        }
        let method: Method = self.method.parse().map_err(|_| invalid())?;
        if method == Method::CONNECT || method == Method::TRACE {
            return Err(invalid());
        }
        let mut request = Request::builder()
            .method(method)
            .uri(target)
            .body(())
            .map_err(|_| invalid())?;
        for (name, value) in &self.headers {
            let name =
                hyper::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
            let value = hyper::header::HeaderValue::from_bytes(value).map_err(|_| invalid())?;
            if name == hyper::header::HOST {
                let authority: hyper::http::uri::Authority = value
                    .to_str()
                    .map_err(|_| invalid())?
                    .parse()
                    .map_err(|_| invalid())?;
                if !authority.host().eq_ignore_ascii_case(&host)
                    || authority.port_u16().unwrap_or(443) != 443
                {
                    return Err(invalid());
                }
            }
            request.headers_mut().append(name, value);
        }
        if let Some(message) = reserved_placeholder(request.headers(), &self.nonce) {
            return Err(RequestError::ReservedHeader(message));
        }
        strip_hop_by_hop(request.headers_mut());
        request
            .headers_mut()
            .insert(hyper::header::HOST, host.parse().map_err(|_| invalid())?);
        // Framing is calculated from the streamed body, not untrusted metadata.
        request.headers_mut().remove(hyper::header::CONTENT_LENGTH);
        Ok(request)
    }
}

pub fn nonce() -> String {
    rand::random::<[u8; 16]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn placeholder(key: &str, nonce: &str) -> String {
    format!("__enveil_{key}_{nonce}__")
}

/// Where the relay gets its bearer token, asked anew for every request. Passed
/// the token the server just refused, it should renew rather than hand that
/// one back. A closure, so this crate needs nothing of enveil's client.
pub type TokenSource = Arc<
    dyn Fn(Option<String>) -> Pin<Box<dyn Future<Output = io::Result<String>> + Send>>
        + Send
        + Sync,
>;

/// A source that always answers with `token`.
pub fn fixed_token(token: impl Into<String>) -> TokenSource {
    let token = token.into();
    Arc::new(move |_| {
        let token = token.clone();
        Box::pin(async move { Ok(token) })
    })
}

pub struct Remote {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    token: TokenSource,
    pub nonce: String,
    /// When set, only these keys may be substituted in this relay session.
    allowed_keys: Option<Vec<String>>,
    /// Approval requests already reported, so a retrying agent does not
    /// repeat the notice.
    approvals: Mutex<HashSet<String>>,
    // The local and remote messages are identical for the same key and host.
    host_notices: Mutex<HashSet<String>>,
}

impl Remote {
    pub fn new(endpoint: &str, token: TokenSource) -> io::Result<Self> {
        let endpoint = reqwest::Url::parse(endpoint).map_err(io::Error::other)?;
        let loopback = endpoint
            .host_str()
            .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "[::1]");
        if (endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && loopback))
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
        {
            return Err(io::Error::other(
                "The server proxy requires HTTPS (HTTP is allowed only on loopback for development)",
            ));
        }
        Ok(Self {
            client: client_builder().build().map_err(io::Error::other)?,
            endpoint,
            token,
            nonce: nonce(),
            allowed_keys: None,
            approvals: Mutex::new(HashSet::new()),
            host_notices: Mutex::new(HashSet::new()),
        })
    }

    /// Restrict this relay session to a specific set of secret keys (`--only`).
    pub fn with_allowed_keys(mut self, keys: Vec<String>) -> Self {
        self.allowed_keys = Some(keys);
        self
    }

    fn notice_host(&self, message: &str) {
        if self.host_notices.lock().unwrap().insert(message.to_owned()) {
            eprintln!("enveil: {message}");
        }
    }

    /// Check before stripping even hop-by-hop headers or opening a connection.
    pub(crate) fn refuse_unrelayed<B>(
        &self,
        host: &str,
        req: &Request<B>,
    ) -> Option<Response<Body>> {
        let key = disallowed_placeholder(
            req.uri().path_and_query().map_or("/", |p| p.as_str()),
            req.headers()
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_bytes())),
            &self.nonce,
            |_| false,
        )?;
        let message = host_denied_message(&key, host);
        self.notice_host(&message);
        Some(Self::refusal(HOST_NOT_ALLOWED, message))
    }

    fn refusal(reason: &'static str, message: String) -> Response<Body> {
        let json = serde_json::json!({"error": message, "reason": reason, "retryable": false});
        let body = Full::new(Bytes::from(json.to_string()))
            .map_err(|never| match never {})
            .boxed_unsync();
        Response::builder()
            .status(403)
            .header(ERROR_HEADER, reason)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap()
    }

    pub async fn send<B>(&self, host: &str, req: Request<B>) -> io::Result<Response<Body>>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut parts, body) = req.into_parts();
        if let Some(message) = reserved_placeholder(&parts.headers, &self.nonce) {
            return Ok(Self::refusal(SLOT_DENIED, message));
        }
        strip_hop_by_hop(&mut parts.headers);
        let target = parts.uri.to_string();
        let headers: Vec<(String, Vec<u8>)> = parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        // Defense in depth: also block forged placeholders for omitted keys
        // locally so even an older server that ignores `meta.keys` cannot
        // substitute a key excluded by `--only`.
        if let Some(allowed) = &self.allowed_keys
            && contains_disallowed_placeholder(&target, &headers, &self.nonce, allowed)
        {
            let body = Full::new(Bytes::from_static(
                b"Requested secret key is not enabled for this proxy run\n",
            ))
            .map_err(|never| match never {})
            .boxed_unsync();
            let mut resp = Response::new(body);
            *resp.status_mut() = hyper::StatusCode::FORBIDDEN;
            resp.headers_mut().insert(
                ERROR_HEADER,
                hyper::header::HeaderValue::from_static("proxy_key_not_enabled"),
            );
            return Ok(resp);
        }
        let meta = Metadata {
            host: host.into(),
            method: parts.method.to_string(),
            target,
            headers,
            nonce: self.nonce.clone(),
            keys: self.allowed_keys.clone(),
        };
        let meta = meta.encode()?;
        let (body, replay) = if body
            .size_hint()
            .upper()
            .is_some_and(|n| n <= RETRY_BODY_LIMIT)
        {
            let bytes = body.collect().await.map_err(io::Error::other)?.to_bytes();
            (reqwest::Body::from(bytes.clone()), Some(bytes))
        } else {
            (reqwest::Body::wrap_stream(body.into_data_stream()), None)
        };

        let token = (self.token)(None).await?;
        let response = self.post(&token, &meta, body).await?;
        // Ask once more and retry once, like the CLI does on a refused token.
        if response.status() != reqwest::StatusCode::UNAUTHORIZED
            || !response.headers().contains_key(REFUSED_HEADER)
        {
            return self.noticed(response).await;
        }
        let Some(replay) = replay else {
            return self.noticed(response).await;
        };
        let Ok(renewed) = (self.token)(Some(token)).await else {
            return self.noticed(response).await;
        };
        self.noticed(self.post(&renewed, &meta, replay.into()).await?)
            .await
    }

    /// Buffer only enveil notices. The agent may not pass a refusal on.
    async fn noticed(&self, response: reqwest::Response) -> io::Result<Response<Body>> {
        let host_denied = response.status() == 403
            && response
                .headers()
                .get(ERROR_HEADER)
                .is_some_and(|v| v == HOST_NOT_ALLOWED);
        let approval = response
            .headers()
            .get(APPROVAL_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if approval.is_none() && !host_denied {
            return Ok(response_body(response));
        }
        let (parts, body) = response_body(response).into_parts();
        let body = body.collect().await?.to_bytes();
        if host_denied {
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body)
                && let Some(message) = json["error"].as_str()
            {
                self.notice_host(message);
            }
        } else if let Some(id) = approval
            && self.approvals.lock().unwrap().insert(id)
        {
            eprintln!("enveil: {}", String::from_utf8_lossy(&body).trim());
        }
        let body = Full::new(body)
            .map_err(|never| match never {})
            .boxed_unsync();
        Ok(Response::from_parts(parts, body))
    }

    async fn post(
        &self,
        token: &str,
        meta: &str,
        body: reqwest::Body,
    ) -> io::Result<reqwest::Response> {
        self.client
            .post(self.endpoint.clone())
            .bearer_auth(token)
            .header(METADATA_HEADER, meta)
            .body(body)
            .send()
            .await
            .map_err(|_| io::Error::other("Server proxy unavailable"))
    }
}

fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(300))
}

/// DNS is resolved and checked once, then pinned to the upstream socket. Never
/// follow redirects: the client must make a new, freshly authorised request.
pub async fn forward(host: &str, req: Request<reqwest::Body>) -> io::Result<Response<Body>> {
    let addr = crate::netguard::resolve(host, 443).await?;
    let client = client_builder()
        .resolve(host, addr)
        .build()
        .map_err(io::Error::other)?;
    let (mut parts, body) = req.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    // Host and framing are transport-owned even after substitution.
    parts
        .headers
        .insert(hyper::header::HOST, host.parse().map_err(io::Error::other)?);
    parts.headers.remove(hyper::header::CONTENT_LENGTH);
    let url = format!("https://{host}{}", parts.uri);
    let response = client
        .request(parts.method, url)
        .headers(parts.headers)
        .body(body)
        .send()
        .await
        .map_err(|_| io::Error::other("Upstream request failed"))?;
    Ok(response_body(response))
}

fn response_body(response: reqwest::Response) -> Response<Body> {
    let mut headers: HeaderMap = response.headers().clone();
    strip_hop_by_hop(&mut headers);
    // The outer POST must not inherit HEAD/304 representation lengths.
    headers.remove(hyper::header::CONTENT_LENGTH);
    headers.remove(REFUSED_HEADER);
    let status = response.status();
    let body = StreamBody::new(
        response
            .bytes_stream()
            .map_ok(Frame::data)
            .map_err(|_| io::Error::other("Proxy response interrupted")),
    )
    .boxed_unsync();
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

fn contains_disallowed_placeholder(
    target: &str,
    headers: &[(String, Vec<u8>)],
    nonce: &str,
    allowed: &[String],
) -> bool {
    disallowed_placeholder(
        target,
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice())),
        nonce,
        |key| allowed.iter().any(|k| k == key),
    )
    .is_some()
}

/// Return only a valid key name, never surrounding header or URL data.
/// The nonce belongs to this run. Other runs' placeholders are ordinary text.
pub fn disallowed_placeholder<'a>(
    target: &str,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    nonce: &str,
    allowed: impl Fn(&str) -> bool,
) -> Option<String> {
    let find = |bytes: &[u8]| {
        crate::rules::placeholder_keys(bytes, nonce)
            .into_iter()
            .map(|(_, key)| key)
            .find(|key| !allowed(key))
    };

    if let Some(key) = find(target.as_bytes()) {
        return Some(key);
    }
    for (name, value) in headers {
        if let Some(key) = find(value) {
            return Some(key);
        }
        if (name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization"))
            && let Some((_, decoded)) = crate::rules::basic_auth(value)
            && let Some(key) = find(&decoded)
        {
            return Some(key);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Metadata {
        Metadata {
            host: "api.example.test".into(),
            method: "POST".into(),
            target: "/v1?key=value".into(),
            headers: vec![],
            nonce: nonce(),
            keys: None,
        }
    }

    #[test]
    fn rejects_forged_placeholders_for_keys_outside_allowed_set() {
        let n = nonce();
        let allowed = vec!["KEY_A".to_string()];
        let ok_hdr = vec![(
            "authorization".into(),
            format!("Bearer {}", placeholder("KEY_A", &n)).into_bytes(),
        )];
        assert!(!contains_disallowed_placeholder("/", &ok_hdr, &n, &allowed));

        let forged_hdr = vec![(
            "authorization".into(),
            format!("Bearer {}", placeholder("KEY_B", &n)).into_bytes(),
        )];
        assert!(contains_disallowed_placeholder(
            "/",
            &forged_hdr,
            &n,
            &allowed
        ));

        let forged_query = format!("/v1?k={}", placeholder("KEY_B", &n));
        assert!(contains_disallowed_placeholder(
            &forged_query,
            &[],
            &n,
            &allowed
        ));

        assert!(contains_disallowed_placeholder(
            &forged_query.replace('_', "%5F"),
            &[],
            &n,
            &allowed
        ));

        let forged_basic = vec![(
            "authorization".into(),
            format!(
                "Basic {}",
                STANDARD.encode(format!("{}:", placeholder("KEY_B", &n)))
            )
            .into_bytes(),
        )];
        assert!(contains_disallowed_placeholder(
            "/",
            &forged_basic,
            &n,
            &allowed
        ));
    }

    #[test]
    fn rejects_routing_overrides_and_unsafe_methods() {
        for target in [
            "https://evil.test/",
            "//evil.test/",
            "evil.test:443",
            "/#fragment",
        ] {
            let mut meta = metadata();
            meta.target = target.into();
            assert!(meta.request().is_err(), "{target}");
        }
        for host in [
            "api.example.test:8443",
            "evil.test",
            "api.example.test@evil.test",
        ] {
            let mut meta = metadata();
            meta.headers.push(("host".into(), host.as_bytes().to_vec()));
            assert!(meta.request().is_err(), "{host}");
        }
        for method in ["CONNECT", "TRACE"] {
            let mut meta = metadata();
            meta.method = method.into();
            assert!(meta.request().is_err());
        }
        let mut meta = metadata();
        meta.nonce = "short".into();
        assert!(meta.request().is_err());
    }

    #[test]
    fn strips_transport_credentials_and_untrusted_framing() {
        let mut meta = metadata();
        meta.headers = [
            ("authorization", "Bearer placeholder"),
            ("proxy-authorization", "private"),
            ("connection", "x-remove"),
            ("x-remove", "private"),
            ("content-length", "999"),
            ("transfer-encoding", "chunked"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.as_bytes().to_vec()))
        .collect();
        let req = Metadata::decode(&meta.encode().unwrap())
            .unwrap()
            .request()
            .unwrap();
        assert_eq!(req.headers()["authorization"], "Bearer placeholder");
        assert_eq!(req.headers()["host"], "api.example.test");
        for name in [
            "proxy-authorization",
            "connection",
            "x-remove",
            "content-length",
            "transfer-encoding",
        ] {
            assert!(!req.headers().contains_key(name));
        }
    }

    #[test]
    fn requires_encrypted_transport_except_local_development() {
        assert!(Remote::new("https://enveil.test/proxy", fixed_token("token")).is_ok());
        assert!(Remote::new("http://127.0.0.1/proxy", fixed_token("token")).is_ok());
        assert!(Remote::new("http://enveil.test/proxy", fixed_token("token")).is_err());
        assert!(Remote::new("https://user:pass@enveil.test/proxy", fixed_token("token")).is_err());
    }

    #[tokio::test]
    async fn relay_redirects_never_replay_the_authentication_token() {
        use http_body_util::Empty;
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/proxy", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                assert_eq!(req.uri().path(), "/proxy", "redirect must not be followed");
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(307)
                        .header("location", "/steal-token")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let remote = Remote::new(&endpoint, fixed_token("private-token")).unwrap();
        let request = Request::builder()
            .uri("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let response = remote.send("api.example.test", request).await.unwrap();
        assert_eq!(response.status(), 307);
        assert_eq!(response.headers()["location"], "/steal-token");
        server.abort();
    }

    #[tokio::test]
    async fn the_relay_asks_for_a_token_per_request_and_once_more_when_refused() {
        use http_body_util::{Empty, Full};
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::sync::Mutex;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/proxy", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::<(String, Bytes)>::new()));
        let server_seen = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = server_seen.clone();
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let auth = req.headers()["authorization"].to_str().unwrap().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        seen.lock().unwrap().push((auth.clone(), body));
                        let response = match auth.as_str() {
                            // The server refusing the token.
                            "Bearer token-0" => {
                                Response::builder().status(401).header(REFUSED_HEADER, "1")
                            }
                            // An upstream 401, relayed: renewing would not help.
                            "Bearer token-2" => Response::builder().status(401),
                            _ => Response::builder().status(200),
                        };
                        Ok::<_, Infallible>(response.body(Empty::<Bytes>::new()).unwrap())
                    }
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });

        let asked = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let source_asked = asked.clone();
        let source: TokenSource = Arc::new(move |refused| {
            let mut asked = source_asked.lock().unwrap();
            let token = format!("token-{}", asked.len());
            asked.push(refused);
            Box::pin(async move { Ok(token) })
        });
        let remote = Remote::new(&endpoint, source).unwrap();
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/")
                .body(Full::new(Bytes::from_static(b"payload")))
                .unwrap()
        };

        let response = remote.send("api.example.test", request()).await.unwrap();
        assert_eq!(response.status(), 200);
        let response = remote.send("api.example.test", request()).await.unwrap();
        assert_eq!(response.status(), 401);

        assert_eq!(
            *asked.lock().unwrap(),
            vec![None, Some("token-0".to_string()), None],
            "one re-ask for the refusal, none for the upstream 401"
        );
        let seen = seen.lock().unwrap();
        let auths: Vec<&str> = seen.iter().map(|(auth, _)| auth.as_str()).collect();
        assert_eq!(
            auths,
            ["Bearer token-0", "Bearer token-1", "Bearer token-2"]
        );
        assert!(
            seen.iter().all(|(_, body)| body == "payload"),
            "the retry resends the body"
        );
        server.abort();
    }

    #[tokio::test]
    async fn an_approval_refusal_reaches_the_agent_and_is_reported_once() {
        use http_body_util::Empty;
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/proxy", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = service_fn(|_: Request<hyper::body::Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(403)
                            .header(APPROVAL_HEADER, "request-1")
                            .body(Full::new(Bytes::from_static(b"Approval needed")))
                            .unwrap(),
                    )
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        let remote = Remote::new(&endpoint, fixed_token("token")).unwrap();
        for _ in 0..2 {
            let request = Request::builder()
                .uri("/")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = remote.send("api.example.test", request).await.unwrap();
            assert_eq!(response.status(), 403);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "Approval needed");
        }
        assert_eq!(remote.approvals.lock().unwrap().len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn local_and_server_host_refusals_share_one_notice_per_key_and_host() {
        let remote = Remote::new("https://enveil.test/proxy", fixed_token("token")).unwrap();
        for (key, host) in [
            ("A", "one.test"),
            ("A", "one.test"),
            ("B", "one.test"),
            ("A", "two.test"),
        ] {
            let req = Request::builder()
                .header("x-secret", placeholder(key, &remote.nonce))
                .body(())
                .unwrap();
            let refusal = remote.refuse_unrelayed(host, &req).unwrap();
            let (parts, body) = refusal.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let response = Response::from_parts(parts, bytes.clone());
            let relayed = remote.noticed(response.into()).await.unwrap();
            assert_eq!(relayed.headers()[ERROR_HEADER], HOST_NOT_ALLOWED);
            assert_eq!(
                relayed.into_body().collect().await.unwrap().to_bytes(),
                bytes
            );
        }
        assert_eq!(remote.host_notices.lock().unwrap().len(), 3);

        let message = host_denied_message("REMOTE", "one.test");
        for _ in 0..2 {
            let response = Response::builder()
                .status(403)
                .header(ERROR_HEADER, HOST_NOT_ALLOWED)
                .body(serde_json::json!({"error": message, "reason": HOST_NOT_ALLOWED, "retryable": false}).to_string())
                .unwrap();
            remote.noticed(response.into()).await.unwrap();
        }
        let notices = remote.host_notices.lock().unwrap();
        assert_eq!(notices.len(), 4);
        assert!(notices.contains(&message));
    }

    #[tokio::test]
    async fn private_upstreams_are_refused_before_connecting() {
        let req = Request::builder()
            .uri("/")
            .body(reqwest::Body::from("unchanged"))
            .unwrap();
        let error = forward("localhost", req).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
