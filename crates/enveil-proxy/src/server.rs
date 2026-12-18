//! The proxy itself: an HTTP/1.1 forward proxy on loopback that terminates
//! TLS for `CONNECT` tunnels so it can substitute placeholders.

use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HOST, HeaderMap, HeaderValue};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::ca::Ca;
use crate::netguard;
use crate::relay::ERROR_HEADER;
use crate::rules::{Rule, rewrite};

type Body = UnsyncBoxBody<Bytes, io::Error>;

/// Something the proxy did that the person running it should see. Carries
/// key names and hosts, never a value or a query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Injected {
        key: String,
        method: String,
        host: String,
        path: String,
    },
    Blocked {
        key: String,
        host: String,
    },
}

/// Where requests go. Only tests replace the default.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum Upstream {
    /// The host the client asked for, through [`netguard`].
    Internet,
    /// Every request, intercepted or not, to one plain-HTTP address.
    Plain(SocketAddr),
}

struct Shared {
    ca: Arc<Ca>,
    rules: Vec<Rule>,
    on_event: Box<dyn Fn(Event) + Send + Sync>,
    upstream: Upstream,
    tls: TlsConnector,
    /// The server relay and the allowed hosts it serves; other hosts pass
    /// through locally.
    remote: Option<(crate::relay::Remote, HashSet<String>)>,
}

pub struct Proxy;

impl Proxy {
    /// Listen on a free loopback port and serve until the handle is aborted.
    pub async fn bind(
        ca: Arc<Ca>,
        rules: Vec<Rule>,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        Self::bind_with(ca, rules, on_event, Upstream::Internet).await
    }

    #[doc(hidden)]
    pub async fn bind_with(
        ca: Arc<Ca>,
        rules: Vec<Rule>,
        on_event: impl Fn(Event) + Send + Sync + 'static,
        upstream: Upstream,
    ) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        Self::start(ca, rules, on_event, upstream, None).await
    }

    /// Local TLS adapter; only the remote server has secret values. Requests
    /// to `hosts` on 443 are relayed. Other destinations may not carry placeholders.
    pub async fn bind_remote(
        ca: Arc<Ca>,
        remote: crate::relay::Remote,
        hosts: HashSet<String>,
    ) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        Self::bind_remote_with(ca, remote, hosts, Upstream::Internet).await
    }

    #[doc(hidden)]
    pub async fn bind_remote_with(
        ca: Arc<Ca>,
        remote: crate::relay::Remote,
        hosts: HashSet<String>,
        upstream: Upstream,
    ) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        Self::start(ca, vec![], |_| {}, upstream, Some((remote, hosts))).await
    }

    async fn start(
        ca: Arc<Ca>,
        rules: Vec<Rule>,
        on_event: impl Fn(Event) + Send + Sync + 'static,
        upstream: Upstream,
        remote: Option<(crate::relay::Remote, HashSet<String>)>,
    ) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];

        let shared = Arc::new(Shared {
            ca,
            remote,
            rules,
            on_event: Box::new(on_event),
            upstream,
            tls: TlsConnector::from(Arc::new(client)),
        });

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let shared = shared.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req| handle(shared.clone(), req));
                    // Errors here are a client hanging up; nothing to report.
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Ok((addr, handle))
    }
}

/// ring explicitly, rather than the process default, which is ambiguous when
/// another crate in the build enables aws-lc-rs.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        let Some((host, port)) = req
            .uri()
            .authority()
            .map(|a| (a.host().to_ascii_lowercase(), a.port_u16().unwrap_or(443)))
        else {
            return Ok(text(
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "CONNECT needs host:port",
            ));
        };
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let _ = tunnel(shared, TokioIo::new(upgraded), host, port).await;
            }
        });
        return Ok(Response::new(empty()));
    }

    // Plain HTTP never goes to the relay.
    if req.uri().scheme() == Some(&hyper::http::uri::Scheme::HTTP)
        && let Some(host) = req.uri().host().map(str::to_ascii_lowercase)
    {
        if let Some((remote, _)) = &shared.remote
            && let Some(refusal) = remote.refuse_unrelayed(&host, &req)
        {
            return Ok(refusal);
        }
        let port = req.uri().port_u16().unwrap_or(80);
        let (mut parts, body) = req.into_parts();
        parts.uri = origin_form(&parts.uri);
        strip_hop_by_hop(&mut parts.headers);
        return Ok(send(
            &shared,
            &host,
            port,
            false,
            Request::from_parts(parts, body),
        )
        .await);
    }

    Ok(text(
        StatusCode::BAD_REQUEST,
        "validation_failed",
        "This is a forward proxy: use CONNECT or an absolute http:// URL",
    ))
}

/// Terminate TLS with a certificate for `host` and serve the requests inside.
async fn tunnel(
    shared: Arc<Shared>,
    client: TokioIo<hyper::upgrade::Upgraded>,
    host: String,
    port: u16,
) -> io::Result<()> {
    let leaf = shared.ca.leaf_for(&host)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(leaf)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(config)).accept(client).await?;

    let service = service_fn(move |req| {
        let shared = shared.clone();
        let host = host.clone();
        async move { Ok::<_, Infallible>(intercept(&shared, &host, port, req).await) }
    });
    http1::Builder::new()
        .serve_connection(TokioIo::new(tls), service)
        .await
        .map_err(io::Error::other)
}

/// One request inside a tunnel: substitute, report, forward.
async fn intercept(
    shared: &Shared,
    host: &str,
    port: u16,
    req: Request<Incoming>,
) -> Response<Body> {
    let relay = match &shared.remote {
        Some((remote, hosts)) if port == 443 && hosts.contains(host) => Some(remote),
        Some((remote, _)) => {
            if let Some(refusal) = remote.refuse_unrelayed(host, &req) {
                return refusal;
            }
            None
        }
        None => None,
    };
    let (mut parts, body) = req.into_parts();
    // Rules are checked against the CONNECT host. A request naming another one
    // would reach an upstream that routes by `Host` (a CDN, a shared ingress)
    // carrying values under a name no rule allows.
    let header = parts.headers.get(HOST).map(|value| {
        value
            .to_str()
            .ok()
            .and_then(|v| v.parse::<Authority>().ok())
    });
    let absolute = parts.uri.authority().cloned().map(Some);
    if [header, absolute]
        .into_iter()
        .flatten()
        .any(|named| !names_tunnel(named.as_ref(), host, port))
    {
        return text(
            StatusCode::BAD_REQUEST,
            "validation_failed",
            "Host does not match the tunnel",
        );
    }

    // Only allowed hosts go to the server; with no local rules, the rest pass
    // through below without substitution.
    if let Some(remote) = relay {
        parts.uri = origin_form(&parts.uri);
        return remote
            .send(host, Request::from_parts(parts, body))
            .await
            .unwrap_or_else(|_| {
                text(
                    StatusCode::BAD_GATEWAY,
                    "bad_gateway",
                    "Server proxy unavailable",
                )
            });
    }

    let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let Ok(out) = rewrite(host, target, &parts.headers, &shared.rules) else {
        return text(
            StatusCode::FORBIDDEN,
            "proxy_slot_denied",
            "Injection slot not allowed",
        );
    };

    for key in out.applied {
        (shared.on_event)(Event::Injected {
            key,
            method: parts.method.to_string(),
            host: host.to_string(),
            // The path only: a query string can carry the injected value.
            path: parts.uri.path().to_string(),
        });
    }
    for key in out.blocked {
        (shared.on_event)(Event::Blocked {
            key,
            host: host.to_string(),
        });
    }

    let Ok(uri) = out.path_and_query.parse::<Uri>() else {
        return text(
            StatusCode::BAD_REQUEST,
            "validation_failed",
            "Unparseable request target",
        );
    };
    parts.uri = uri;
    parts.headers = out.headers;
    strip_hop_by_hop(&mut parts.headers);
    if !parts.headers.contains_key(HOST)
        && let Ok(value) = HeaderValue::from_str(host)
    {
        parts.headers.insert(HOST, value);
    }
    send(shared, host, port, true, Request::from_parts(parts, body)).await
}

/// Whether a request's `Host`, or its absolute-form authority, names the
/// tunnel's own host and port. An unparseable one names nothing.
fn names_tunnel(named: Option<&Authority>, host: &str, port: u16) -> bool {
    named
        .is_some_and(|a| a.host().eq_ignore_ascii_case(host) && a.port_u16().unwrap_or(443) == port)
}

/// Forward a request upstream and stream the response back.
async fn send(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    req: Request<Incoming>,
) -> Response<Body> {
    let response = match shared.upstream {
        Upstream::Plain(addr) => match TcpStream::connect(addr).await {
            Ok(tcp) => exchange(tcp, req).await,
            Err(error) => Err(error),
        },
        Upstream::Internet => match netguard::resolve(host, port).await {
            Err(error) => Err(error),
            Ok(addr) => match TcpStream::connect(addr).await {
                Err(error) => Err(error),
                Ok(tcp) if !tls => exchange(tcp, req).await,
                Ok(tcp) => match ServerName::try_from(host.to_string()) {
                    Err(error) => Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
                    // SNI and certificate checks use the name; the socket is
                    // already on the address netguard approved.
                    Ok(name) => match shared.tls.connect(name, tcp).await {
                        Ok(stream) => exchange(stream, req).await,
                        Err(error) => Err(error),
                    },
                },
            },
        },
    };

    match response {
        Ok(response) => {
            let (mut parts, body) = response.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.headers.remove(ERROR_HEADER);
            Response::from_parts(parts, body.map_err(io::Error::other).boxed_unsync())
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => text(
            StatusCode::FORBIDDEN,
            "proxy_address_not_allowed",
            &error.to_string(),
        ),
        Err(error) => text(
            StatusCode::BAD_GATEWAY,
            "bad_gateway",
            &format!("enveil proxy: {host}: {error}"),
        ),
    }
}

/// One request over a fresh HTTP/1.1 connection.
async fn exchange<IO>(io: IO, req: Request<Incoming>) -> io::Result<Response<Incoming>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    // Drives the connection until the response body has been read.
    tokio::spawn(conn);
    sender.send_request(req).await.map_err(io::Error::other)
}

/// Headers that describe one hop and must not be forwarded, plus the proxy's
/// own credentials, which are for this proxy and nobody upstream.
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in connection_headers(headers) {
        headers.remove(name.as_str());
    }
    for &name in enveil_core::proxy::HOP_BY_HOP {
        headers.remove(name);
    }
}

pub(crate) fn connection_headers(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

fn origin_form(uri: &Uri) -> Uri {
    uri.path_and_query()
        .map_or("/", |p| p.as_str())
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"))
}

fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn text(status: StatusCode, reason: &'static str, message: &str) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from(format!("{message}\n")))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(ERROR_HEADER, HeaderValue::from_static(reason));
    response
}

/// Always the certificate for the host named in `CONNECT`, whatever SNI says.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}
