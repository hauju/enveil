//! End to end: a real HTTPS client, through the proxy, to an upstream that
//! reports what it received.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use enveil_proxy::{Ca, Event, Proxy, Rule, Upstream};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;

const PLACEHOLDER: &str = "__enveil_API_TOKEN_00112233aabbccdd__";
const VALUE: &str = "real-token/42";

/// A plain-HTTP upstream that echoes the request target and auth headers.
async fn upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let header = |name: &str| {
                        req.headers()
                            .get(name)
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default()
                    };
                    let body = format!(
                        "{} {}\n{}\n{}\n{}",
                        req.method(),
                        req.uri(),
                        header("authorization"),
                        header("proxy-authorization"),
                        header("host"),
                    );
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

struct Harness {
    client: reqwest::Client,
    events: Arc<Mutex<Vec<Event>>>,
}

async fn harness() -> Harness {
    let dir = std::env::temp_dir().join(format!("enveil-proxy-test-{}", rand::random::<u64>()));
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let rules = vec![Rule {
        key: "API_TOKEN".into(),
        placeholder: PLACEHOLDER.into(),
        value: VALUE.into(),
        hosts: vec!["api.example.test".into()],
        slots: enveil_core::proxy::LEGACY_SLOTS.map(String::from).into(),
    }];
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let (addr, _handle) = Proxy::bind_with(
        ca.clone(),
        rules,
        move |event| sink.lock().unwrap().push(event),
        Upstream::Plain(upstream().await),
    )
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        // Proxy credentials, so a test can check they stop at the proxy.
        .proxy(
            reqwest::Proxy::all(format!("http://{addr}"))
                .unwrap()
                .basic_auth("agent", "unused"),
        )
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .build()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    Harness { client, events }
}

async fn get(client: &reqwest::Client, url: &str, authorization: &str) -> Vec<String> {
    let response = client
        .get(url)
        .header("authorization", authorization)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response
        .text()
        .await
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

#[tokio::test]
async fn an_allowed_host_receives_the_value() {
    let h = harness().await;
    let seen = get(
        &h.client,
        &format!("https://api.example.test/v1/thing?token={PLACEHOLDER}"),
        &format!("Bearer {PLACEHOLDER}"),
    )
    .await;

    assert_eq!(seen[0], "GET /v1/thing?token=real-token%2F42");
    assert_eq!(seen[1], format!("Bearer {VALUE}"));
    assert_eq!(seen[3], "api.example.test");
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![Event::Injected {
            key: "API_TOKEN".into(),
            method: "GET".into(),
            host: "api.example.test".into(),
            path: "/v1/thing".into(),
        }]
    );
}

#[tokio::test]
async fn another_host_receives_only_the_placeholder() {
    let h = harness().await;
    let seen = get(
        &h.client,
        "https://evil.example.test/collect",
        &format!("Bearer {PLACEHOLDER}"),
    )
    .await;

    assert_eq!(seen[1], format!("Bearer {PLACEHOLDER}"));
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![Event::Blocked {
            key: "API_TOKEN".into(),
            host: "evil.example.test".into(),
        }]
    );
}

#[tokio::test]
async fn a_host_header_naming_another_host_is_refused() {
    let h = harness().await;
    for host in ["evil.example.test", "api.example.test:8443"] {
        let response = h
            .client
            .get("https://api.example.test/collect")
            .header("host", host)
            .header("authorization", format!("Bearer {PLACEHOLDER}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "Host: {host}");
    }
    assert!(h.events.lock().unwrap().is_empty());

    // Case and an explicit default port still name the same host.
    for host in ["API.example.test", "api.example.test:443"] {
        let response = h
            .client
            .get("https://api.example.test/ok")
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "Host: {host}");
    }
}

#[tokio::test]
async fn basic_auth_is_substituted_inside_the_encoding() {
    let h = harness().await;
    let encoded = STANDARD.encode(format!("user:{PLACEHOLDER}"));
    let seen = get(
        &h.client,
        "https://api.example.test/",
        &format!("Basic {encoded}"),
    )
    .await;

    let sent = STANDARD
        .decode(seen[1].strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(sent, format!("user:{VALUE}").into_bytes());
}

#[tokio::test]
async fn plain_http_is_forwarded_without_substitution() {
    let h = harness().await;
    let seen = get(
        &h.client,
        "http://api.example.test/plain",
        &format!("Bearer {PLACEHOLDER}"),
    )
    .await;

    assert_eq!(seen[0], "GET /plain");
    assert_eq!(seen[1], format!("Bearer {PLACEHOLDER}"));
    assert_eq!(seen[2], "", "proxy credentials are not forwarded");
    assert!(h.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_request_that_is_not_for_a_proxy_is_refused() {
    // Origin-form straight at the proxy, as if it were a web server.
    let dir = std::env::temp_dir().join(format!("enveil-proxy-test-{}", rand::random::<u64>()));
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let (addr, _handle) = Proxy::bind(ca, vec![], |_| {}).await.unwrap();
    let response = reqwest::get(format!("http://{addr}/")).await.unwrap();
    assert_eq!(response.status(), 400);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_proxy_will_not_reach_a_private_address() {
    let dir = std::env::temp_dir().join(format!("enveil-proxy-test-{}", rand::random::<u64>()));
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let (addr, _handle) = Proxy::bind(ca, vec![], |_| {}).await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .build()
        .unwrap();
    let response = client
        .get("http://127.0.0.1:9/latest/meta-data")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn remote_adapter_sends_placeholders_and_streams_without_waiting_for_completion() {
    use enveil_proxy::relay::{METADATA_HEADER, Metadata, Remote};
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/proxy", listener.local_addr().unwrap());
    let (chunks, rx) = tokio::sync::mpsc::channel::<Bytes>(2);
    let rx = Arc::new(tokio::sync::Mutex::new(Some(rx)));
    let (seen, mut received) = tokio::sync::mpsc::channel(1);
    let relay = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(move |req: Request<hyper::body::Incoming>| {
            let seen = seen.clone();
            let rx = rx.clone();
            async move {
                assert_eq!(req.headers()["authorization"], "Bearer proxy-only-token");
                let meta =
                    Metadata::decode(req.headers()[METADATA_HEADER].to_str().unwrap()).unwrap();
                let body = req.into_body().collect().await.unwrap().to_bytes();
                seen.send((meta, body)).await.unwrap();
                let receiver = rx.lock().await.take().unwrap();
                let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
                    receiver
                        .recv()
                        .await
                        .map(|bytes| (Ok::<_, Infallible>(Frame::data(bytes)), receiver))
                });
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(StreamBody::new(stream))
                        .unwrap(),
                )
            }
        });
        http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let remote = Remote::new(
        &endpoint,
        enveil_proxy::relay::fixed_token("proxy-only-token"),
    )
    .unwrap();
    let placeholder = enveil_proxy::relay::placeholder("API_TOKEN", &remote.nonce);
    let dir = std::env::temp_dir().join(format!("enveil-remote-test-{}", rand::random::<u64>()));
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let hosts = ["api.example.test".to_string()].into();
    let (addr, proxy) = Proxy::bind_remote(ca.clone(), remote, hosts).await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .build()
        .unwrap();
    chunks
        .send(Bytes::from_static(b"data: first\n\n"))
        .await
        .unwrap();
    let mut response = client
        .post("https://api.example.test/v1/stream")
        .header("authorization", format!("Bearer {placeholder}"))
        .body("body stays unchanged")
        .send()
        .await
        .unwrap();
    let (meta, body) = received.recv().await.unwrap();
    assert_eq!(meta.host, "api.example.test");
    assert_eq!(meta.target, "/v1/stream");
    assert_eq!(
        meta.request().unwrap().headers()["authorization"],
        format!("Bearer {placeholder}")
    );
    assert_eq!(body, "body stays unchanged");
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), response.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first, "data: first\n\n");
    chunks
        .send(Bytes::from_static(b"data: second\n\n"))
        .await
        .unwrap();
    drop(chunks);
    assert_eq!(response.text().await.unwrap(), "data: second\n\n");
    proxy.abort();
    relay.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn remote_adapter_relays_only_allowed_hosts() {
    use enveil_proxy::relay::{METADATA_HEADER, Metadata, Remote};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/proxy", listener.local_addr().unwrap());
    let relayed = Arc::new(Mutex::new(Vec::new()));
    let log = relayed.clone();
    let relay = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let log = log.clone();
                    async move {
                        let meta =
                            Metadata::decode(req.headers()[METADATA_HEADER].to_str().unwrap())
                                .unwrap();
                        log.lock().unwrap().push(meta.host);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("relayed"))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let remote = Remote::new(
        &endpoint,
        enveil_proxy::relay::fixed_token("proxy-only-token"),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("enveil-remote-test-{}", rand::random::<u64>()));
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let (addr, proxy) = Proxy::bind_remote_with(
        ca.clone(),
        remote,
        ["api.example.test".to_string()].into(),
        Upstream::Plain(upstream().await),
    )
    .await
    .unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .build()
        .unwrap();

    // An unlisted host, or a listed one on another port, goes straight upstream.
    for url in [
        "https://github.example.test/repo",
        "https://api.example.test:8443/other",
    ] {
        let seen = get(&client, url, &format!("Bearer {PLACEHOLDER}")).await;
        assert_eq!(seen[1], format!("Bearer {PLACEHOLDER}"), "{url}");
    }
    assert!(relayed.lock().unwrap().is_empty());

    let response = client
        .get("https://api.example.test/v1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "relayed");
    assert_eq!(
        *relayed.lock().unwrap(),
        vec!["api.example.test".to_string()]
    );

    proxy.abort();
    relay.abort();
    std::fs::remove_dir_all(dir).unwrap();
}
