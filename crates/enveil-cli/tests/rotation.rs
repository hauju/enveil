use axum::{Json, Router, http::StatusCode, routing::put};
use serde_json::{Value, json};

#[tokio::test]
async fn set_with_hosts_uses_one_request_even_when_the_server_is_too_old() {
    for status in [StatusCode::OK, StatusCode::NOT_FOUND] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let router = Router::new().fallback(put(
            move |uri: axum::http::Uri, Json(body): Json<Value>| async move {
                tx.send((uri.path().to_owned(), body)).unwrap();
                (status, Json(json!({"version": 2})))
            },
        ));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_enveil"))
            .env("ENVEIL_TOKEN", "evl_test")
            .env("NO_PROXY", "127.0.0.1")
            .args([
                "--server",
                &base,
                "-p",
                "shop",
                "-e",
                "dev",
                "set",
                "TOKEN",
                "fixture-value",
                "--hosts",
                "GET api.example.test/status",
                "--no-expiry",
            ])
            .output()
            .await
            .unwrap();
        server.abort();
        assert_eq!(output.status.success(), status.is_success());
        assert_eq!(
            requests.try_recv().unwrap(),
            (
                "/api/v1/projects/shop/environments/dev/secrets/TOKEN/with-proxy-hosts".to_owned(),
                json!({"value": "fixture-value", "proxy_hosts": ["GET api.example.test/status"], "expires_at": null})
            )
        );
        assert!(requests.try_recv().is_err());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-value"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-value"));
    }
}
