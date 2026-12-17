//! A proxy-only caller can discover rules using just the proxy manifest.
use axum::{Json, Router, routing::get};
use serde_json::json;

#[tokio::test]
async fn discovery_uses_only_metadata_and_prints_known_fields() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new().route(
        "/api/v1/projects/shop/environments/dev/proxy",
        get(|| async {
            Json(json!([{
                "key":"TOKEN", "proxy_hosts":["api.example.test"],
                "proxy_rules":["GET api.example.test/status"], "proxy_approval":true,
                "value":"must-never-print", "note":"private"
            }, {
                "key":"LEGACY", "proxy_hosts":["older.example.test"]
            }]))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    for json in [true, false] {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_enveil"));
        cmd.env("ENVEIL_TOKEN", "evl_test")
            .env("NO_PROXY", "127.0.0.1")
            .args(["--server", &base, "-p", "shop", "-e", "dev", "capabilities"]);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().await.unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("must-never-print") && !text.contains("private"));
        assert!(output.stderr.is_empty());
        if json {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                json!([{
                    "key":"TOKEN", "proxy_hosts":["api.example.test"],
                    "proxy_rules":["GET api.example.test/status"], "proxy_approval":true
                }, {
                    "key":"LEGACY", "proxy_hosts":["older.example.test"],
                    "proxy_rules":null, "proxy_approval":null
                }])
            );
        } else {
            assert_eq!(
                text,
                "TOKEN  → GET api.example.test/status (machine approval required)\nLEGACY  → older.example.test (approval unknown)\n"
            );
        }
    }
    server.abort();
}

#[tokio::test]
async fn doctor_counts_proxy_keys_without_read_access() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/api/v1/whoami", get(|| async {
            Json(json!({
                "kind":"machine", "id":"agent", "via":"api_key", "org":{"id":"org","name":"Demo"},
                "scopes":[{"project":"shop","environment":"dev","capability":"proxy"}]
            }))
        }))
        .route("/api/v1/projects/shop/environments/dev/proxy", get(|| async {
            Json(json!([{"key":"TOKEN","proxy_hosts":["api.example.test"],
                "proxy_rules":["GET api.example.test/status", "POST api.example.test/check"]}]))
        }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_enveil"))
        .env("ENVEIL_TOKEN", "evl_test")
        .env("NO_PROXY", "127.0.0.1")
        .args([
            "--server", &base, "-p", "shop", "-e", "dev", "doctor", "--json",
        ])
        .output()
        .await
        .unwrap();
    server.abort();
    assert!(output.status.success(), "{:?}", output.stderr);
    let doctor: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doctor["proxy_only"], true);
    assert_eq!(doctor["visible_keys"], 1);
    assert_eq!(doctor["proxy_keys"], 1);
}
