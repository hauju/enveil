use axum::{
    Json, Router,
    http::StatusCode,
    routing::{get, put},
};
use serde_json::{Value, json};

#[tokio::test]
async fn hosts_never_splits_an_approval_and_rules_edit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut writes) = tokio::sync::mpsc::unbounded_channel();
    let router = Router::new()
        .route(
            "/api/v1/projects/shop/environments/dev/secrets",
            get(|| async { Json(json!([{"key":"TOKEN", "proxy_hosts":["old.example.test"]}])) }),
        )
        .fallback(put(
            move |uri: axum::http::Uri, Json(body): Json<Value>| async move {
                tx.send((uri.path().to_owned(), body.clone())).unwrap();
                if body["hosts"] == json!(["legacy.example.test"]) {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::NO_CONTENT
                }
            },
        ));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let run = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_enveil"));
        cmd.env("ENVEIL_TOKEN", "evl_test")
            .env("NO_PROXY", "127.0.0.1")
            .args([
                "--server", &base, "-p", "shop", "-e", "dev", "hosts", "TOKEN", "--json",
            ])
            .args(args);
        async move { cmd.output().await.unwrap() }
    };
    assert!(run(&[]).await.status.success());
    assert!(writes.try_recv().is_err());
    let rule = "GET api.example.test/status";
    for (args, endpoint, expected, success) in [
        (
            vec![rule, "--approval", "on"],
            "proxy-settings",
            json!({"hosts":[rule],"required":true}),
            true,
        ),
        (
            vec!["--clear", "--approval", "off"],
            "proxy-settings",
            json!({"hosts":[],"required":false}),
            true,
        ),
        (
            vec!["legacy.example.test", "--approval", "on"],
            "proxy-settings",
            json!({"hosts":["legacy.example.test"],"required":true}),
            false,
        ),
        (vec![rule], "proxy-hosts", json!({"hosts":[rule]}), true),
        (
            vec!["--approval", "on"],
            "proxy-approval",
            json!({"required":true}),
            true,
        ),
    ] {
        let output = run(&args).await;
        assert_eq!(
            output.status.success(),
            success,
            "{args:?}: {:?}",
            output.stderr
        );
        assert_eq!(
            writes.try_recv().unwrap(),
            (
                format!("/api/v1/projects/shop/secrets/TOKEN/{endpoint}"),
                expected
            )
        );
        assert!(writes.try_recv().is_err());
        if !success {
            assert!(output.stdout.is_empty());
        }
    }
    server.abort();
}
