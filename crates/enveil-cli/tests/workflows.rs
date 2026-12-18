use std::io::Write;
use std::process::{Command, Stdio};

use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_previews_import_and_diagnostics_use_metadata() {
    let app = Router::new()
        .route(
            "/api/v1/whoami",
            get(|| async {
                Json(json!({
                    "kind":"user", "via":"api_key", "id":"user", "org":{"id":"org","name":"Demo"}
                }))
            }),
        )
        .route(
            "/api/v1/projects",
            get(|| async { Json(json!([{"name":"App","slug":"app"}])) }),
        )
        .route(
            "/api/v1/projects/app/environments",
            get(|| async {
                Json(json!([
                    {"name":"Development","slug":"dev"}, {"name":"Production","slug":"prod"}
                ]))
            }),
        )
        .route(
            "/api/v1/projects/app/environments/dev/export",
            get(|| async { "SHARED=remote-fixture" }),
        )
        .route(
            "/api/v1/projects/app/environments/dev/secrets",
            get(|| async {
                Json(json!([
                    {"key":"SHARED"},
                    {"key":"DEV_ONLY","proxy_hosts":["example.test"],"proxy_slots":["auth","query"]}
                ]))
            }),
        )
        .route(
            "/api/v1/projects/app/secrets/DEV_ONLY/proxy-slots",
            axum::routing::put(|Json(body): Json<Value>| async move {
                assert_eq!(body, json!({"slots":["auth","header:x-key"]}));
                axum::http::StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/api/v1/projects/app/environments/prod/secrets",
            get(|| async { Json(json!([{"key":"PROD_ONLY"}, {"key":"SHARED"}])) }),
        );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "SHARED=local-fixture").unwrap();
    let run = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_enveil"))
            .current_dir(dir.path())
            .env("ENVEIL_TOKEN", "test-token")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        for sensitive in ["test-token", "local-fixture", "remote-fixture"] {
            assert!(!stdout.contains(sensitive) && !stderr.contains(sensitive));
        }
        assert!(out.status.success(), "{stderr}");
        stdout
    };
    let setup = run(&["setup", "--server", &url], b"app\n\ny\nn\n");
    assert!(setup.contains("update SHARED"));
    let file = std::fs::read_to_string(dir.path().join(".enveil.toml")).unwrap();
    assert!(file.contains("project = \"app\"") && !file.contains("test-token"));
    let doctor: Value = serde_json::from_str(&run(&["doctor", "--json"], b"")).unwrap();
    assert_eq!(doctor["visible_keys"], 2);
    assert_eq!(doctor["proxy_keys"], 1);
    let list = run(&["list"], b"");
    assert_eq!(list.lines().next(), Some("SHARED"));
    assert!(list.contains("(inject: auth,query)"));
    assert!(run(&["hosts", "DEV_ONLY"], b"").contains("Injection slots: auth, query"));
    let saved: Value = serde_json::from_str(&run(
        &[
            "hosts",
            "DEV_ONLY",
            "--inject",
            "auth,header:X-Key,auth",
            "--json",
        ],
        b"",
    ))
    .unwrap();
    assert_eq!(saved["proxy_slots"], json!(["auth", "header:x-key"]));
    let diff: Value = serde_json::from_str(&run(&["diff", "dev", "prod", "--json"], b"")).unwrap();
    assert_eq!(diff["only_in_from"], json!(["DEV_ONLY"]));
    assert_eq!(diff["only_in_to"], json!(["PROD_ONLY"]));
    server.abort();
}
