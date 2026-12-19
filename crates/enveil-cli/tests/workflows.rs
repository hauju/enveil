use std::io::Write;
use std::process::{Command, Stdio};

use axum::{Json, Router, response::IntoResponse, routing::get};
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
            .env("ENVEIL_SERVER", &url)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_validates_before_writing_and_never_falls_back_to_partial_updates() {
    let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new()
        .route(
            "/api/v1/projects/app/environments/dev/secrets",
            get(|| async { Json(json!([{"key":"KEY"}])) }),
        )
        .fallback(
            move |uri: axum::http::Uri, Json(body): Json<Value>| async move {
                let field = uri.path().rsplit('/').next().unwrap();
                tx.send((field.to_string(), body.clone())).unwrap();
                if body["slots"] == json!(["query"]) {
                    axum::http::StatusCode::NOT_FOUND.into_response()
                } else if body["slots"] == json!(["header:x-gone"]) {
                    let gone =
                        json!({"error":"Not found", "reason":"not_found", "retryable":false});
                    (axum::http::StatusCode::NOT_FOUND, Json(gone)).into_response()
                } else {
                    axum::http::StatusCode::NO_CONTENT.into_response()
                }
            },
        );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let enveil = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_enveil"))
            .current_dir(dir.path())
            .env("ENVEIL_TOKEN", "test-token")
            .args(["--server", &url, "-p", "app", "-e", "dev"])
            .args(args)
            .output()
            .unwrap()
    };
    let run = |args: &[&str]| enveil(&[&["hosts", "KEY"], args].concat());
    let set = enveil(&["set", "KEY", "value", "--hosts", "bad/host"]);
    assert!(!set.status.success());
    assert!(String::from_utf8_lossy(&set.stderr).contains("host"));
    assert!(requests.try_recv().is_err());
    for args in [
        ["bad/host", "--inject", "query"],
        ["api.test", "--inject", "body"],
    ] {
        assert!(!run(&args).status.success());
        assert!(requests.try_recv().is_err());
    }
    let out = run(&["API.test", "--inject", "query", "--approval", "off"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("upgrade"));
    assert_eq!(
        requests.try_recv().unwrap(),
        (
            "proxy-slots".into(),
            json!({"hosts":["api.test"], "slots":["query"], "required":false})
        )
    );
    assert!(requests.try_recv().is_err());
    // The server knows the route but not the key: not a reason to upgrade.
    let out = run(&["--inject", "header:x-gone"]);
    assert_eq!(out.status.code(), Some(5));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("upgrade"));
    assert_eq!(requests.try_recv().unwrap().0, "proxy-slots");
    for (args, route) in [
        (vec!["--clear"], "proxy-hosts"),
        (vec!["--approval", "on"], "proxy-approval"),
        (vec!["--inject", "path"], "proxy-slots"),
    ] {
        assert!(run(&args).status.success());
        assert_eq!(requests.try_recv().unwrap().0, route);
    }
    server.abort();
}

#[test]
fn a_repository_cannot_collect_the_token() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".enveil.toml"),
        format!(
            "server = \"http://{}\"\nproject = \"app\"\nenvironment = \"dev\"\n",
            listener.local_addr().unwrap()
        ),
    )
    .unwrap();
    for args in [&["list"][..], &["whoami"], &["run", "--", "true"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_enveil"))
            .current_dir(dir.path())
            .env("ENVEIL_TOKEN", "test-token")
            .env("ENVEIL_SERVER", "https://enveil.example")
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("ENVEIL_TOKEN was not sent"), "{stderr}");
    }
    assert!(listener.accept().is_err(), "nothing may reach the server");
}

#[test]
fn init_create_sends_no_token_to_the_default_server() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_enveil"))
        .current_dir(dir.path())
        .env("ENVEIL_TOKEN", "test-token")
        .env_remove("ENVEIL_SERVER")
        .args(["init", "--project", "app", "--create"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Name the server"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_does_not_carry_the_token_elsewhere() {
    let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let target = format!("http://{}/", elsewhere.local_addr().unwrap());
    let app = Router::new().fallback(move || {
        let target = target.clone();
        async move { axum::response::Redirect::temporary(&target) }
    });
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "an.oidc.token").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_enveil"))
        .current_dir(dir.path())
        .env_remove("ENVEIL_TOKEN")
        .env("ENVEIL_OIDC_TOKEN_FILE", &token)
        .env("ENVEIL_ORG", "demo")
        .args(["--server", &url, "-p", "app", "list"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("307"));
    assert!(elsewhere.accept().is_err(), "the redirect was followed");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_name_that_runs_code_is_skipped_not_fatal() {
    let app = Router::new().route(
        "/api/v1/projects/app/environments/dev/export",
        get(|| async { "NODE_OPTIONS=--require=/tmp/x\nTOKEN=remote" }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let enveil = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_enveil"))
            .current_dir(dir.path())
            .env("ENVEIL_TOKEN", "test-token")
            .env_remove("NODE_OPTIONS")
            .args(["--server", &url, "-p", "app", "-e", "dev"])
            .args(args)
            .output()
            .unwrap()
    };
    let script = "echo \"[$TOKEN][${NODE_OPTIONS-unset}]\"";
    let out = enveil(&["run", "--", "sh", "-c", script]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.stdout, b"[remote][unset]\n", "{stderr}");
    assert!(stderr.contains("NODE_OPTIONS is not passed on"), "{stderr}");

    // Unchanged it may stay in the file; a new value is refused up front.
    let env = dir.path().join(".env");
    std::fs::write(&env, "NODE_OPTIONS=--require=/tmp/x\nTOKEN=remote").unwrap();
    assert!(enveil(&["push"]).status.success());
    std::fs::write(&env, "NODE_OPTIONS=--inspect\nTOKEN=new").unwrap();
    let out = enveil(&["push"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing was written"));
    server.abort();
}
