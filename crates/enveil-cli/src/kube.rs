//! `enveil k8s-sync`: one environment into one Kubernetes Secret, from a pod.
//!
//! Talks to the API server directly with the pod's own service account,
//! rather than through a Kubernetes client crate or `kubectl`: three requests
//! (read the Secret, replace it, patch a Deployment) do not justify either a
//! large dependency or a second binary in the image.
//!
//! Values exist only in memory and in the request body. Nothing here prints
//! one or writes one to disk; what is reported is key names.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde_json::{Value, json};

/// Where a pod finds its service account token, CA and namespace.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// The pod-template annotation recording which version of a Secret a
/// Deployment was last rolled for. Keyed by the Secret's name, so one
/// Deployment can consume several synced Secrets.
fn annotation(secret: &str) -> String {
    format!("enveil/{secret}")
}

pub struct Kube {
    http: reqwest::Client,
    base: String,
    token: String,
    namespace: String,
}

impl Kube {
    /// The API server and credentials of the pod this runs in.
    pub fn in_cluster() -> Result<Self> {
        let (Ok(host), Ok(port)) = (
            std::env::var("KUBERNETES_SERVICE_HOST"),
            std::env::var("KUBERNETES_SERVICE_PORT"),
        ) else {
            bail!(
                "KUBERNETES_SERVICE_HOST is not set: `k8s-sync` runs inside a pod and uses its \
                 service account."
            );
        };
        let read = |name: &str| {
            let path = format!("{SERVICE_ACCOUNT}/{name}");
            std::fs::read(&path).with_context(|| format!("reading {path}"))
        };
        let ca = reqwest::Certificate::from_pem(&read("ca.crt")?)
            .context("parsing the cluster CA certificate")?;
        let text = |name: &str| -> Result<String> {
            Ok(String::from_utf8(read(name)?)
                .with_context(|| format!("{SERVICE_ACCOUNT}/{name} is not UTF-8"))?
                .trim()
                .to_string())
        };
        // An IPv6 service address needs brackets in a URL.
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let http = reqwest::Client::builder()
            .user_agent(concat!("enveil-cli/", env!("CARGO_PKG_VERSION")))
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        Ok(Self {
            http,
            base: format!("https://{host}:{port}"),
            token: text("token")?,
            namespace: text("namespace")?,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    async fn send(&self, request: reqwest::RequestBuilder, what: &str) -> Result<Value> {
        let response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("{what}: the API server did not answer"))?;
        let status = response.status();
        // A Status object: its message names the object and the refusal, never
        // a value.
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let message = body["message"].as_str().unwrap_or("no message");
            bail!("{what}: {status}: {message}");
        }
        Ok(body)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn secret_url(&self, name: &str) -> String {
        self.url(&format!(
            "/api/v1/namespaces/{}/secrets/{name}",
            self.namespace
        ))
    }

    fn deployment_url(&self, name: &str) -> String {
        self.url(&format!(
            "/apis/apps/v1/namespaces/{}/deployments/{name}",
            self.namespace
        ))
    }
}

/// What a sync changed, or would change, by key name.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    /// Whether the Deployment was (or would be) rolled.
    pub restarted: bool,
}

impl Report {
    pub fn unchanged(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

/// Make the Secret `name` hold exactly `values`, and roll `restart` if the
/// Deployment has not yet been rolled for the Secret's current version.
///
/// The Secret must already exist: a Role can limit `get` and `update` to one
/// Secret by name, but not `create`, so creating it here would need access to
/// every Secret in the namespace. Keys the environment does not have are
/// removed — the Secret is enveil's alone.
///
/// The Deployment is compared by an annotation holding the Secret's
/// `resourceVersion`, not restarted on "this run changed something": if a
/// restart fails after the Secret was written, the next run finds the
/// annotation stale and rolls it then, instead of seeing an unchanged Secret
/// and leaving the pods on the old values.
pub async fn sync(
    kube: &Kube,
    name: &str,
    values: &BTreeMap<String, String>,
    restart: Option<&str>,
    dry_run: bool,
) -> Result<Report> {
    // An empty export is far more likely a wrong environment or a server
    // fault than an intent to delete everything the workload runs on.
    if values.is_empty() {
        bail!("The environment has no secrets; refusing to empty the Secret {name}.");
    }

    let what = format!("reading Secret {}/{name}", kube.namespace);
    let mut secret = kube
        .send(kube.http.get(kube.secret_url(name)), &what)
        .await
        .with_context(|| {
            format!(
                "The Secret must exist before the first sync: kubectl -n {} create secret \
                 generic {name}",
                kube.namespace
            )
        })?;

    let current = decode(&secret["data"])?;
    let report_keys = diff(&current, values);
    let mut report = Report {
        added: report_keys.0,
        changed: report_keys.1,
        removed: report_keys.2,
        restarted: false,
    };

    let mut version = secret["metadata"]["resourceVersion"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if !report.unchanged() && !dry_run {
        let engine = base64::engine::general_purpose::STANDARD;
        let data: serde_json::Map<String, Value> = values
            .iter()
            .map(|(key, value)| (key.clone(), Value::String(engine.encode(value))))
            .collect();
        secret["data"] = Value::Object(data);
        if let Some(object) = secret.as_object_mut() {
            object.remove("stringData");
        }
        // The resourceVersion read above stays in the body, so a write that
        // raced someone else's is refused rather than overwriting it.
        let what = format!("replacing Secret {}/{name}", kube.namespace);
        let written = kube
            .send(kube.http.put(kube.secret_url(name)).json(&secret), &what)
            .await?;
        version = written["metadata"]["resourceVersion"]
            .as_str()
            .context("the API server returned a Secret without a resourceVersion")?
            .to_string();
    }

    let Some(deployment) = restart else {
        return Ok(report);
    };
    let what = format!("reading Deployment {}/{deployment}", kube.namespace);
    let current = kube
        .send(kube.http.get(kube.deployment_url(deployment)), &what)
        .await?;
    let key = annotation(name);
    let rolled_for = current["spec"]["template"]["metadata"]["annotations"][&key].as_str();
    // A dry run that would write the Secret would also roll the Deployment.
    let stale = if dry_run && !report.unchanged() {
        true
    } else {
        rolled_for != Some(version.as_str())
    };
    if !stale {
        return Ok(report);
    }
    report.restarted = true;
    if dry_run {
        return Ok(report);
    }
    // Changing a pod-template annotation is what `kubectl rollout restart`
    // does too; this one also records which Secret version it was for.
    let patch = json!({
        "spec": {"template": {"metadata": {"annotations": {
            key: version,
            "kubectl.kubernetes.io/restartedAt": chrono::Utc::now().to_rfc3339(),
        }}}}
    });
    let what = format!("restarting Deployment {}/{deployment}", kube.namespace);
    kube.send(
        kube.http
            .patch(kube.deployment_url(deployment))
            .header("content-type", "application/strategic-merge-patch+json")
            .body(patch.to_string()),
        &what,
    )
    .await?;
    Ok(report)
}

/// A Secret's `data`, decoded. Values stay bytes: a key written by someone
/// else need not be UTF-8, and is then simply different.
fn decode(data: &Value) -> Result<BTreeMap<String, Vec<u8>>> {
    let Some(data) = data.as_object() else {
        return Ok(BTreeMap::new());
    };
    let engine = base64::engine::general_purpose::STANDARD;
    data.iter()
        .map(|(key, value)| {
            let bytes = value
                .as_str()
                .and_then(|text| engine.decode(text).ok())
                .with_context(|| format!("the Secret's {key} is not base64"))?;
            Ok((key.clone(), bytes))
        })
        .collect()
}

/// Keys added, changed and removed going from `current` to `desired`.
fn diff(
    current: &BTreeMap<String, Vec<u8>>,
    desired: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    for (key, value) in desired {
        match current.get(key) {
            None => added.push(key.clone()),
            Some(bytes) if bytes != value.as_bytes() => changed.push(key.clone()),
            Some(_) => {}
        }
    }
    let removed = current
        .keys()
        .filter(|key| !desired.contains_key(*key))
        .cloned()
        .collect();
    (added, changed, removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::get;

    /// A fake API server holding one Secret and one Deployment, and counting
    /// writes.
    #[derive(Default)]
    struct Cluster {
        secret: Option<Value>,
        deployment: Value,
        version: u64,
        secret_writes: usize,
        patches: Vec<Value>,
        fail_patch: bool,
        /// Someone else writes the Secret between our read and our replace.
        conflict: bool,
    }

    type Shared = Arc<Mutex<Cluster>>;

    async fn serve(cluster: Shared) -> Kube {
        async fn read_secret(State(c): State<Shared>) -> (StatusCode, axum::Json<Value>) {
            match c.lock().unwrap().secret.clone() {
                Some(secret) => (StatusCode::OK, axum::Json(secret)),
                None => (
                    StatusCode::NOT_FOUND,
                    axum::Json(
                        json!({"kind": "Status", "message": "secrets \"app-env\" not found"}),
                    ),
                ),
            }
        }
        async fn write_secret(
            State(c): State<Shared>,
            axum::Json(mut body): axum::Json<Value>,
        ) -> (StatusCode, axum::Json<Value>) {
            let mut c = c.lock().unwrap();
            let current = c.secret.as_ref().unwrap()["metadata"]["resourceVersion"].clone();
            if c.conflict || body["metadata"]["resourceVersion"] != current {
                return (
                    StatusCode::CONFLICT,
                    axum::Json(json!({"message": "conflict"})),
                );
            }
            c.version += 1;
            body["metadata"]["resourceVersion"] = Value::String(c.version.to_string());
            c.secret = Some(body.clone());
            c.secret_writes += 1;
            (StatusCode::OK, axum::Json(body))
        }
        async fn read_deployment(State(c): State<Shared>) -> axum::Json<Value> {
            axum::Json(c.lock().unwrap().deployment.clone())
        }
        async fn patch_deployment(
            State(c): State<Shared>,
            body: String,
        ) -> (StatusCode, axum::Json<Value>) {
            let mut c = c.lock().unwrap();
            if c.fail_patch {
                return (
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({"message": "deployments \"app\" is forbidden"})),
                );
            }
            let patch: Value = serde_json::from_str(&body).unwrap();
            let annotations = patch["spec"]["template"]["metadata"]["annotations"].clone();
            c.deployment["spec"]["template"]["metadata"]["annotations"] = annotations;
            c.patches.push(patch);
            (StatusCode::OK, axum::Json(c.deployment.clone()))
        }

        let router = axum::Router::new()
            .route(
                "/api/v1/namespaces/app/secrets/app-env",
                get(read_secret).put(write_secret),
            )
            .route(
                "/apis/apps/v1/namespaces/app/deployments/app",
                get(read_deployment).patch(patch_deployment),
            )
            .with_state(cluster);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Kube {
            http: reqwest::Client::new(),
            base,
            token: "sa-token".into(),
            namespace: "app".into(),
        }
    }

    fn cluster(data: &[(&str, &str)]) -> Shared {
        let engine = base64::engine::general_purpose::STANDARD;
        let data: serde_json::Map<String, Value> = data
            .iter()
            .map(|(k, v)| (k.to_string(), Value::String(engine.encode(v))))
            .collect();
        Arc::new(Mutex::new(Cluster {
            secret: Some(json!({
                "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                "metadata": {"name": "app-env", "namespace": "app", "resourceVersion": "1",
                             "labels": {"app.kubernetes.io/name": "app"}},
                "data": data,
            })),
            deployment: json!({"spec": {"template": {"metadata": {}}}}),
            version: 1,
            ..Default::default()
        }))
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn data(cluster: &Shared) -> BTreeMap<String, Vec<u8>> {
        decode(&cluster.lock().unwrap().secret.as_ref().unwrap()["data"]).unwrap()
    }

    #[tokio::test]
    async fn the_secret_becomes_exactly_the_environment_and_the_deployment_rolls_once() {
        let cluster = cluster(&[("A", "old"), ("B", "same"), ("STRAY", "x")]);
        let kube = serve(cluster.clone()).await;
        let desired = values(&[("A", "new"), ("B", "same"), ("C", "added")]);

        let report = sync(&kube, "app-env", &desired, Some("app"), false)
            .await
            .unwrap();
        assert_eq!(
            report,
            Report {
                added: vec!["C".into()],
                changed: vec!["A".into()],
                removed: vec!["STRAY".into()],
                restarted: true,
            }
        );
        assert_eq!(
            data(&cluster),
            desired
                .iter()
                .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
                .collect()
        );
        {
            let c = cluster.lock().unwrap();
            // The rest of the object survives the replace.
            assert_eq!(
                c.secret.as_ref().unwrap()["metadata"]["labels"]["app.kubernetes.io/name"],
                "app"
            );
            assert_eq!(c.patches.len(), 1);
            assert_eq!(
                c.deployment["spec"]["template"]["metadata"]["annotations"]["enveil/app-env"],
                "2"
            );
        }

        // Nothing changed since: no write, no restart.
        let report = sync(&kube, "app-env", &desired, Some("app"), false)
            .await
            .unwrap();
        assert!(report.unchanged() && !report.restarted, "{report:?}");
        let c = cluster.lock().unwrap();
        assert_eq!((c.secret_writes, c.patches.len()), (1, 1));
    }

    #[tokio::test]
    async fn a_failed_restart_is_retried_by_the_next_run() {
        let cluster = cluster(&[("A", "old")]);
        let kube = serve(cluster.clone()).await;
        let desired = values(&[("A", "new")]);

        cluster.lock().unwrap().fail_patch = true;
        let error = sync(&kube, "app-env", &desired, Some("app"), false)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("forbidden"), "{error:#}");
        assert_eq!(cluster.lock().unwrap().secret_writes, 1);

        // The Secret is already current, but the pods are not: roll now.
        cluster.lock().unwrap().fail_patch = false;
        let report = sync(&kube, "app-env", &desired, Some("app"), false)
            .await
            .unwrap();
        assert!(report.unchanged() && report.restarted, "{report:?}");
        assert_eq!(cluster.lock().unwrap().secret_writes, 1);
    }

    #[tokio::test]
    async fn an_empty_environment_never_blanks_the_secret() {
        let cluster = cluster(&[("A", "keep")]);
        let kube = serve(cluster.clone()).await;
        let error = sync(&kube, "app-env", &BTreeMap::new(), Some("app"), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("refusing"), "{error}");
        let c = cluster.lock().unwrap();
        assert_eq!((c.secret_writes, c.patches.len()), (0, 0));
        drop(c);
        assert_eq!(data(&cluster)["A"], b"keep");
    }

    #[tokio::test]
    async fn a_missing_secret_is_an_error_that_says_how_to_create_it() {
        let cluster = cluster(&[]);
        cluster.lock().unwrap().secret = None;
        let kube = serve(cluster.clone()).await;
        let error = sync(&kube, "app-env", &values(&[("A", "v")]), None, false)
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("create secret generic app-env"), "{text}");
        assert!(text.contains("404"), "{text}");
    }

    #[tokio::test]
    async fn a_dry_run_reports_without_writing() {
        let cluster = cluster(&[("A", "old")]);
        let kube = serve(cluster.clone()).await;
        let report = sync(
            &kube,
            "app-env",
            &values(&[("A", "new")]),
            Some("app"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(report.changed, vec!["A".to_string()]);
        assert!(report.restarted);
        let c = cluster.lock().unwrap();
        assert_eq!((c.secret_writes, c.patches.len()), (0, 0));
    }

    #[tokio::test]
    async fn a_write_that_races_another_is_refused_loudly_and_changes_nothing() {
        let cluster = cluster(&[("A", "old")]);
        let kube = serve(cluster.clone()).await;
        cluster.lock().unwrap().conflict = true;
        let error = sync(
            &kube,
            "app-env",
            &values(&[("A", "s3cr3t-value")]),
            Some("app"),
            false,
        )
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("409"), "{text}");
        assert!(!text.contains("s3cr3t-value"), "{text}");
        assert_eq!(data(&cluster)["A"], b"old");
        assert!(cluster.lock().unwrap().patches.is_empty());
    }
}
