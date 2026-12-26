//! Comprehensive hermetic integration test suite for Sub-Milestone M2A
//! (Features F09, F10, F11: Kubeconfig Sync/Add/Delete, Multi-Cluster Auth/TLS/Proxy,
//! Health/Metadata/19-Distros, RBAC SSAR/SSRR, API Discovery/Fallback, and ClusterManager).

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use kh_core::{
    ClusterDistribution, ClusterId, ClusterModel, ClusterPreferences, ClusterPrometheusMetadata,
    ClusterStatusPhase, KubeconfigSyncEntry, ResourceKind, UserPreferences, build_sidebar_tree,
};
use kh_kube::{
    ApiResourceResolver, ClientBuildOptions, ClusterHealthStatus, ClusterManager,
    ClusterManagerConfig, ConnectionLogLevel, ConnectionUpdate, DeleteContextOutcome,
    EMPTY_CONTEXTS_ERROR, FILE_SYNC_MAX_FILE_BYTES, FOLDER_SYNC_MAX_FILE_BYTES, KubeError,
    KubeconfigSyncConfig, KubeconfigSyncService, SyncEvent, add_cluster_from_yaml,
    build_cluster_clients, check_cluster_health, check_cluster_health_with_timeout,
    check_ssar_permissions, classify_health_error, compute_resources_to_show,
    delete_cluster_context, delete_cluster_context_in, detect_cluster_metadata,
    discover_api_resources, discover_namespaces, extract_subject_common_names,
    filter_out_dst_root_ca_x3, is_dst_root_ca_x3, matches_no_proxy, parse_pem_certificates,
    resolve_effective_proxy, sha256_hex, split_kubeconfig, split_kubeconfig_with_internal,
    temp_kubeconfig_path, validate_kubeconfig_yaml, write_temp_cli_kubeconfig,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

// =============================================================================
// Hermetic Test Harnesses (TempDir, Axum Server, Dual-Mode Proxy, OpenSSL+Py3 HTTPS)
// =============================================================================

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("kh-kube-{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ServerGuard {
    handle: JoinHandle<()>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_axum_server(router: Router) -> (String, ServerGuard) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock k8s server");
    let addr = listener.local_addr().expect("mock local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), ServerGuard { handle })
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("spawn openssl");
    assert!(
        output.status.success(),
        "openssl {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_ca_and_server_certs(
    dir: &Path,
    prefix: &str,
    ca_cn: &str,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let ca_key = dir.join(format!("{prefix}-ca.key"));
    let ca_crt = dir.join(format!("{prefix}-ca.crt"));
    let srv_key = dir.join(format!("{prefix}-srv.key"));
    let srv_csr = dir.join(format!("{prefix}-srv.csr"));
    let srv_crt = dir.join(format!("{prefix}-srv.crt"));
    let ext_file = dir.join(format!("{prefix}-ext.cnf"));

    fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .expect("write openssl ext");

    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        &format!("/CN={ca_cn}"),
    ]);

    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=127.0.0.1",
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_crt.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        ext_file.to_str().unwrap(),
    ]);

    (ca_crt, ca_key, srv_crt, srv_key)
}

fn generate_client_cert(
    dir: &Path,
    prefix: &str,
    ca_crt: &Path,
    ca_key: &Path,
) -> (PathBuf, PathBuf) {
    let cli_key = dir.join(format!("{prefix}-cli.key"));
    let cli_csr = dir.join(format!("{prefix}-cli.csr"));
    let cli_crt = dir.join(format!("{prefix}-cli.crt"));
    let ext_file = dir.join(format!("{prefix}-cli-ext.cnf"));

    fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .expect("write client ext");

    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        cli_key.to_str().unwrap(),
        "-out",
        cli_csr.to_str().unwrap(),
        "-subj",
        "/CN=kh-mtls-client",
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-in",
        cli_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cli_crt.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        ext_file.to_str().unwrap(),
    ]);

    (cli_crt, cli_key)
}

fn spawn_python_https_server(
    srv_crt: &Path,
    srv_key: &Path,
    client_ca: Option<&Path>,
) -> (String, ChildGuard) {
    let script = r#"
import http.server, json, ssl, sys

cert_file = sys.argv[1]
key_file = sys.argv[2]
client_ca = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else ""

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "major": "1",
            "minor": "31",
            "gitVersion": "v1.31.2+k3s1",
            "gitCommit": "abc",
            "gitTreeState": "clean",
            "buildDate": "2026-01-01T00:00:00Z",
            "goVersion": "go1.23",
            "compiler": "gc",
            "platform": "linux/amd64"
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
if client_ca:
    ctx.load_verify_locations(cafile=client_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
port = httpd.server_address[1]
print(f"PORT={port}", flush=True)
httpd.serve_forever()
"#;

    let mut cmd = Command::new("python3");
    cmd.args([
        "-u",
        "-c",
        script,
        srv_crt.to_str().unwrap(),
        srv_key.to_str().unwrap(),
        client_ca.and_then(|p| p.to_str()).unwrap_or(""),
    ]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn python3 https test server");
    let stdout = child.stdout.take().expect("capture python3 stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read bound port from python3 https server");
    let port: u16 = line
        .trim()
        .strip_prefix("PORT=")
        .expect("expected PORT=<n> header from python3 server")
        .parse()
        .expect("parse python3 port");

    (
        format!("https://127.0.0.1:{port}"),
        ChildGuard { child },
    )
}

/// Dual-mode TCP proxy handling BOTH `CONNECT host:port` (used by `kube-client`)
/// and HTTP forward proxy `GET http://host:port/path` (used by `reqwest`).
async fn spawn_dual_mode_proxy() -> (String, Arc<AtomicUsize>, ServerGuard) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy listener");
    let addr = listener.local_addr().expect("proxy local_addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 512];
                let header_end = loop {
                    match client.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 32 * 1024 {
                                return;
                            }
                        }
                    }
                };

                hits.fetch_add(1, Ordering::SeqCst);

                let header_str = String::from_utf8_lossy(&buf[..header_end]);
                let first_line = header_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let version = parts.next().unwrap_or("HTTP/1.1");

                if method.eq_ignore_ascii_case("CONNECT") {
                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if header_end < buf.len() {
                            let _ = upstream.write_all(&buf[header_end..]).await;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                } else if let Ok(url) = reqwest::Url::parse(target) {
                    let host = url.host_str().unwrap_or("127.0.0.1");
                    let port = url.port_or_known_default().unwrap_or(80);
                    let upstream_addr = format!("{host}:{port}");
                    if let Ok(mut upstream) = TcpStream::connect(&upstream_addr).await {
                        let path_and_query = match url.query() {
                            Some(q) => format!("{}?{q}", url.path()),
                            None => url.path().to_owned(),
                        };
                        let rest_headers = header_str
                            .split_once("\r\n")
                            .map(|(_, rest)| rest)
                            .unwrap_or("");
                        let rewritten = format!("{method} {path_and_query} {version}\r\n{rest_headers}");
                        if upstream.write_all(rewritten.as_bytes()).await.is_err() {
                            return;
                        }
                        if header_end < buf.len()
                            && upstream.write_all(&buf[header_end..]).await.is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                }
            });
        }
    });

    (
        format!("http://{addr}"),
        hits,
        ServerGuard { handle },
    )
}

fn minimal_kubeconfig(server: &str, ctx: &str, user_body: &str, cluster_extra: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Config
clusters:
  - name: {ctx}-cluster
    cluster:
      server: {server}
{cluster_extra}users:
  - name: {ctx}-user
    user:
{user_body}contexts:
  - name: {ctx}
    context:
      cluster: {ctx}-cluster
      user: {ctx}-user
current-context: {ctx}
"#
    )
}

async fn recv_events_until<F>(
    rx: &mut mpsc::Receiver<SyncEvent>,
    timeout_ms: u64,
    mut done: F,
) -> Vec<SyncEvent>
where
    F: FnMut(&[SyncEvent]) -> bool,
{
    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    while !done(&collected) {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, rx.recv()).await {
            Ok(Some(ev)) => collected.push(ev),
            _ => break,
        }
    }
    collected
}

// =============================================================================
// Test 1: Kubeconfig YAML Validation (All Error Cases, Non-Abort-Early)
// =============================================================================

#[test]
fn kubeconfig_validation_all_error_cases() {
    // Empty input
    let empty = validate_kubeconfig_yaml("   \n\t ");
    assert!(!empty.valid);
    assert_eq!(empty.errors, vec![EMPTY_CONTEXTS_ERROR.to_owned()]);

    // Invalid YAML syntax
    let bad_yaml = validate_kubeconfig_yaml("apiVersion: [unclosed");
    assert!(!bad_yaml.valid);
    assert!(!bad_yaml.errors.is_empty());

    // Duplicate YAML keys rejected
    let dup_yaml = validate_kubeconfig_yaml("apiVersion: v1\napiVersion: v2\n");
    assert!(!dup_yaml.valid);

    // Non-mapping root
    let list_root = validate_kubeconfig_yaml("- item1\n- item2\n");
    assert!(!list_root.valid);
    assert!(list_root.errors[0].contains("mapping/object"));

    // Missing clusters, users, contexts -> ALL 3 collected in one pass!
    let missing_all = validate_kubeconfig_yaml("apiVersion: v1\nkind: Config\n");
    assert!(!missing_all.valid);
    assert!(missing_all.errors.iter().any(|e| e.contains("\"clusters\"")));
    assert!(missing_all.errors.iter().any(|e| e.contains("\"users\"")));
    assert!(missing_all.errors.iter().any(|e| e == EMPTY_CONTEXTS_ERROR));

    // Broken refs, invalid server URL, duplicates, empty current-context
    let broken = validate_kubeconfig_yaml(
        r#"
apiVersion: v1
kind: Config
current-context: ""
clusters:
  - name: good
    cluster:
      server: https://127.0.0.1:6443
  - name: good
    cluster:
      server: ftp://not-http
  - name: ""
    cluster: {}
users:
  - name: admin
    user: {}
  - name: admin
contexts:
  - name: broken-ctx
    context:
      cluster: nonexistent-cluster
      user: nonexistent-user
  - name: valid-ctx
    context:
      cluster: good
      user: admin
      namespace: dev
  - name: valid-ctx
    context:
      cluster: good
      user: admin
"#,
    );
    assert!(!broken.valid);
    assert!(broken.errors.iter().any(|e| e.contains("Duplicate cluster name 'good'")));
    assert!(broken.errors.iter().any(|e| e.contains("not a valid HTTP/HTTPS URL")));
    assert!(broken.errors.iter().any(|e| e.contains("Duplicate user name 'admin'")));
    assert!(broken.errors.iter().any(|e| e.contains("Duplicate context name 'valid-ctx'")));
    assert!(broken.errors.iter().any(|e| e.contains("current-context")));
    assert!(broken.errors.iter().any(|e| e.contains("No valid cluster object provided in kubeconfig for context 'broken-ctx'")));
    assert!(broken.errors.iter().any(|e| e.contains("No valid user object provided in kubeconfig for context 'broken-ctx'")));
    // Valid context is still reported alongside collected errors
    assert_eq!(broken.valid_contexts.len(), 1);
    assert_eq!(broken.valid_contexts[0].context_name, "valid-ctx");
    assert_eq!(broken.valid_contexts[0].default_namespace.as_deref(), Some("dev"));

    // Clean valid multi-context kubeconfig (including user with omitted `user` map)
    let ok = validate_kubeconfig_yaml(
        r#"
apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://10.0.0.1:6443
  - name: c2
    cluster:
      server: http://127.0.0.1:8080
users:
  - name: u1
    user:
      token: secret
  - name: u2
contexts:
  - name: ctx-1
    context:
      cluster: c1
      user: u1
      namespace: prod
  - name: ctx-2
    context:
      cluster: c2
      user: u2
current-context: ctx-1
"#,
    );
    assert!(ok.valid, "errors: {:?}", ok.errors);
    assert!(ok.errors.is_empty());
    assert_eq!(ok.valid_contexts.len(), 2);
}

// =============================================================================
// Test 2: split_kubeconfig Deterministic ClusterId & Relative Path Resolution
// =============================================================================

#[test]
fn split_kubeconfig_deterministic_id_and_relative_paths() {
    let dir = TestTempDir::new("split");
    let cfg_path = dir.path().join("nested").join("config.yaml");

    let yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: rel-cluster
    cluster:
      server: https://10.1.2.3:6443
      certificate-authority: certs/ca.crt
  - name: abs-cluster
    cluster:
      server: https://10.1.2.4:6443
      certificate-authority: /etc/ssl/custom-ca.crt
users:
  - name: rel-user
    user:
      client-certificate: ./certs/client.crt
      client-key: ../keys/client.key
      tokenFile: tokens/bearer.tok
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: ./scripts/get-token.sh
  - name: path-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: aws
contexts:
  - name: rel-ctx
    context:
      cluster: rel-cluster
      user: rel-user
      namespace: apps
  - name: abs-ctx
    context:
      cluster: abs-cluster
      user: path-user
current-context: rel-ctx
"#;

    let external = split_kubeconfig(&cfg_path, yaml).expect("split external");
    assert_eq!(external.len(), 2);

    let base_dir = cfg_path.parent().unwrap();
    let rel = &external[0];
    assert_eq!(rel.spec.id, ClusterId::from_path_and_context(&cfg_path, "rel-ctx"));
    assert!(!rel.spec.is_internal);
    assert!(rel.spec.file_label.is_some());
    assert_eq!(rel.spec.default_namespace.as_deref(), Some("apps"));

    let rel_cluster = rel.kubeconfig.clusters[0].cluster.as_ref().unwrap();
    assert_eq!(
        rel_cluster.certificate_authority.as_deref(),
        Some(base_dir.join("certs/ca.crt").to_str().unwrap())
    );
    let rel_user = rel.kubeconfig.auth_infos[0].auth_info.as_ref().unwrap();
    assert_eq!(
        rel_user.client_certificate.as_deref(),
        Some(base_dir.join("./certs/client.crt").to_str().unwrap())
    );
    assert_eq!(
        rel_user.client_key.as_deref(),
        Some(base_dir.join("../keys/client.key").to_str().unwrap())
    );
    assert_eq!(
        rel_user.token_file.as_deref(),
        Some(base_dir.join("tokens/bearer.tok").to_str().unwrap())
    );
    assert_eq!(
        rel_user.exec.as_ref().unwrap().command.as_deref(),
        Some(base_dir.join("./scripts/get-token.sh").to_str().unwrap())
    );

    let abs = &external[1];
    assert_eq!(abs.spec.id, ClusterId::from_path_and_context(&cfg_path, "abs-ctx"));
    let abs_cluster = abs.kubeconfig.clusters[0].cluster.as_ref().unwrap();
    assert_eq!(
        abs_cluster.certificate_authority.as_deref(),
        Some("/etc/ssl/custom-ca.crt")
    );
    let abs_user = abs.kubeconfig.auth_infos[0].auth_info.as_ref().unwrap();
    // Bare PATH executable MUST remain untouched!
    assert_eq!(abs_user.exec.as_ref().unwrap().command.as_deref(), Some("aws"));

    let internal = split_kubeconfig_with_internal(&cfg_path, yaml, true).expect("split internal");
    assert!(internal[0].spec.is_internal);
    assert_eq!(internal[0].spec.file_label, None);
}

// =============================================================================
// Test 3: add_cluster_from_yaml (Atomic 0o600, Never Touches ~/.kube/config)
// =============================================================================

#[test]
fn add_cluster_from_yaml_atomic_0600_and_never_touches_home_kube() {
    let dir = TestTempDir::new("add-cluster");
    let config_dir = dir.path().join("config");
    let fake_home_kube = dir.path().join("fake-kube-config");
    let sentinel = "sentinel-never-modify\n";
    fs::write(&fake_home_kube, sentinel).expect("write sentinel");

    // Invalid YAML writes nothing
    let err = add_cluster_from_yaml(&config_dir, "apiVersion: v1\ncontexts: []\n")
        .expect_err("invalid yaml must fail");
    assert!(matches!(err, KubeError::Validation(_)));
    assert!(!config_dir.join("kubeconfigs").exists());

    let valid_yaml = minimal_kubeconfig("https://127.0.0.1:6443", "pasted-ctx", "      token: abc\n", "");
    let added = add_cluster_from_yaml(&config_dir, &valid_yaml).expect("add cluster");

    assert_eq!(added.path.parent().unwrap(), config_dir.join("kubeconfigs"));
    let filename = added.path.file_name().unwrap().to_str().unwrap();
    assert!(Uuid::parse_str(filename).is_ok(), "filename should be UUID v4");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&added.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "standalone kubeconfig must be mode 0o600");
    }

    let on_disk = fs::read_to_string(&added.path).unwrap();
    assert_eq!(on_disk, valid_yaml, "raw pasted YAML must be preserved verbatim");
    assert_eq!(added.contexts.len(), 1);
    assert!(added.contexts[0].is_internal);
    assert_eq!(added.contexts[0].file_label, None);
    assert_eq!(
        added.contexts[0].id,
        ClusterId::from_path_and_context(&added.path, "pasted-ctx")
    );

    // External kubeconfig completely untouched
    assert_eq!(fs::read_to_string(&fake_home_kube).unwrap(), sentinel);
}

// =============================================================================
// Test 4: delete_cluster_context Complete 7-Case Decision Table
// =============================================================================

#[test]
fn delete_cluster_context_complete_decision_table() {
    let dir = TestTempDir::new("delete-ctx");
    let config_dir = dir.path().join("app-config");
    let ext_path = dir.path().join("external-config");

    let multi_yaml = r#"apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://10.0.0.1:6443
  - name: c2
    cluster:
      server: https://10.0.0.2:6443
users:
  - name: u1
    user:
      token: t1
contexts:
  - name: ctx-a
    context:
      cluster: c1
      user: u1
  - name: ctx-b
    context:
      cluster: c2
      user: u1
  - name: ctx-c
    context:
      cluster: c1
      user: u1
current-context: ctx-a
"#;

    fs::write(&ext_path, multi_yaml).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    // (a) Non-existent context -> ContextNotFound, file unchanged
    let before = fs::read_to_string(&ext_path).unwrap();
    assert!(matches!(
        delete_cluster_context(&ext_path, "missing", None),
        Err(KubeError::ContextNotFound(ref name)) if name == "missing"
    ));
    assert_eq!(fs::read_to_string(&ext_path).unwrap(), before);

    // (b1) Deleting current-context while others remain with replacement=None -> CurrentContextReplacementRequired
    match delete_cluster_context(&ext_path, "ctx-a", None) {
        Err(KubeError::CurrentContextReplacementRequired {
            context_name,
            remaining_contexts,
        }) => {
            assert_eq!(context_name, "ctx-a");
            assert_eq!(remaining_contexts, vec!["ctx-b", "ctx-c"]);
        }
        other => panic!("unexpected result: {other:?}"),
    }
    assert_eq!(fs::read_to_string(&ext_path).unwrap(), before);

    // (b2) Invalid replacement (self or unknown) -> InvalidReplacementContext, file unchanged
    assert!(matches!(
        delete_cluster_context(&ext_path, "ctx-a", Some("ctx-a")),
        Err(KubeError::InvalidReplacementContext { .. })
    ));
    assert!(matches!(
        delete_cluster_context(&ext_path, "ctx-a", Some("nope")),
        Err(KubeError::InvalidReplacementContext { .. })
    ));
    assert_eq!(fs::read_to_string(&ext_path).unwrap(), before);

    // (c) Deleting current-context with valid replacement -> UpdatedFile, preserves 0o640 permissions
    let out_c = delete_cluster_context(&ext_path, "ctx-a", Some("ctx-b")).expect("case c");
    assert_eq!(
        out_c,
        DeleteContextOutcome::UpdatedFile {
            path: ext_path.clone(),
            removed_context: "ctx-a".to_owned(),
            new_current_context: Some("ctx-b".to_owned()),
            remaining_contexts_count: 2,
        }
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ext_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "rewrite must preserve original file permissions");
    }

    // (d) Deleting non-current context with remaining contexts -> UpdatedFile preserving current-context
    let out_d = delete_cluster_context(&ext_path, "ctx-c", None).expect("case d");
    assert_eq!(
        out_d,
        DeleteContextOutcome::UpdatedFile {
            path: ext_path.clone(),
            removed_context: "ctx-c".to_owned(),
            new_current_context: Some("ctx-b".to_owned()),
            remaining_contexts_count: 1,
        }
    );

    // (e2) Deleting last context in EXTERNAL file -> UpdatedFile, current-context cleared, file preserved
    let out_e2 = delete_cluster_context_in(Some(&config_dir), &ext_path, "ctx-b", None)
        .expect("case e2");
    assert_eq!(
        out_e2,
        DeleteContextOutcome::UpdatedFile {
            path: ext_path.clone(),
            removed_context: "ctx-b".to_owned(),
            new_current_context: None,
            remaining_contexts_count: 0,
        }
    );
    assert!(ext_path.exists());
    let after_e2 = fs::read_to_string(&ext_path).unwrap();
    let parsed_e2 = split_kubeconfig(&ext_path, &after_e2).unwrap();
    assert!(parsed_e2.is_empty());
    assert!(after_e2.contains("10.0.0.1:6443"), "clusters preserved");

    // (e1) Deleting last context in INTERNAL standalone file -> DeletedFile & file removed!
    let standalone_yaml =
        minimal_kubeconfig("https://127.0.0.1:6443", "only-ctx", "      token: x\n", "");
    let added = add_cluster_from_yaml(&config_dir, &standalone_yaml).unwrap();
    assert!(added.path.exists());
    let out_e1 = delete_cluster_context_in(Some(&config_dir), &added.path, "only-ctx", None)
        .expect("case e1");
    assert_eq!(
        out_e1,
        DeleteContextOutcome::DeletedFile {
            path: added.path.clone(),
            removed_context: "only-ctx".to_owned(),
        }
    );
    assert!(!added.path.exists(), "internal file should be deleted");
}

// =============================================================================
// Test 5: KubeconfigSyncService Real-Time Notify, Guards, Caps & Overlap Dedup
// =============================================================================

#[tokio::test]
async fn sync_service_realtime_notify_guards_and_overlap_dedup() {
    let dir = TestTempDir::new("sync");
    let config_dir = dir.path().join("config");
    let fake_default_kube = dir.path().join("default-kube");
    let watched_folder = dir.path().join("watched");
    let nested_dir = watched_folder.join("cache");
    let single_file_dir = dir.path().join("single");

    fs::create_dir_all(&fake_default_kube).unwrap();
    fs::create_dir_all(&nested_dir).unwrap();
    fs::create_dir_all(&single_file_dir).unwrap();

    // Put a valid file in default_kube -> MUST be ignored when disable_default_kube_sync=true!
    let default_cfg = fake_default_kube.join("config");
    fs::write(
        &default_cfg,
        minimal_kubeconfig("https://10.9.9.9:6443", "default-ctx", "      token: x\n", ""),
    )
    .unwrap();

    // Put ignored files + nested subdirectory file + valid file + binary file + >=2MiB file in watched_folder
    let valid_cfg = watched_folder.join("dev.yaml");
    let valid_yaml =
        minimal_kubeconfig("https://10.0.0.10:6443", "dev-ctx", "      token: dev\n", "");
    fs::write(&valid_cfg, &valid_yaml).unwrap();
    fs::write(watched_folder.join("ignore.lock"), &valid_yaml).unwrap();
    fs::write(watched_folder.join("ignore.swp"), &valid_yaml).unwrap();
    fs::write(watched_folder.join(".DS_Store"), &valid_yaml).unwrap();
    fs::write(watched_folder.join(".tmp-kh-ignored"), &valid_yaml).unwrap();
    fs::write(nested_dir.join("nested.yaml"), &valid_yaml).unwrap();
    fs::write(watched_folder.join("binary.bin"), [0xffu8, 0xfe, 0x00, 0x80]).unwrap();

    // 2.1 MiB valid YAML -> rejected in folder sync (>= 2 MiB), accepted in explicit single-file sync (< 32 MiB)!
    let big_3mib_path = single_file_dir.join("big-3mib.yaml");
    let pad_comment = "# ".to_owned() + &"a".repeat(3 * 1024 * 1024) + "\n";
    let big_3mib_yaml = format!(
        "{pad_comment}{}",
        minimal_kubeconfig("https://10.0.0.30:6443", "big-3mib-ctx", "      token: big\n", "")
    );
    assert!(big_3mib_yaml.len() as u64 > FOLDER_SYNC_MAX_FILE_BYTES);
    assert!((big_3mib_yaml.len() as u64) < FILE_SYNC_MAX_FILE_BYTES);
    fs::write(watched_folder.join("too-big-for-folder.yaml"), &big_3mib_yaml).unwrap();
    fs::write(&big_3mib_path, &big_3mib_yaml).unwrap();

    // 32 MiB file -> rejected even in explicit single-file sync (>= 32 MiB)
    let huge_32mib_path = single_file_dir.join("huge-32mib.yaml");
    {
        let f = fs::File::create(&huge_32mib_path).unwrap();
        f.set_len(FILE_SYNC_MAX_FILE_BYTES).unwrap();
    }

    // Explicit single-file for atomic rename test
    let atomic_file = single_file_dir.join("atomic.yaml");
    fs::write(
        &atomic_file,
        minimal_kubeconfig("https://10.0.0.40:6443", "atomic-v1", "      token: a1\n", ""),
    )
    .unwrap();

    let mut cfg = KubeconfigSyncConfig::new(&config_dir);
    cfg.disable_default_kube_sync = true;
    cfg.default_kube_dir_override = Some(fake_default_kube);
    cfg.debounce_ms = 40;
    cfg.sync_entries = vec![
        KubeconfigSyncEntry::new(watched_folder.to_string_lossy().into_owned()),
        // Overlap: explicitly watch valid_cfg inside watched_folder too!
        KubeconfigSyncEntry::new(valid_cfg.to_string_lossy().into_owned()),
        KubeconfigSyncEntry::new(big_3mib_path.to_string_lossy().into_owned()),
        KubeconfigSyncEntry::new(huge_32mib_path.to_string_lossy().into_owned()),
        KubeconfigSyncEntry::new(atomic_file.to_string_lossy().into_owned()),
    ];

    let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sync service");

    let dev_id = ClusterId::from_path_and_context(&valid_cfg, "dev-ctx");
    let big_id = ClusterId::from_path_and_context(&big_3mib_path, "big-3mib-ctx");
    let atomic_v1_id = ClusterId::from_path_and_context(&atomic_file, "atomic-v1");

    // Initial scan should emit exactly 3 unique Upserts (dev-ctx ONCE despite overlap, big-3mib-ctx, atomic-v1)
    let initial = recv_events_until(&mut rx, 1500, |evs| evs.len() >= 3).await;
    // Wait briefly to confirm zero spurious duplicates
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut all_initial = initial;
    while let Ok(ev) = rx.try_recv() {
        all_initial.push(ev);
    }

    assert_eq!(all_initial.len(), 3, "expected exactly 3 deduplicated upserts, got: {all_initial:?}");
    let upserted_ids: HashSet<ClusterId> = all_initial
        .iter()
        .filter_map(|e| match e {
            SyncEvent::Upsert(spec) => Some(spec.id.clone()),
            SyncEvent::Remove(_) => None,
        })
        .collect();
    assert!(upserted_ids.contains(&dev_id));
    assert!(upserted_ids.contains(&big_id));
    assert!(upserted_ids.contains(&atomic_v1_id));

    // Remove overlapping single-file entry for valid_cfg -> MUST NOT emit Remove because watched_folder still owns it!
    svc.update_sync_entries(vec![
        KubeconfigSyncEntry::new(watched_folder.to_string_lossy().into_owned()),
        KubeconfigSyncEntry::new(atomic_file.to_string_lossy().into_owned()),
    ])
    .await
    .expect("update_sync_entries");

    let after_update = recv_events_until(&mut rx, 500, |evs| {
        evs.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &big_id))
    })
    .await;
    assert!(
        after_update.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &big_id)),
        "removing big_3mib entry must emit Remove"
    );
    assert!(
        !after_update.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &dev_id)),
        "dev_id still owned by watched_folder; must NOT emit premature Remove"
    );

    // Overwrite valid_cfg with invalid UTF-8 binary -> emits Remove(dev_id) without crashing!
    fs::write(&valid_cfg, [0xffu8, 0xfe, 0xfd]).unwrap();
    let bin_evs = recv_events_until(&mut rx, 1500, |evs| {
        evs.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &dev_id))
    })
    .await;
    assert!(
        bin_evs.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &dev_id)),
        "binary overwrite should emit Remove(dev_id), got: {bin_evs:?}"
    );

    // Atomic rename save on explicit single-file watch (rename .tmp -> atomic.yaml) on Linux inotify!
    let tmp_atomic = single_file_dir.join(".tmp-save");
    fs::write(
        &tmp_atomic,
        minimal_kubeconfig("https://10.0.0.41:6443", "atomic-v2", "      token: a2\n", ""),
    )
    .unwrap();
    fs::rename(&tmp_atomic, &atomic_file).unwrap();

    let atomic_v2_id = ClusterId::from_path_and_context(&atomic_file, "atomic-v2");
    let atomic_evs = recv_events_until(&mut rx, 2000, |evs| {
        evs.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &atomic_v1_id))
            && evs.iter().any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == atomic_v2_id))
    })
    .await;
    assert!(
        atomic_evs.iter().any(|e| matches!(e, SyncEvent::Remove(id) if id == &atomic_v1_id)),
        "atomic rename must emit Remove(atomic-v1), got: {atomic_evs:?}"
    );
    assert!(
        atomic_evs.iter().any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == atomic_v2_id)),
        "atomic rename must emit Upsert(atomic-v2), got: {atomic_evs:?}"
    );

    // add_cluster_from_yaml into <config_dir>/kubeconfigs auto-detected live!
    let added = add_cluster_from_yaml(
        &config_dir,
        &minimal_kubeconfig("https://10.0.0.50:6443", "pasted-live", "      token: p\n", ""),
    )
    .unwrap();
    let pasted_id = added.contexts[0].id.clone();
    let pasted_evs = recv_events_until(&mut rx, 2000, |evs| {
        evs.iter().any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == pasted_id && s.is_internal))
    })
    .await;
    assert!(
        pasted_evs
            .iter()
            .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == pasted_id && s.is_internal)),
        "pasted kubeconfig must be auto-detected live as internal, got: {pasted_evs:?}"
    );

    // Explicit manual rescan succeeds and emits zero spurious duplicates
    svc.rescan().await.expect("manual rescan");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        rx.try_recv().is_err(),
        "manual rescan on unchanged filesystem must emit zero spurious duplicate events"
    );

    svc.stop().await;
}

// =============================================================================
// Test 6: Client Auth (Bearer, TokenFile w/ newline, Basic, OIDC, Exec v1/v1beta1)
// =============================================================================

#[tokio::test]
async fn client_auth_bearer_tokenfile_basic_oidc_and_exec_plugins() {
    let seen_auth = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let router = Router::new()
        .route(
            "/version",
            get(|State(seen): State<Arc<parking_lot::Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
                    seen.lock().push(auth.to_owned());
                }
                Json(json!({
                    "major": "1",
                    "minor": "31",
                    "gitVersion": "v1.31.0"
                }))
            }),
        )
        .with_state(Arc::clone(&seen_auth));
    let (server_url, _guard) = start_axum_server(router).await;

    let dir = TestTempDir::new("auth");
    let cfg_path = dir.path().join("kubeconfig.yaml");
    let opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    // 1. Inline token overrides tokenFile
    fs::write(dir.path().join("tok.txt"), "from-token-file\n").unwrap();
    let yaml_inline = minimal_kubeconfig(
        &server_url,
        "inline",
        "      token: inline-wins\n      tokenFile: tok.txt\n",
        "",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_inline).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect("build inline token client");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{server_url}/version")).send().await.unwrap();
    {
        let log = seen_auth.lock();
        assert_eq!(&log[..], &["Bearer inline-wins", "Bearer inline-wins"]);
    }
    seen_auth.lock().clear();

    // 2. Relative tokenFile with trailing \r\n trimmed cleanly
    fs::write(dir.path().join("rel-tok.txt"), "  trimmed-token-val \r\n").unwrap();
    let yaml_tf = minimal_kubeconfig(&server_url, "tf", "      tokenFile: rel-tok.txt\n", "");
    let split = split_kubeconfig(&cfg_path, &yaml_tf).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect("build tokenFile client");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{server_url}/version")).send().await.unwrap();
    assert_eq!(&seen_auth.lock()[..], &["Bearer trimmed-token-val", "Bearer trimmed-token-val"]);
    seen_auth.lock().clear();

    // 3. Basic auth
    let yaml_basic = minimal_kubeconfig(
        &server_url,
        "basic",
        "      username: alice\n      password: s3cr3t\n",
        "",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_basic).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect("build basic client");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{server_url}/version")).send().await.unwrap();
    let expected_basic = format!("Basic {}", BASE64_STANDARD.encode("alice:s3cr3t"));
    assert_eq!(&seen_auth.lock()[..], &[expected_basic.clone(), expected_basic]);
    seen_auth.lock().clear();

    // 4. OIDC auth-provider (static non-JWT id-token AND access-token-only)
    let yaml_oidc_id = minimal_kubeconfig(
        &server_url,
        "oidc-id",
        "      auth-provider:\n        name: oidc\n        config:\n          id-token: oidc-static-id-tok\n",
        "",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_oidc_id).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect("build oidc id-token client");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{server_url}/version")).send().await.unwrap();
    assert_eq!(&seen_auth.lock()[..], &["Bearer oidc-static-id-tok", "Bearer oidc-static-id-tok"]);
    seen_auth.lock().clear();

    let yaml_oidc_acc = minimal_kubeconfig(
        &server_url,
        "oidc-acc",
        "      auth-provider:\n        name: oidc\n        config:\n          access-token: oidc-access-tok\n",
        "",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_oidc_acc).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect("build oidc access-token client");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    assert_eq!(&seen_auth.lock()[..], &["Bearer oidc-access-tok"]);
    seen_auth.lock().clear();

    // 5. Real POSIX shell `exec` credential plugin (v1 + v1beta1) reading relative file from CWD,
    //    custom env, args, KUBERNETES_EXEC_INFO, and expirationTimestamp!
    fs::write(dir.path().join("cwd-secret.txt"), "from-cwd").unwrap();
    let script_path = dir.path().join("exec-auth.sh");
    fs::write(
        &script_path,
        r#"#!/bin/sh
set -eu
API_VER="$1"
CWD_VAL="$(cat cwd-secret.txt)"
case "$KUBERNETES_EXEC_INFO" in
  *"ExecCredential"*) ;;
  *) echo "missing KUBERNETES_EXEC_INFO" >&2; exit 2 ;;
esac
printf '{"apiVersion":"%s","kind":"ExecCredential","status":{"token":"exec-%s-%s","expirationTimestamp":"2030-01-01T00:00:00Z"}}\n' "$API_VER" "$CWD_VAL" "$CUSTOM_ENV_VAR"
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    for api_ver in [
        "client.authentication.k8s.io/v1",
        "client.authentication.k8s.io/v1beta1",
    ] {
        let yaml_exec = minimal_kubeconfig(
            &server_url,
            "exec-ctx",
            &format!(
                "      exec:\n        apiVersion: {api_ver}\n        command: ./exec-auth.sh\n        args:\n          - {api_ver}\n        env:\n          - name: CUSTOM_ENV_VAR\n            value: env42\n"
            ),
            "",
        );
        let split = split_kubeconfig(&cfg_path, &yaml_exec).unwrap();
        let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
            .await
            .expect("build exec client");
        assert!(built.credential_expiration.is_some());
        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built.http_client.get(format!("{server_url}/version")).send().await.unwrap();
        assert_eq!(&seen_auth.lock()[..], &["Bearer exec-from-cwd-env42", "Bearer exec-from-cwd-env42"]);
        seen_auth.lock().clear();
    }

    // 6. Failing exec plugin -> KubeError::Auth -> AccessDenied
    let fail_script = dir.path().join("fail-auth.sh");
    fs::write(&fail_script, "#!/bin/sh\necho 'denied by idp' >&2\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let yaml_fail = minimal_kubeconfig(
        &server_url,
        "fail-exec",
        "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./fail-auth.sh\n",
        "",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_fail).unwrap();
    let err = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &opts)
        .await
        .expect_err("failing exec plugin must error");
    assert!(err.is_auth_failure(), "expected Auth error, got: {err:?}");
    let classified = classify_health_error(&err);
    assert_eq!(classified.status, ClusterHealthStatus::AccessDenied);
    assert!(classified.online);
    assert!(!classified.accessible);
}

// =============================================================================
// Test 7: TLS Custom CA, mTLS (Static & Exec), Untrusted/Insecure, DST Root CA X3 Filter
// =============================================================================

#[tokio::test]
async fn client_tls_custom_ca_mtls_exec_cert_dst_root_filter_and_untrusted() {
    let dir = TestTempDir::new("tls");
    let (good_ca_crt, good_ca_key, good_srv_crt, good_srv_key) =
        generate_ca_and_server_certs(dir.path(), "good", "KH Test Good CA");
    let (dst_ca_crt, _dst_ca_key, dst_srv_crt, dst_srv_key) =
        generate_ca_and_server_certs(dir.path(), "dst", "DST Root CA X3");
    let (cli_crt, cli_key) = generate_client_cert(dir.path(), "good", &good_ca_crt, &good_ca_key);

    // Verify pure-Rust ASN.1 DER Subject CN extraction & DST Root CA X3 filter directly!
    let good_ca_pem = fs::read(&good_ca_crt).unwrap();
    let dst_ca_pem = fs::read(&dst_ca_crt).unwrap();
    let good_der = &parse_pem_certificates(&good_ca_pem)[0];
    let dst_der = &parse_pem_certificates(&dst_ca_pem)[0];
    assert_eq!(extract_subject_common_names(good_der), vec!["KH Test Good CA"]);
    assert_eq!(extract_subject_common_names(dst_der), vec!["DST Root CA X3"]);
    assert!(!is_dst_root_ca_x3(good_der));
    assert!(is_dst_root_ca_x3(dst_der));
    let filtered = filter_out_dst_root_ca_x3(vec![dst_der.clone(), good_der.clone(), good_der.clone()]);
    assert_eq!(filtered, vec![good_der.clone()]);

    // Spawn 3 real HTTPS servers: (1) Good CA, (2) DST Root CA X3, (3) Good CA + mTLS CERT_REQUIRED
    let (good_url, _good_srv) = spawn_python_https_server(&good_srv_crt, &good_srv_key, None);
    let (dst_url, _dst_srv) = spawn_python_https_server(&dst_srv_crt, &dst_srv_key, None);
    let (mtls_url, _mtls_srv) =
        spawn_python_https_server(&good_srv_crt, &good_srv_key, Some(&good_ca_crt));

    let cfg_path = dir.path().join("tls-kubeconfig.yaml");
    let base_opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    // (1a) Custom CA via relative file path
    let yaml_ca_file = minimal_kubeconfig(
        &good_url,
        "ca-file",
        "      {}\n",
        "      certificate-authority: good-ca.crt\n",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_ca_file).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("build custom ca file client");
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built.http_client.get(format!("{good_url}/version")).send().await.unwrap().status().is_success());

    // (1b) Custom CA via inline base64 certificate-authority-data
    let ca_b64 = BASE64_STANDARD.encode(&good_ca_pem);
    let yaml_ca_data = minimal_kubeconfig(
        &good_url,
        "ca-data",
        "      {}\n",
        &format!("      certificate-authority-data: {ca_b64}\n"),
    );
    let split = split_kubeconfig(&cfg_path, &yaml_ca_data).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("build custom ca-data client");
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");

    // (2) Untrusted server rejected when insecure=false & allow_untrusted_cas=false
    let yaml_plain = minimal_kubeconfig(&good_url, "plain", "      {}\n", "");
    let split = split_kubeconfig(&cfg_path, &yaml_plain).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("client builds cleanly");
    assert!(built.kube_client.apiserver_version().await.is_err(), "untrusted self-signed CA must fail TLS");
    assert!(built.http_client.get(format!("{good_url}/version")).send().await.is_err());

    // (3) insecure-skip-tls-verify: true succeeds
    let yaml_insecure = minimal_kubeconfig(
        &good_url,
        "insec",
        "      {}\n",
        "      insecure-skip-tls-verify: true\n",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_insecure).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("insecure client");
    assert!(built.effective_insecure_tls);
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built.http_client.get(format!("{good_url}/version")).send().await.unwrap().status().is_success());

    // (4) Global allow_untrusted_cas: true succeeds even without kubeconfig insecure flag
    let untrusted_opts = ClientBuildOptions {
        allow_untrusted_cas: true,
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };
    let split = split_kubeconfig(&cfg_path, &yaml_plain).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &untrusted_opts)
        .await
        .expect("allow_untrusted_cas client");
    assert!(built.effective_insecure_tls);
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built.http_client.get(format!("{good_url}/version")).send().await.unwrap().status().is_success());

    // (5a) mTLS server rejects client without client certificate
    let yaml_mtls_no_cert = minimal_kubeconfig(
        &mtls_url,
        "mtls-none",
        "      {}\n",
        "      certificate-authority: good-ca.crt\n",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_mtls_no_cert).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .unwrap();
    assert!(built.kube_client.apiserver_version().await.is_err(), "mTLS server must reject missing client cert");

    // (5b) mTLS succeeds with static client-certificate + client-key
    let yaml_mtls_static = minimal_kubeconfig(
        &mtls_url,
        "mtls-static",
        "      client-certificate: good-cli.crt\n      client-key: good-cli.key\n",
        "      certificate-authority: good-ca.crt\n",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_mtls_static).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("build static mTLS client");
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built.http_client.get(format!("{mtls_url}/version")).send().await.unwrap().status().is_success());

    // (5c) mTLS succeeds with `exec` plugin emitting clientCertificateData + clientKeyData!
    let exec_mtls_script = dir.path().join("exec-mtls.py");
    fs::write(
        &exec_mtls_script,
        format!(
            "#!/usr/bin/env python3\nimport json\nprint(json.dumps({{'apiVersion': 'client.authentication.k8s.io/v1', 'kind': 'ExecCredential', 'status': {{'clientCertificateData': open({:?}).read(), 'clientKeyData': open({:?}).read()}}}}))\n",
            cli_crt.to_str().unwrap(),
            cli_key.to_str().unwrap(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exec_mtls_script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let yaml_mtls_exec = minimal_kubeconfig(
        &mtls_url,
        "mtls-exec",
        "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./exec-mtls.py\n",
        "      certificate-authority: good-ca.crt\n",
    );
    let split = split_kubeconfig(&cfg_path, &yaml_mtls_exec).unwrap();
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &base_opts)
        .await
        .expect("build exec mTLS client");
    assert_eq!(built.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built.http_client.get(format!("{mtls_url}/version")).send().await.unwrap().status().is_success());

    // (6) System CA bundle containing BOTH expired `DST Root CA X3` and `Good CA`:
    //     Good CA succeeds while DST Root CA X3 is strictly stripped & rejected!
    let combined_bundle = dir.path().join("system-ca-bundle.pem");
    let mut bundle_bytes = Vec::new();
    bundle_bytes.extend_from_slice(&dst_ca_pem);
    bundle_bytes.push(b'\n');
    bundle_bytes.extend_from_slice(&good_ca_pem);
    fs::write(&combined_bundle, &bundle_bytes).unwrap();

    let sys_ca_opts = ClientBuildOptions {
        system_ca_file_override: Some(combined_bundle),
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    let split_good = split_kubeconfig(&cfg_path, &minimal_kubeconfig(&good_url, "sys-good", "      {}\n", "")).unwrap();
    let built_good = build_cluster_clients(&cfg_path, &split_good[0].kubeconfig, &ClusterPreferences::default(), &sys_ca_opts)
        .await
        .expect("good server with system CA override");
    assert_eq!(built_good.kube_client.apiserver_version().await.unwrap().git_version, "v1.31.2+k3s1");
    assert!(built_good.http_client.get(format!("{good_url}/version")).send().await.unwrap().status().is_success());

    let split_dst = split_kubeconfig(&cfg_path, &minimal_kubeconfig(&dst_url, "sys-dst", "      {}\n", "")).unwrap();
    let built_dst = build_cluster_clients(&cfg_path, &split_dst[0].kubeconfig, &ClusterPreferences::default(), &sys_ca_opts)
        .await
        .expect("dst server client builds");
    assert!(
        built_dst.kube_client.apiserver_version().await.is_err(),
        "DST Root CA X3 MUST be stripped from system CA bundle and rejected by kube_client"
    );
    assert!(
        built_dst.http_client.get(format!("{dst_url}/version")).send().await.is_err(),
        "DST Root CA X3 MUST be stripped from system CA bundle and rejected by http_client"
    );
}

// =============================================================================
// Test 8: Proxy Precedence, Empty String Fallback & NO_PROXY Bypass
// =============================================================================

#[tokio::test]
async fn client_proxy_precedence_empty_string_and_no_proxy() {
    let router = Router::new().route(
        "/version",
        get(|| async {
            Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.0"}))
        }),
    );
    let (target_url, _target_guard) = start_axum_server(router).await;
    let (global_proxy_url, global_hits, _gp_guard) = spawn_dual_mode_proxy().await;
    let (cluster_proxy_url, cluster_hits, _cp_guard) = spawn_dual_mode_proxy().await;

    let dir = TestTempDir::new("proxy");
    let cfg_path = dir.path().join("cfg.yaml");
    let yaml = minimal_kubeconfig(&target_url, "proxy-ctx", "      {}\n", "");
    let split = split_kubeconfig(&cfg_path, &yaml).unwrap();

    // 1. Global https_proxy routes BOTH kube_client and http_client through Global proxy
    let global_opts = ClientBuildOptions {
        global_https_proxy: Some(global_proxy_url.clone()),
        no_proxy_override: Some(String::new()),
        ..Default::default()
    };
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &ClusterPreferences::default(), &global_opts)
        .await
        .expect("global proxy clients");
    assert_eq!(built.effective_proxy.as_deref(), Some(global_proxy_url.as_str()));
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{target_url}/version")).send().await.unwrap();
    assert!(global_hits.load(Ordering::SeqCst) >= 2);
    assert_eq!(cluster_hits.load(Ordering::SeqCst), 0);

    // 2. Per-cluster https_proxy overrides global proxy
    global_hits.store(0, Ordering::SeqCst);
    let cluster_prefs = ClusterPreferences {
        https_proxy: Some(cluster_proxy_url.clone()),
        ..Default::default()
    };
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &cluster_prefs, &global_opts)
        .await
        .expect("cluster proxy clients");
    assert_eq!(built.effective_proxy.as_deref(), Some(cluster_proxy_url.as_str()));
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{target_url}/version")).send().await.unwrap();
    assert!(cluster_hits.load(Ordering::SeqCst) >= 2);
    assert_eq!(global_hits.load(Ordering::SeqCst), 0);

    // 3. Empty string Some("   ") per-cluster proxy falls back to global proxy
    global_hits.store(0, Ordering::SeqCst);
    cluster_hits.store(0, Ordering::SeqCst);
    let empty_cluster_prefs = ClusterPreferences {
        https_proxy: Some("   ".to_owned()),
        ..Default::default()
    };
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &empty_cluster_prefs, &global_opts)
        .await
        .expect("fallback global proxy");
    assert_eq!(built.effective_proxy.as_deref(), Some(global_proxy_url.as_str()));
    let _ = built.kube_client.apiserver_version().await.unwrap();
    assert!(global_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(cluster_hits.load(Ordering::SeqCst), 0);

    // 4. no_proxy_override matching target CIDR bypasses ALL proxies
    global_hits.store(0, Ordering::SeqCst);
    cluster_hits.store(0, Ordering::SeqCst);
    let no_proxy_opts = ClientBuildOptions {
        global_https_proxy: Some(global_proxy_url),
        no_proxy_override: Some("127.0.0.0/8".to_owned()),
        ..Default::default()
    };
    let built = build_cluster_clients(&cfg_path, &split[0].kubeconfig, &cluster_prefs, &no_proxy_opts)
        .await
        .expect("no_proxy bypass");
    assert_eq!(built.effective_proxy, None);
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built.http_client.get(format!("{target_url}/version")).send().await.unwrap();
    assert_eq!(global_hits.load(Ordering::SeqCst), 0);
    assert_eq!(cluster_hits.load(Ordering::SeqCst), 0);
}

// =============================================================================
// Test 9: Health, Metadata (19 Distros + OpenShift), SSAR, NS 403, Concurrency-5 SSRR -> Sidebar
// =============================================================================

#[derive(Clone)]
struct MockDiscoveryState {
    version_status: Arc<AtomicU16>,
    git_version: Arc<parking_lot::RwLock<String>>,
    default_ns_forbid: Arc<AtomicBool>,
    list_ns_forbid: Arc<AtomicBool>,
    list_ns_hits: Arc<AtomicUsize>,
    openshift_enabled: Arc<AtomicBool>,
    ssrr_in_flight: Arc<AtomicUsize>,
    ssrr_max_in_flight: Arc<AtomicUsize>,
    ssrr_incomplete: Arc<AtomicBool>,
    ssrr_delay_ms: u64,
}

#[tokio::test]
async fn discovery_health_metadata_19_distros_ssar_ns403_and_concurrency5_ssrr() {
    let state = MockDiscoveryState {
        version_status: Arc::new(AtomicU16::new(200)),
        git_version: Arc::new(parking_lot::RwLock::new("v1.31.2+openshift".to_owned())),
        default_ns_forbid: Arc::new(AtomicBool::new(false)),
        list_ns_forbid: Arc::new(AtomicBool::new(false)),
        list_ns_hits: Arc::new(AtomicUsize::new(0)),
        openshift_enabled: Arc::new(AtomicBool::new(true)),
        ssrr_in_flight: Arc::new(AtomicUsize::new(0)),
        ssrr_max_in_flight: Arc::new(AtomicUsize::new(0)),
        ssrr_incomplete: Arc::new(AtomicBool::new(false)),
        ssrr_delay_ms: 40,
    };

    let router = Router::new()
        .route(
            "/",
            get(|State(st): State<MockDiscoveryState>| async move {
                let paths = if st.openshift_enabled.load(Ordering::SeqCst) {
                    vec!["/api", "/apis", "/apis/project.openshift.io"]
                } else {
                    vec!["/api", "/apis"]
                };
                Json(json!({ "paths": paths }))
            }),
        )
        .route(
            "/version",
            get(|State(st): State<MockDiscoveryState>| async move {
                let code = st.version_status.load(Ordering::SeqCst);
                let ver = st.git_version.read().clone();
                if code == 200 {
                    (
                        StatusCode::OK,
                        Json(json!({"major": "1", "minor": "31", "gitVersion": ver})),
                    )
                } else {
                    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    (
                        status,
                        Json(json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "code": code,
                            "reason": status.canonical_reason().unwrap_or("Failure"),
                            "message": "simulated failure"
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|State(st): State<MockDiscoveryState>| async move {
                if st.default_ns_forbid.load(Ordering::SeqCst) {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({"kind": "Status", "code": 403, "reason": "Forbidden", "message": "denied"})),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {"name": "default", "uid": "uid-default-ns-1234"}
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/v1/namespaces",
            get(|State(st): State<MockDiscoveryState>| async move {
                st.list_ns_hits.fetch_add(1, Ordering::SeqCst);
                if st.list_ns_forbid.load(Ordering::SeqCst) {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({"kind": "Status", "code": 403, "reason": "Forbidden", "message": "ns forbidden"})),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "NamespaceList",
                            "items": [
                                {"metadata": {"name": "default"}},
                                {"metadata": {"name": "kube-system"}}
                            ]
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                Json(json!({
                    "apiVersion": "v1",
                    "kind": "NodeList",
                    "items": [
                        {"metadata": {"name": "node-1"}},
                        {"metadata": {"name": "node-2"}},
                        {"metadata": {"name": "node-3"}}
                    ]
                }))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post(|Json(body): Json<Value>| async move {
                let attrs = &body["spec"]["resourceAttributes"];
                let verb = attrs["verb"].as_str().unwrap_or("");
                let ns = attrs["namespace"].as_str();
                let allowed = (verb == "create" && ns == Some("kube-system")) || verb == "watch";
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": body["spec"],
                    "status": { "allowed": allowed }
                }))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|State(st): State<MockDiscoveryState>, Json(body): Json<Value>| async move {
                let cur = st.ssrr_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                st.ssrr_max_in_flight.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(st.ssrr_delay_ms)).await;
                st.ssrr_in_flight.fetch_sub(1, Ordering::SeqCst);

                let incomplete = st.ssrr_incomplete.load(Ordering::SeqCst);
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectRulesReview",
                    "spec": body["spec"],
                    "status": {
                        "incomplete": incomplete,
                        "resourceRules": [
                            {"apiGroups": [""], "resources": ["nodes", "pods"], "verbs": ["get", "list"]},
                            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["list"]},
                            {"apiGroups": ["extensions"], "resources": ["ingresses"], "verbs": ["*"]},
                            {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["list"]},
                            {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
                        ],
                        "nonResourceRules": []
                    }
                }))
            }),
        )
        .with_state(state.clone());

    let (server_url, _guard) = start_axum_server(router).await;
    let dir = TestTempDir::new("disc");
    let cfg_path = dir.path().join("cfg.yaml");
    let split = split_kubeconfig(
        &cfg_path,
        &minimal_kubeconfig(&server_url, "disc-ctx", "      {}\n", ""),
    )
    .unwrap();
    let built = build_cluster_clients(
        &cfg_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // 1. Health check: 200 -> AccessGranted, 401/403 -> AccessDenied, 503 -> Offline (fast!)
    let h200 = check_cluster_health(&built.kube_client).await;
    assert_eq!(h200.status, ClusterHealthStatus::AccessGranted);
    assert!(h200.online && h200.accessible);
    assert!(h200.last_seen.as_deref().is_some_and(|s| s.ends_with('Z')));

    state.version_status.store(401, Ordering::SeqCst);
    let h401 = check_cluster_health(&built.kube_client).await;
    assert_eq!(h401.status, ClusterHealthStatus::AccessDenied);
    assert!(h401.online && !h401.accessible);

    state.version_status.store(503, Ordering::SeqCst);
    let start = tokio::time::Instant::now();
    let h503 = check_cluster_health(&built.kube_client).await;
    assert_eq!(h503.status, ClusterHealthStatus::Offline);
    assert!(!h503.online && !h503.accessible);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "503 must return fast (kube default_retry=false!)"
    );
    state.version_status.store(200, Ordering::SeqCst);

    // 2. Metadata: SHA-256(default ns uid), fallback SHA-256(apiUrl), nodes_count=3, OpenShift probe
    let meta = detect_cluster_metadata(
        &built.kube_client,
        &built.http_client,
        &built.api_base_url,
        "my-ocp-ctx",
        Some("v1.31.2+openshift"),
        None,
    )
    .await;
    assert_eq!(meta.version.as_deref(), Some("v1.31.2+openshift"));
    assert_eq!(meta.cluster_id.as_deref(), Some(sha256_hex(b"uid-default-ns-1234").as_str()));
    assert_eq!(meta.nodes_count, Some(3));
    assert_eq!(meta.distribution, ClusterDistribution::Openshift);
    assert!(meta.last_seen.as_deref().is_some_and(|s| s.ends_with('Z')));

    // Fallback cluster_id when default namespace is 403
    state.default_ns_forbid.store(true, Ordering::SeqCst);
    let meta_fb = detect_cluster_metadata(
        &built.kube_client,
        &built.http_client,
        &built.api_base_url,
        "my-k3s-ctx",
        Some("v1.31.2+k3s1"),
        None,
    )
    .await;
    assert_eq!(meta_fb.cluster_id.as_deref(), Some(sha256_hex(built.api_base_url.as_bytes()).as_str()));
    assert_eq!(meta_fb.distribution, ClusterDistribution::K3s);

    // Verify all 19 built-in ClusterDistribution variants map properly
    let distro_cases = [
        ("v1.29.0-rancher1", "ctx", "api.local", false, ClusterDistribution::Rke),
        ("v1.29.0", "rancher-desktop", "api.local", false, ClusterDistribution::RancherDesktop),
        ("v1.31.0+k3s1", "ctx", "api.local", false, ClusterDistribution::K3s),
        ("v1.29.0-gke.100", "ctx", "api.local", false, ClusterDistribution::Gke),
        ("v1.29.0-eks-abc", "ctx", "api.local", false, ClusterDistribution::Eks),
        ("v1.29.0+IKS", "ctx", "api.local", false, ClusterDistribution::Iks),
        ("v1.29.0", "ctx", "foo.hcp.eastus.azmk8s.io", false, ClusterDistribution::Aks),
        ("v1.29.0", "ctx", "abc.k8s.ondigitalocean.com", false, ClusterDistribution::DigitalOcean),
        ("v1.29.0+k0s.0", "ctx", "api.local", false, ClusterDistribution::K0s),
        ("v1.29.0+vmware.1", "ctx", "api.local", false, ClusterDistribution::Vmware),
        ("v1.29.0-mirantis-1", "ctx", "api.local", false, ClusterDistribution::Mirantis),
        ("v1.29.0-aliyun.1", "ctx", "api.local", false, ClusterDistribution::Alibaba),
        ("v1.29.0-CCE.r1", "ctx", "api.local", false, ClusterDistribution::Huawei),
        ("v1.29.0-tke.1", "ctx", "api.local", false, ClusterDistribution::Tencent),
        ("v1.29.0", "minikube", "api.local", false, ClusterDistribution::Minikube),
        ("v1.29.0", "microk8s", "api.local", false, ClusterDistribution::Microk8s),
        ("v1.29.0", "kubernetes-admin@kind-dev", "api.local", false, ClusterDistribution::Kind),
        ("v1.29.0", "docker-desktop", "api.local", false, ClusterDistribution::DockerDesktop),
        ("v1.29.0+custom", "ctx", "api.local", true, ClusterDistribution::Openshift),
    ];
    for (ver, ctx, host, ocp, expected) in distro_cases {
        assert_eq!(ClusterDistribution::detect(ver, ctx, host, ocp).0, expected);
    }

    // 3. SSAR permissions
    let ssar = check_ssar_permissions(&built.kube_client).await;
    assert!(ssar.is_admin);
    assert!(ssar.is_global_watch_enabled);

    // 4. Namespace discovery: accessible_namespaces override skips API, list, and 403 fallback
    let ns_override =
        discover_namespaces(&built.kube_client, &["team-a".to_owned(), "team-b".to_owned()], Some("ctx-ns"))
            .await;
    assert_eq!(ns_override.namespaces, vec!["team-a", "team-b"]);
    assert!(!ns_override.list_forbidden);
    assert_eq!(state.list_ns_hits.load(Ordering::SeqCst), 0);

    let ns_listed = discover_namespaces(&built.kube_client, &[], Some("ctx-ns")).await;
    assert_eq!(ns_listed.namespaces, vec!["default", "kube-system"]);
    assert!(!ns_listed.list_forbidden);

    state.list_ns_forbid.store(true, Ordering::SeqCst);
    let ns_403 = discover_namespaces(&built.kube_client, &[], Some("fallback-ns")).await;
    assert_eq!(ns_403.namespaces, vec!["fallback-ns"]);
    assert!(ns_403.list_forbidden);

    // 5. Concurrency-5 SSRR across 15 namespaces + sidebar tree verification
    let namespaces_15: Vec<String> = (0..15).map(|i| format!("ns-{i}")).collect();
    let known = vec![
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "nodes".to_owned(),
            kind: "Node".to_owned(),
            namespaced: false,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "pods".to_owned(),
            kind: "Pod".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "secrets".to_owned(),
            kind: "Secret".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            api_version: "apps/v1".to_owned(),
            api_name: "deployments".to_owned(),
            kind: "Deployment".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: "extensions".to_owned(),
            version: "v1beta1".to_owned(),
            api_version: "extensions/v1beta1".to_owned(),
            api_name: "ingresses".to_owned(),
            kind: "Ingress".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: "coordination.k8s.io".to_owned(),
            version: "v1".to_owned(),
            api_version: "coordination.k8s.io/v1".to_owned(),
            api_name: "leases".to_owned(),
            kind: "Lease".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
    ];

    let resources_to_show =
        compute_resources_to_show(&built.kube_client, &namespaces_15, &known).await;
    let max_seen = state.ssrr_max_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=5).contains(&max_seen),
        "expected concurrency strictly in 2..=5, observed max_in_flight={max_seen}"
    );
    assert!(resources_to_show.contains(&"nodes".to_owned()));
    assert!(resources_to_show.contains(&"pods".to_owned()));
    assert!(resources_to_show.contains(&"apps/deployments".to_owned()));
    assert!(resources_to_show.contains(&"extensions/ingresses".to_owned()));
    assert!(resources_to_show.contains(&"coordination.k8s.io/leases".to_owned()));
    // Secrets only had `get` verb (not `list`), so MUST NOT appear!
    assert!(!resources_to_show.contains(&"secrets".to_owned()));

    // Feed resources_to_show directly into kh_core::build_sidebar_tree!
    let allowed_set: HashSet<String> = resources_to_show.iter().cloned().collect();
    let sidebar = build_sidebar_tree(Some(&allowed_set), &[]);
    let mut visible_routes = HashSet::new();
    for node in &sidebar {
        if let Some(ref r) = node.route {
            visible_routes.insert(r.clone());
        }
        for child in &node.children {
            if let Some(ref r) = child.route {
                visible_routes.insert(r.clone());
            }
        }
    }
    assert!(visible_routes.contains("/overview"));
    assert!(visible_routes.contains("/nodes"));
    assert!(visible_routes.contains("/pods"));
    assert!(visible_routes.contains("/deployments"));
    assert!(visible_routes.contains("/ingresses"), "extensions/ingresses fallback must unlock /ingresses");
    assert!(visible_routes.contains("/leases"));
    assert!(!visible_routes.contains("/secrets"));

    // Incomplete SSRR status falls back to allowing all discovered resources (including secrets)
    state.ssrr_incomplete.store(true, Ordering::SeqCst);
    let incomplete_res =
        compute_resources_to_show(&built.kube_client, &["default".to_owned()], &known).await;
    assert!(incomplete_res.contains(&"secrets".to_owned()));
}

// =============================================================================
// Test 10: ApiResourceResolver Preferred Version & fallbackApiBases Negotiation
// =============================================================================

#[tokio::test]
async fn api_resource_resolver_preferred_and_fallback_bases() {
    // Cluster A: modern K8s 1.33 (with hypothetical autoscaling/v3 preferred to test allowedUsableVersions,
    // broken aggregated APIService returning 503, and no PodSecurityPolicies!)
    let modern_router = Router::new()
        .route("/api", get(|| async { Json(json!({"versions": ["v1"]})) }))
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "v1",
                    "resources": [
                        {"name": "pods", "singularName": "pod", "namespaced": true, "kind": "Pod", "verbs": ["get","list","watch"]},
                        {"name": "pods/log", "singularName": "", "namespaced": true, "kind": "Pod", "verbs": ["get"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis",
            get(|| async {
                Json(json!({
                    "groups": [
                        {
                            "name": "networking.k8s.io",
                            "versions": [{"groupVersion": "networking.k8s.io/v1", "version": "v1"}],
                            "preferredVersion": {"groupVersion": "networking.k8s.io/v1", "version": "v1"}
                        },
                        {
                            "name": "autoscaling",
                            "versions": [
                                {"groupVersion": "autoscaling/v3", "version": "v3"},
                                {"groupVersion": "autoscaling/v2", "version": "v2"},
                                {"groupVersion": "autoscaling/v1", "version": "v1"}
                            ],
                            "preferredVersion": {"groupVersion": "autoscaling/v3", "version": "v3"}
                        },
                        {
                            "name": "policy",
                            "versions": [{"groupVersion": "policy/v1", "version": "v1"}],
                            "preferredVersion": {"groupVersion": "policy/v1", "version": "v1"}
                        },
                        {
                            "name": "batch",
                            "versions": [{"groupVersion": "batch/v1", "version": "v1"}],
                            "preferredVersion": {"groupVersion": "batch/v1", "version": "v1"}
                        },
                        {
                            "name": "apiextensions.k8s.io",
                            "versions": [{"groupVersion": "apiextensions.k8s.io/v1", "version": "v1"}],
                            "preferredVersion": {"groupVersion": "apiextensions.k8s.io/v1", "version": "v1"}
                        },
                        {
                            "name": "broken.example.io",
                            "versions": [{"groupVersion": "broken.example.io/v1", "version": "v1"}],
                            "preferredVersion": {"groupVersion": "broken.example.io/v1", "version": "v1"}
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/networking.k8s.io/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "networking.k8s.io/v1",
                    "resources": [
                        {"name": "ingresses", "singularName": "ingress", "namespaced": true, "kind": "Ingress", "verbs": ["get","list"]},
                        {"name": "ingressclasses", "singularName": "ingressclass", "namespaced": false, "kind": "IngressClass", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/autoscaling/{ver}",
            get(|axum::extract::Path(ver): axum::extract::Path<String>| async move {
                Json(json!({
                    "groupVersion": format!("autoscaling/{ver}"),
                    "resources": [
                        {"name": "horizontalpodautoscalers", "singularName": "horizontalpodautoscaler", "namespaced": true, "kind": "HorizontalPodAutoscaler", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/policy/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "policy/v1",
                    "resources": [
                        {"name": "poddisruptionbudgets", "singularName": "poddisruptionbudget", "namespaced": true, "kind": "PodDisruptionBudget", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/batch/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "batch/v1",
                    "resources": [
                        {"name": "jobs", "singularName": "job", "namespaced": true, "kind": "Job", "verbs": ["get","list"]},
                        {"name": "cronjobs", "singularName": "cronjob", "namespaced": true, "kind": "CronJob", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/apiextensions.k8s.io/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "apiextensions.k8s.io/v1",
                    "resources": [
                        {"name": "customresourcedefinitions", "singularName": "customresourcedefinition", "namespaced": false, "kind": "CustomResourceDefinition", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/broken.example.io/v1",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"kind": "Status", "code": 503, "reason": "ServiceUnavailable", "message": "aggregated api down"})),
                )
            }),
        );

    let (modern_url, _m_guard) = start_axum_server(modern_router).await;
    let dir = TestTempDir::new("resolver");
    let cfg_path = dir.path().join("cfg.yaml");
    let split = split_kubeconfig(
        &cfg_path,
        &minimal_kubeconfig(&modern_url, "modern", "      {}\n", ""),
    )
    .unwrap();
    let built = build_cluster_clients(
        &cfg_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let outcome = discover_api_resources(&built.kube_client)
        .await
        .expect("modern discovery should succeed despite broken APIService");
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.contains("/apis/broken.example.io/v1")),
        "expected warning for broken group, got: {:?}",
        outcome.warnings
    );

    let r = &outcome.resolver;
    assert_eq!(r.resolve(&ResourceKind::Ingresses).unwrap().api_base_path, "/apis/networking.k8s.io/v1/ingresses");
    assert_eq!(r.resolve(&ResourceKind::IngressClasses).unwrap().api_base_path, "/apis/networking.k8s.io/v1/ingressclasses");
    // HPA ignores hypothetical v3 and picks allowed v2!
    assert_eq!(r.resolve(&ResourceKind::HorizontalPodAutoscalers).unwrap().api_base_path, "/apis/autoscaling/v2/horizontalpodautoscalers");
    assert_eq!(r.resolve(&ResourceKind::PodDisruptionBudgets).unwrap().api_base_path, "/apis/policy/v1/poddisruptionbudgets");
    assert_eq!(r.resolve(&ResourceKind::CronJobs).unwrap().api_base_path, "/apis/batch/v1/cronjobs");
    assert_eq!(r.resolve(&ResourceKind::CustomResourceDefinitions).unwrap().api_base_path, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions");

    // Pods has subresource `pods/log` attached and accurate URL builders
    let pods = r.resolve(&ResourceKind::Pods).unwrap();
    assert_eq!(pods.collection_url(Some("default")), "/api/v1/namespaces/default/pods");
    assert_eq!(pods.object_url(Some("default"), "web-0"), "/api/v1/namespaces/default/pods/web-0");
    assert_eq!(pods.capabilities.subresources.len(), 1);

    // PodSecurityPolicies absent on K8s 1.33 -> KubeError::Discovery
    assert!(matches!(
        r.resolve(&ResourceKind::PodSecurityPolicies),
        Err(KubeError::Discovery(_))
    ));

    // ResourceKind::Custom resolves dynamically
    let custom = r
        .resolve(&ResourceKind::Custom {
            group: "cert-manager.io".to_owned(),
            version: "v1".to_owned(),
            plural: "certificates".to_owned(),
            kind: "Certificate".to_owned(),
            namespaced: true,
        })
        .unwrap();
    assert_eq!(custom.api_base_path, "/apis/cert-manager.io/v1/certificates");
    assert_eq!(
        custom.object_url(Some("tls"), "wildcard"),
        "/apis/cert-manager.io/v1/namespaces/tls/certificates/wildcard"
    );

    // Cluster B: Legacy K8s cluster with extensions/v1beta1, autoscaling/v2beta1, policy/v1beta1, batch/v1beta1, apiextensions/v1beta1
    let legacy_router = Router::new()
        .route("/api", get(|| async { Json(json!({"versions": ["v1"]})) }))
        .route("/api/v1", get(|| async { Json(json!({"groupVersion": "v1", "resources": []})) }))
        .route(
            "/apis",
            get(|| async {
                Json(json!({
                    "groups": [
                        {
                            "name": "extensions",
                            "versions": [{"groupVersion": "extensions/v1beta1", "version": "v1beta1"}],
                            "preferredVersion": {"groupVersion": "extensions/v1beta1", "version": "v1beta1"}
                        },
                        {
                            "name": "autoscaling",
                            "versions": [{"groupVersion": "autoscaling/v2beta1", "version": "v2beta1"}],
                            "preferredVersion": {"groupVersion": "autoscaling/v2beta1", "version": "v2beta1"}
                        },
                        {
                            "name": "policy",
                            "versions": [{"groupVersion": "policy/v1beta1", "version": "v1beta1"}],
                            "preferredVersion": {"groupVersion": "policy/v1beta1", "version": "v1beta1"}
                        },
                        {
                            "name": "batch",
                            "versions": [{"groupVersion": "batch/v1beta1", "version": "v1beta1"}],
                            "preferredVersion": {"groupVersion": "batch/v1beta1", "version": "v1beta1"}
                        },
                        {
                            "name": "apiextensions.k8s.io",
                            "versions": [{"groupVersion": "apiextensions.k8s.io/v1beta1", "version": "v1beta1"}],
                            "preferredVersion": {"groupVersion": "apiextensions.k8s.io/v1beta1", "version": "v1beta1"}
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/extensions/v1beta1",
            get(|| async {
                Json(json!({
                    "groupVersion": "extensions/v1beta1",
                    "resources": [
                        {"name": "ingresses", "singularName": "ingress", "namespaced": true, "kind": "Ingress", "verbs": ["get","list"]},
                        {"name": "ingressclasses", "singularName": "ingressclass", "namespaced": false, "kind": "IngressClass", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/autoscaling/v2beta1",
            get(|| async {
                Json(json!({
                    "groupVersion": "autoscaling/v2beta1",
                    "resources": [
                        {"name": "horizontalpodautoscalers", "singularName": "horizontalpodautoscaler", "namespaced": true, "kind": "HorizontalPodAutoscaler", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/policy/v1beta1",
            get(|| async {
                Json(json!({
                    "groupVersion": "policy/v1beta1",
                    "resources": [
                        {"name": "poddisruptionbudgets", "singularName": "poddisruptionbudget", "namespaced": true, "kind": "PodDisruptionBudget", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/batch/v1beta1",
            get(|| async {
                Json(json!({
                    "groupVersion": "batch/v1beta1",
                    "resources": [
                        {"name": "cronjobs", "singularName": "cronjob", "namespaced": true, "kind": "CronJob", "verbs": ["get","list"]},
                        {"name": "jobs", "singularName": "job", "namespaced": true, "kind": "Job", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route(
            "/apis/apiextensions.k8s.io/v1beta1",
            get(|| async {
                Json(json!({
                    "groupVersion": "apiextensions.k8s.io/v1beta1",
                    "resources": [
                        {"name": "customresourcedefinitions", "singularName": "customresourcedefinition", "namespaced": false, "kind": "CustomResourceDefinition", "verbs": ["get","list"]}
                    ]
                }))
            }),
        );

    let (legacy_url, _l_guard) = start_axum_server(legacy_router).await;
    let split_legacy = split_kubeconfig(
        &cfg_path,
        &minimal_kubeconfig(&legacy_url, "legacy", "      {}\n", ""),
    )
    .unwrap();
    let built_legacy = build_cluster_clients(
        &cfg_path,
        &split_legacy[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let legacy_res = discover_api_resources(&built_legacy.kube_client)
        .await
        .expect("legacy discovery")
        .resolver;
    assert_eq!(legacy_res.resolve(&ResourceKind::Ingresses).unwrap().api_base_path, "/apis/extensions/v1beta1/ingresses");
    assert_eq!(legacy_res.resolve(&ResourceKind::IngressClasses).unwrap().api_base_path, "/apis/extensions/v1beta1/ingressclasses");
    assert_eq!(legacy_res.resolve(&ResourceKind::HorizontalPodAutoscalers).unwrap().api_base_path, "/apis/autoscaling/v2beta1/horizontalpodautoscalers");
    assert_eq!(legacy_res.resolve(&ResourceKind::PodDisruptionBudgets).unwrap().api_base_path, "/apis/policy/v1beta1/poddisruptionbudgets");
    assert_eq!(legacy_res.resolve(&ResourceKind::CronJobs).unwrap().api_base_path, "/apis/batch/v1beta1/cronjobs");
    assert_eq!(legacy_res.resolve(&ResourceKind::Jobs).unwrap().api_base_path, "/apis/batch/v1beta1/jobs");
    assert_eq!(legacy_res.resolve(&ResourceKind::CustomResourceDefinitions).unwrap().api_base_path, "/apis/apiextensions.k8s.io/v1beta1/customresourcedefinitions");
}

// =============================================================================
// Test 11: ClusterManager Full Lifecycle, Live Polling, Pref Rewrite & Disconnect Cleanup
// =============================================================================

#[tokio::test]
async fn cluster_manager_full_lifecycle_polling_prefs_and_disconnect_cleanup() {
    let version_status = Arc::new(AtomicU16::new(200));
    let version_hits = Arc::new(AtomicUsize::new(0));
    let ns_forbid = Arc::new(AtomicBool::new(true));

    let router = Router::new()
        .route(
            "/version",
            get({
                let vs = Arc::clone(&version_status);
                let vh = Arc::clone(&version_hits);
                move || {
                    let vs = Arc::clone(&vs);
                    let vh = Arc::clone(&vh);
                    async move {
                        vh.fetch_add(1, Ordering::SeqCst);
                        let code = vs.load(Ordering::SeqCst);
                        if code == 200 {
                            (
                                StatusCode::OK,
                                Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"})),
                            )
                        } else {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"kind": "Status", "code": 503, "reason": "ServiceUnavailable", "message": "down"})),
                            )
                        }
                    }
                }
            }),
        )
        .route("/api", get(|| async { Json(json!({"versions": ["v1"]})) }))
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "v1",
                    "resources": [
                        {"name": "pods", "singularName": "pod", "namespaced": true, "kind": "Pod", "verbs": ["get","list"]},
                        {"name": "nodes", "singularName": "node", "namespaced": false, "kind": "Node", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route("/apis", get(|| async { Json(json!({"groups": []})) }))
        .route(
            "/api/v1/namespaces",
            get({
                let nf = Arc::clone(&ns_forbid);
                move || {
                    let nf = Arc::clone(&nf);
                    async move {
                        if nf.load(Ordering::SeqCst) {
                            (
                                StatusCode::FORBIDDEN,
                                Json(json!({"kind": "Status", "code": 403, "reason": "Forbidden", "message": "ns forbidden"})),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({"apiVersion": "v1", "kind": "NamespaceList", "items": [{"metadata": {"name": "default"}}]})),
                            )
                        }
                    }
                }
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "uid": "mgr-ns-uid"}}))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "NodeList", "items": [{"metadata": {"name": "n1"}}]}))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": body["spec"],
                    "status": {"allowed": true}
                }))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectRulesReview",
                    "spec": body["spec"],
                    "status": {
                        "incomplete": false,
                        "resourceRules": [{"apiGroups": [""], "resources": ["*"], "verbs": ["*"]}],
                        "nonResourceRules": []
                    }
                }))
            }),
        );

    let (server_url, _srv_guard) = start_axum_server(router).await;
    let dir = TestTempDir::new("manager");
    let kc_path = dir.path().join("kubeconfig.yaml");
    let kc_yaml = format!(
        r#"apiVersion: v1
kind: Config
clusters:
  - name: mgr-c
    cluster:
      server: {server_url}
      certificate-authority-data: ZHVtbXk=
      insecure-skip-tls-verify: true
users:
  - name: mgr-u
    user:
      token: mgr-tok
contexts:
  - name: mgr-ctx
    context:
      cluster: mgr-c
      user: mgr-u
      namespace: ctx-default-ns
current-context: mgr-ctx
"#
    );
    fs::write(&kc_path, &kc_yaml).unwrap();

    let mut model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "mgr-ctx");
    model.preferences.default_namespace = Some("pref-ns-1".to_owned());
    let cluster_id = model.id.clone();

    let mgr = ClusterManager::new(ClusterManagerConfig {
        global_preferences: UserPreferences::default(),
        temp_dir: dir.path().join("temp"),
        config_dir: Some(dir.path().join("cfg")),
        health_poll_interval: Duration::from_millis(50),
        metadata_refresh_interval: Duration::from_millis(120),
        request_timeout: Duration::from_secs(5),
        no_proxy_override: Some("*".to_owned()),
        system_ca_file_override: None,
    });
    mgr.register_cluster(model);
    assert_eq!(mgr.list_clusters().len(), 1);

    let mut rx = mgr.connect(&cluster_id).expect("connect");

    // Register a disconnect hook immediately
    let hook_count = Arc::new(AtomicUsize::new(0));
    mgr.register_disconnect_hook(
        &cluster_id,
        Arc::new({
            let hc = Arc::clone(&hook_count);
            move || {
                hc.fetch_add(1, Ordering::SeqCst);
            }
        }),
    )
    .expect("register disconnect hook");

    // Drain updates until ready == true (and verify NamespaceListForbidden was emitted!)
    let mut saw_log = false;
    let mut saw_meta = false;
    let mut saw_ns_forbidden = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if mgr.state(&cluster_id).is_some_and(|s| s.ready && s.phase == ClusterStatusPhase::Connected)
            && saw_meta
            && saw_ns_forbidden
        {
            break;
        }
        let now = tokio::time::Instant::now();
        assert!(now < deadline, "timed out waiting for cluster ready");
        if let Ok(Some(ev)) = tokio::time::timeout(deadline - now, rx.recv()).await {
            match ev {
                ConnectionUpdate::Log { .. } => saw_log = true,
                ConnectionUpdate::MetadataChanged(_) => saw_meta = true,
                ConnectionUpdate::NamespaceListForbidden { fallback_namespace, .. } => {
                    assert_eq!(fallback_namespace.as_deref(), Some("ctx-default-ns"));
                    saw_ns_forbidden = true;
                }
                ConnectionUpdate::StateChanged(_) => {}
            }
        }
    }
    assert!(saw_log);
    assert!(saw_meta);
    assert!(saw_ns_forbidden);

    let meta = mgr.metadata(&cluster_id).unwrap();
    assert_eq!(meta.distribution, ClusterDistribution::K3s);
    assert_eq!(meta.nodes_count, Some(1));
    assert_eq!(meta.cluster_id.as_deref(), Some(sha256_hex(b"mgr-ns-uid").as_str()));

    // Verify 0o600 temp CLI kubeconfig honors default_namespace AND stripped certificate-authority-data when insecure!
    let temp_kc_path = mgr.temp_kubeconfig_path(&cluster_id).expect("temp kubeconfig path");
    assert!(temp_kc_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&temp_kc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let temp_kc_yaml = fs::read_to_string(&temp_kc_path).unwrap();
    assert!(temp_kc_yaml.contains("pref-ns-1"), "temp kubeconfig must use preferences.default_namespace");
    assert!(
        !temp_kc_yaml.contains("certificate-authority-data"),
        "temp kubeconfig must strip CA data when insecure-skip-tls-verify is true"
    );

    // Update cluster preferences -> temp kubeconfig rewritten atomically!
    mgr.update_cluster_preferences(
        &cluster_id,
        ClusterPreferences {
            default_namespace: Some("pref-ns-2".to_owned()),
            ..Default::default()
        },
    )
    .expect("update cluster preferences");
    let rewritten_yaml = fs::read_to_string(&temp_kc_path).unwrap();
    assert!(rewritten_yaml.contains("pref-ns-2"));

    // Live health poll observes 200 -> 503 -> 200 (Connected -> Offline -> Connected)
    version_status.store(503, Ordering::SeqCst);
    let offline_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < offline_deadline {
        if mgr.state(&cluster_id).is_some_and(|s| !s.online && !s.accessible) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let st_offline = mgr.state(&cluster_id).unwrap();
    assert!(!st_offline.online && !st_offline.accessible);

    version_status.store(200, Ordering::SeqCst);
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < recover_deadline {
        if mgr.state(&cluster_id).is_some_and(|s| s.online && s.accessible && s.ready) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(mgr.state(&cluster_id).unwrap().phase, ClusterStatusPhase::Connected);

    // Hold a weak reference to verify disconnect drops ClusterConnectionContext cleanly!
    let conn_ctx = mgr.connection_context(&cluster_id).expect("connected context");
    let weak_ctx = Arc::downgrade(&conn_ctx);
    let token = conn_ctx.cancellation_token.clone();
    drop(conn_ctx);

    // Disconnect!
    mgr.disconnect(&cluster_id).expect("disconnect");

    assert!(token.is_cancelled(), "CancellationToken must be cancelled on disconnect");
    assert_eq!(hook_count.load(Ordering::SeqCst), 1, "DisconnectHook must fire once");
    assert!(!temp_kc_path.exists(), "temp kubeconfig must be removed on disconnect");
    assert!(mgr.connection_context(&cluster_id).is_none());
    assert!(mgr.temp_kubeconfig_path(&cluster_id).is_none());

    let st_disc = mgr.state(&cluster_id).unwrap();
    assert!(st_disc.disconnected);
    assert!(!st_disc.online);
    assert!(!st_disc.accessible);
    assert!(!st_disc.ready);
    assert_eq!(st_disc.phase, ClusterStatusPhase::Disconnected);

    // Verify background polling tasks stopped and weak context dropped!
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        weak_ctx.strong_count(),
        0,
        "all background tasks and manager refs to ClusterConnectionContext must be dropped"
    );
    let hits_after_disconnect = version_hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        version_hits.load(Ordering::SeqCst),
        hits_after_disconnect,
        "polling must stop completely after disconnect"
    );
}

// =============================================================================
// Test 12: Kubeconfig Regressions (Typed Schema, Indented YAML, Padded Names,
//          URL Guard, Relative Path Idempotence, Traversal, CA Strip, Symlinks)
// =============================================================================

/// Compute a genuine relative path from `from_dir` to `target` without mutating process CWD.
fn make_relative_path(from_dir: &Path, target: &Path) -> PathBuf {
    let from_comps: Vec<_> = from_dir.components().collect();
    let target_comps: Vec<_> = target.components().collect();
    let common = from_comps
        .iter()
        .zip(target_comps.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel = PathBuf::new();
    for _ in common..from_comps.len() {
        rel.push("..");
    }
    for comp in &target_comps[common..] {
        rel.push(comp.as_os_str());
    }
    rel
}

#[tokio::test]
async fn kubeconfig_regressions_schema_indented_padded_urls_relative_traversal_and_symlinks() {
    let dir = TestTempDir::new("kc-reg");

    // 1. Typed schema error (`insecure-skip-tls-verify: "yes"` and `exec: "/bin/sh"`)
    //    must fail validate_kubeconfig_yaml AND leave ZERO orphan files in add_cluster_from_yaml!
    let bad_bool_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://127.0.0.1:6443
      insecure-skip-tls-verify: "yes"
users:
  - name: u1
    user: {}
contexts:
  - name: ctx1
    context:
      cluster: c1
      user: u1
"#;
    let bad_exec_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://127.0.0.1:6443
users:
  - name: u1
    user:
      exec: "/bin/sh"
contexts:
  - name: ctx1
    context:
      cluster: c1
      user: u1
"#;
    let cfg_dir_orphan = dir.path().join("orphan-cfg");
    for bad in [bad_bool_yaml, bad_exec_yaml] {
        let val = validate_kubeconfig_yaml(bad);
        assert!(!val.valid, "typed schema error must fail validation");
        assert!(
            val.errors.iter().any(|e| e.contains("Invalid kubeconfig schema")),
            "expected typed schema error, got: {:?}",
            val.errors
        );
        let add_res = add_cluster_from_yaml(&cfg_dir_orphan, bad);
        assert!(add_res.is_err(), "add_cluster_from_yaml must reject typed schema error");
        let kc_dir = cfg_dir_orphan.join("kubeconfigs");
        let files: Vec<_> = fs::read_dir(&kc_dir)
            .map(|rd| rd.flatten().collect())
            .unwrap_or_default();
        assert!(
            files.is_empty(),
            "failed add_cluster_from_yaml must leave ZERO orphan files, found: {files:?}"
        );
    }

    // 2. Uniformly indented valid YAML must NOT be corrupted by `.trim()`
    let indented_yaml = "\n  apiVersion: v1\n  kind: Config\n  clusters:\n    - name: c1\n      cluster:\n        server: https://127.0.0.1:6443\n  users:\n    - name: u1\n      user: {}\n  contexts:\n    - name: indent-ctx\n      context:\n        cluster: c1\n        user: u1\n";
    let ind_val = validate_kubeconfig_yaml(indented_yaml);
    assert!(ind_val.valid, "indented YAML must validate cleanly: {:?}", ind_val.errors);
    let ind_split = split_kubeconfig(&dir.path().join("indent.yaml"), indented_yaml)
        .expect("split indented YAML");
    assert_eq!(ind_split.len(), 1);
    let ind_cfg_dir = dir.path().join("ind-cfg");
    let ind_added = add_cluster_from_yaml(&ind_cfg_dir, indented_yaml).expect("add indented YAML");
    assert_eq!(
        fs::read_to_string(&ind_added.path).unwrap(),
        indented_yaml,
        "add_cluster_from_yaml must preserve raw pasted YAML verbatim"
    );

    // 3. Whitespace-padded names/URLs round-trip through validate -> split -> kube::Config -> delete
    let pad_file = dir.path().join("padded.yaml");
    let padded_yaml = r#"apiVersion: v1
kind: Config
clusters:
  - name: " padded-cluster "
    cluster:
      server: " https://127.0.0.1:6443 "
users:
  - name: " padded-user "
    user:
      token: padded-tok
contexts:
  - name: " padded-ctx "
    context:
      cluster: "padded-cluster"
      user: "padded-user"
      namespace: " padded-ns "
current-context: " padded-ctx "
"#;
    fs::write(&pad_file, padded_yaml).unwrap();
    assert!(validate_kubeconfig_yaml(padded_yaml).valid);
    let pad_split = split_kubeconfig(&pad_file, padded_yaml).expect("split padded");
    assert_eq!(pad_split.len(), 1);
    assert_eq!(pad_split[0].spec.context_name, "padded-ctx");
    assert_eq!(pad_split[0].spec.api_server, "https://127.0.0.1:6443");
    assert_eq!(pad_split[0].spec.default_namespace.as_deref(), Some("padded-ns"));
    let kube_cfg = kube::Config::from_custom_kubeconfig(
        pad_split[0].kubeconfig.clone(),
        &kube::config::KubeConfigOptions::default(),
    )
    .await
    .expect("isolated padded kubeconfig must load cleanly into kube::Config");
    assert_eq!(kube_cfg.default_namespace, "padded-ns");

    let del_pad = delete_cluster_context(&pad_file, &pad_split[0].spec.context_name, None)
        .expect("delete padded context via spec.context_name");
    assert!(matches!(
        del_pad,
        DeleteContextOutcome::UpdatedFile {
            remaining_contexts_count: 0,
            ..
        }
    ));

    // 4. split_kubeconfig rejects non-HTTP / malformed server URLs (matching validate_kubeconfig_yaml)
    let bad_urls_yaml = r#"apiVersion: v1
kind: Config
clusters:
  - name: ftp-c
    cluster:
      server: ftp://evil.example:6443
  - name: file-c
    cluster:
      server: file:///etc/passwd
  - name: empty-host-c
    cluster:
      server: https://
users:
  - name: u1
    user: {}
contexts:
  - name: ftp-ctx
    context:
      cluster: ftp-c
      user: u1
  - name: file-ctx
    context:
      cluster: file-c
      user: u1
  - name: empty-ctx
    context:
      cluster: empty-host-c
      user: u1
"#;
    let split_bad_urls = split_kubeconfig(&dir.path().join("bad-urls.yaml"), bad_urls_yaml)
        .expect("split parses YAML");
    assert!(
        split_bad_urls.is_empty(),
        "split_kubeconfig must reject ftp://, file://, and empty-host URLs, got: {split_bad_urls:?}"
    );

    // 5. Relative kubeconfig_path with relative tokenFile and relative exec.command works without double/triple joining!
    let router = Router::new().route(
        "/version",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            Json(json!({"major": "1", "minor": "31", "gitVersion": format!("v1.31.0-{auth}")}))
        }),
    );
    let (server_url, _srv_guard) = start_axum_server(router).await;

    let rel_dir = dir.path().join("rel-sub");
    fs::create_dir_all(&rel_dir).unwrap();
    fs::write(rel_dir.join("tok.txt"), "rel-token-42\n").unwrap();
    let rel_exec = rel_dir.join("get-tok.sh");
    fs::write(
        &rel_exec,
        "#!/bin/sh\nprintf '{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"rel-exec-99\"}}\\n'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rel_exec, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cwd = std::env::current_dir().expect("cwd");
    let rel_cfg_path = make_relative_path(&cwd, &rel_dir.join("config.yaml"));
    assert!(rel_cfg_path.is_relative(), "path must be genuinely relative");

    let rel_tf_yaml = minimal_kubeconfig(&server_url, "rel-tf", "      tokenFile: ./tok.txt\n", "");
    let split_tf = split_kubeconfig(&rel_cfg_path, &rel_tf_yaml).unwrap();
    let tf_path_str = split_tf[0].kubeconfig.auth_infos[0]
        .auth_info
        .as_ref()
        .unwrap()
        .token_file
        .as_deref()
        .unwrap();
    assert!(
        Path::new(tf_path_str).is_absolute(),
        "resolved tokenFile must be absolute to prevent double-joining, got: {tf_path_str}"
    );
    let built_tf = build_cluster_clients(
        &rel_cfg_path,
        &split_tf[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("relative kubeconfig_path + relative tokenFile must succeed");
    assert!(
        built_tf
            .kube_client
            .apiserver_version()
            .await
            .unwrap()
            .git_version
            .contains("Bearer rel-token-42")
    );

    let rel_exec_yaml = minimal_kubeconfig(
        &server_url,
        "rel-exec",
        "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./get-tok.sh\n",
        "",
    );
    let split_exec = split_kubeconfig(&rel_cfg_path, &rel_exec_yaml).unwrap();
    let built_exec = build_cluster_clients(
        &rel_cfg_path,
        &split_exec[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("relative kubeconfig_path + relative exec.command must succeed");
    assert!(
        built_exec
            .kube_client
            .apiserver_version()
            .await
            .unwrap()
            .git_version
            .contains("Bearer rel-exec-99")
    );

    // 6. temp_kubeconfig_path prevents path traversal
    let tmp_base = dir.path().join("temp-cli");
    for evil_id in ["a/../../escaped", "..", "", "foo\\bar"] {
        let p = temp_kubeconfig_path(&tmp_base, &ClusterId::new(evil_id));
        assert_eq!(
            p.parent(),
            Some(tmp_base.as_path()),
            "temp_kubeconfig_path must stay strictly flat inside temp_dir for {evil_id:?}: {p:?}"
        );
        let fname = p.file_name().unwrap().to_str().unwrap();
        assert!(fname.starts_with("kh-kubeconfig-"));
        assert!(!fname.contains('/') && !fname.contains('\\') && !fname.contains(".."));
    }

    // 7. write_temp_cli_kubeconfig strips CA even when effective_insecure_tls=false if cluster already insecure,
    //    and preserves bearer token verbatim!
    let already_insec_yaml = minimal_kubeconfig(
        "https://127.0.0.1:6443",
        "insec-ca",
        "      token: keep-my-secret-tok\n",
        "      insecure-skip-tls-verify: true\n      certificate-authority: /etc/ca.crt\n      certificate-authority-data: Q0FEQVRB\n",
    );
    let split_insec = split_kubeconfig(&dir.path().join("insec.yaml"), &already_insec_yaml).unwrap();
    let written_tmp = write_temp_cli_kubeconfig(
        &tmp_base,
        &split_insec[0].spec.id,
        &split_insec[0].kubeconfig,
        None,
        None,
        false,
    )
    .expect("write temp cli kubeconfig");
    let written_str = fs::read_to_string(&written_tmp).unwrap();
    assert!(!written_str.contains("certificate-authority"));
    assert!(!written_str.contains("Q0FEQVRB"));
    assert!(written_str.contains("keep-my-secret-tok"));

    // 8. delete_cluster_context preserves secrets verbatim, handles `..` internal path with config_dir=None,
    //    and refuses split-brain deletion of external symlink -> internal kubeconfig!
    let secrets_file = dir.path().join("secrets-preserve.yaml");
    let secrets_yaml = r#"apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://127.0.0.1:6443
users:
  - name: u1
    user:
      token: super-bearer-tok
      username: admin
      password: super-basic-password
      client-key-data: S0VZREFUQQ==
contexts:
  - name: keep-ctx
    context:
      cluster: c1
      user: u1
  - name: drop-ctx
    context:
      cluster: c1
      user: u1
current-context: keep-ctx
"#;
    fs::write(&secrets_file, secrets_yaml).unwrap();
    delete_cluster_context(&secrets_file, "drop-ctx", None).expect("delete drop-ctx");
    let rewritten = fs::read_to_string(&secrets_file).unwrap();
    assert!(rewritten.contains("super-bearer-tok"));
    assert!(rewritten.contains("super-basic-password"));
    assert!(rewritten.contains("S0VZREFUQQ=="));

    // `..` internal path with config_dir = None
    let dotdot_cfg_dir = dir.path().join("dotdot-cfg");
    let added_dd = add_cluster_from_yaml(
        &dotdot_cfg_dir,
        &minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
    )
    .unwrap();
    let uuid_name = added_dd.path.file_name().unwrap().to_owned();
    let sub_dir = dotdot_cfg_dir.join("kubeconfigs").join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let dotdot_path = sub_dir.join("..").join(&uuid_name);
    let out_dd = delete_cluster_context(&dotdot_path, "only", None).expect("delete via ..");
    assert!(matches!(out_dd, DeleteContextOutcome::DeletedFile { .. }));
    assert!(!added_dd.path.exists(), "internal file must be deleted via .. path");

    // External symlink pointing to `<config_dir>/kubeconfigs/<uuid>` must NOT split-brain-delete!
    #[cfg(unix)]
    {
        let sym_cfg_dir = dir.path().join("sym-internal-cfg");
        let added_sym = add_cluster_from_yaml(
            &sym_cfg_dir,
            &minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
        )
        .unwrap();
        let ext_dir = dir.path().join("ext-links");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_link = ext_dir.join("ext_symlink.yaml");
        std::os::unix::fs::symlink(&added_sym.path, &ext_link).unwrap();

        let out_sym = delete_cluster_context_in(Some(&sym_cfg_dir), &ext_link, "only", None)
            .expect("delete via external symlink");
        assert!(
            matches!(out_sym, DeleteContextOutcome::UpdatedFile { .. }),
            "external symlink to internal file must NOT be classified as standalone internal DeletedFile: {out_sym:?}"
        );
        assert!(
            added_sym.path.exists(),
            "internal file target must remain intact when deleting via external symlink"
        );
    }

    // 9. add_cluster_from_yaml and KubeconfigSyncService agree on ClusterId when config_dir has `.`
    let dot_cfg_dir = dir.path().join(".").join("dot-sync-cfg");
    let added_dot = add_cluster_from_yaml(
        &dot_cfg_dir,
        &minimal_kubeconfig("https://10.8.8.8:6443", "dot-ctx", "      token: d\n", ""),
    )
    .unwrap();
    let mut sync_cfg = KubeconfigSyncConfig::new(&dot_cfg_dir);
    sync_cfg.disable_default_kube_sync = true;
    sync_cfg.debounce_ms = 20;
    let (svc, mut rx) = KubeconfigSyncService::start(sync_cfg).expect("start sync");
    let evs = recv_events_until(&mut rx, 1000, |e| !e.is_empty()).await;
    svc.stop().await;
    assert_eq!(evs.len(), 1);
    match &evs[0] {
        SyncEvent::Upsert(spec) => {
            assert_eq!(
                spec.id, added_dot.contexts[0].id,
                "add_cluster_from_yaml and KubeconfigSyncService MUST produce identical ClusterId"
            );
            assert!(spec.is_internal);
        }
        other => panic!("expected Upsert, got {other:?}"),
    }
}

// =============================================================================
// Test 13: Sync Regressions (1100-Event Backpressure, Late Parent Dir,
//          Symlink Dedup + Target Edits, Deterministic Internal Priority, Default Kube)
// =============================================================================

fn build_many_contexts_kubeconfig(count: usize) -> String {
    let mut s = String::from(
        "apiVersion: v1\nkind: Config\nclusters:\n  - name: c1\n    cluster:\n      server: https://127.0.0.1:6443\nusers:\n  - name: u1\n    user: {}\ncontexts:\n",
    );
    for i in 0..count {
        s.push_str(&format!(
            "  - name: ctx-{i}\n    context:\n      cluster: c1\n      user: u1\n"
        ));
    }
    s
}

#[tokio::test]
async fn sync_regressions_backpressure_late_dir_symlinks_internal_priority_and_default_kube() {
    let dir = TestTempDir::new("sync-reg");

    // 1. >1024 events backpressure: stop() & update_sync_entries() & rescan() NEVER deadlock!
    let huge_ctx_file = dir.path().join("many-1100.yaml");
    fs::write(&huge_ctx_file, build_many_contexts_kubeconfig(1100)).unwrap();

    // Case A: start watching 1100 contexts and call stop() immediately without draining rx!
    {
        let mut cfg = KubeconfigSyncConfig::new(dir.path().join("bp-a-cfg"));
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 20;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            huge_ctx_file.to_string_lossy().into_owned(),
        )];
        let (svc, _rx) = KubeconfigSyncService::start(cfg).expect("start bp-a");
        tokio::time::sleep(Duration::from_millis(80)).await;
        tokio::time::timeout(Duration::from_secs(2), svc.stop())
            .await
            .expect("stop() must NOT deadlock under >1024 queued events");
    }

    // Case B: start empty, call update_sync_entries([1100_ctx_file]) and rescan() on SAME task,
    // then drain rx and verify ALL 1100 Upsert events arrive cleanly!
    {
        let mut cfg = KubeconfigSyncConfig::new(dir.path().join("bp-b-cfg"));
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 20;
        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start bp-b");

        tokio::time::timeout(
            Duration::from_secs(5),
            svc.update_sync_entries(vec![KubeconfigSyncEntry::new(
                huge_ctx_file.to_string_lossy().into_owned(),
            )]),
        )
        .await
        .expect("update_sync_entries must NOT self-deadlock under 1100 contexts")
        .expect("update_sync_entries ok");

        tokio::time::timeout(Duration::from_secs(5), svc.rescan())
            .await
            .expect("rescan must NOT self-deadlock under full channel")
            .expect("rescan ok");

        let mut received = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received < 1100 {
            let now = tokio::time::Instant::now();
            assert!(now < deadline, "timed out draining 1100 events (got {received})");
            match tokio::time::timeout(deadline - now, rx.recv()).await {
                Ok(Some(SyncEvent::Upsert(_))) => received += 1,
                other => panic!("unexpected event while draining 1100 upserts: {other:?}"),
            }
        }
        assert_eq!(received, 1100);
        svc.stop().await;
    }

    // 2. Late-created shared parent dir watches live!
    {
        let future_dir = dir.path().join("future-parent");
        let file_a = future_dir.join("a.yaml");
        let file_b = future_dir.join("b.yaml");

        let mut cfg = KubeconfigSyncConfig::new(dir.path().join("late-dir-cfg"));
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 25;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            file_a.to_string_lossy().into_owned(),
        )];
        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start late-dir");

        fs::create_dir_all(&future_dir).unwrap();
        svc.update_sync_entries(vec![
            KubeconfigSyncEntry::new(file_a.to_string_lossy().into_owned()),
            KubeconfigSyncEntry::new(file_b.to_string_lossy().into_owned()),
        ])
        .await
        .expect("update_sync_entries after dir created");

        fs::write(
            &file_b,
            minimal_kubeconfig("https://10.1.1.1:6443", "late-b", "      token: b\n", ""),
        )
        .unwrap();

        let evs = recv_events_until(&mut rx, 1500, |e| {
            e.iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "late-b"))
        })
        .await;
        assert!(
            evs.iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "late-b")),
            "late-created shared parent dir must receive live events, got: {evs:?}"
        );
        svc.stop().await;
    }

    // 3. Symlink overlap dedup (file symlink + symlinked parent dir) AND live symlink target edits!
    #[cfg(unix)]
    {
        let real_folder = dir.path().join("sym-real-folder");
        let other_dir = dir.path().join("sym-other");
        fs::create_dir_all(&real_folder).unwrap();
        fs::create_dir_all(&other_dir).unwrap();

        let real_file = real_folder.join("cfg.yaml");
        fs::write(
            &real_file,
            minimal_kubeconfig("https://10.2.2.2:6443", "sym-v1", "      token: s1\n", ""),
        )
        .unwrap();

        let file_link = other_dir.join("link.yaml");
        std::os::unix::fs::symlink(&real_file, &file_link).unwrap();

        let dir_link = other_dir.join("dir_link");
        std::os::unix::fs::symlink(&real_folder, &dir_link).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(dir.path().join("sym-dedup-cfg"));
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 30;
        cfg.sync_entries = vec![
            KubeconfigSyncEntry::new(real_folder.to_string_lossy().into_owned()),
            KubeconfigSyncEntry::new(file_link.to_string_lossy().into_owned()),
            KubeconfigSyncEntry::new(dir_link.join("cfg.yaml").to_string_lossy().into_owned()),
        ];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sym dedup");
        let mut init = recv_events_until(&mut rx, 1000, |e| !e.is_empty()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        while let Ok(ev) = rx.try_recv() {
            init.push(ev);
        }
        assert_eq!(
            init.len(),
            1,
            "overlapping real folder + file symlink + dir symlink MUST dedup to 1 Upsert, got: {init:?}"
        );

        // Remove real_folder & dir_link, keeping ONLY file_link -> ZERO premature Remove!
        svc.update_sync_entries(vec![KubeconfigSyncEntry::new(
            file_link.to_string_lossy().into_owned(),
        )])
        .await
        .expect("keep only file_link");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            rx.try_recv().is_err(),
            "removing overlapping roots while symlink still owns cluster must NOT emit premature Remove"
        );

        // Now edit the REAL target file directly (not via link_dir) -> live Remove(v1) + Upsert(v2)!
        fs::write(
            &real_file,
            minimal_kubeconfig("https://10.2.2.3:6443", "sym-v2", "      token: s2\n", ""),
        )
        .unwrap();
        let target_evs = recv_events_until(&mut rx, 2000, |e| {
            e.iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "sym-v2"))
                && e.iter().any(|ev| matches!(ev, SyncEvent::Remove(_)))
        })
        .await;
        assert!(
            target_evs
                .iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "sym-v2")),
            "editing symlink target file must emit live Upsert(sym-v2), got: {target_evs:?}"
        );
        svc.stop().await;
    }

    // 4. Deterministic batch reconciliation: InternalFolder + overlapping user entries ALWAYS
    //    emits exactly 1 Upsert with is_internal=true, file_label=None (zero churn across 6 runs)!
    {
        let int_cfg_dir = dir.path().join("internal-prio-cfg");
        let added = add_cluster_from_yaml(
            &int_cfg_dir,
            &minimal_kubeconfig("https://10.3.3.3:6443", "int-ctx", "      token: i\n", ""),
        )
        .unwrap();
        let int_folder = int_cfg_dir.join("kubeconfigs");

        for round in 0..6 {
            let mut cfg = KubeconfigSyncConfig::new(&int_cfg_dir);
            cfg.disable_default_kube_sync = true;
            cfg.debounce_ms = 20;
            cfg.sync_entries = vec![
                KubeconfigSyncEntry::new(int_folder.to_string_lossy().into_owned()),
                KubeconfigSyncEntry::new(added.path.to_string_lossy().into_owned()),
            ];
            let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal-prio");
            let mut evs = recv_events_until(&mut rx, 1000, |e| !e.is_empty()).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            while let Ok(ev) = rx.try_recv() {
                evs.push(ev);
            }
            svc.stop().await;

            assert_eq!(
                evs.len(),
                1,
                "round {round}: overlapping InternalFolder + user sync entries must emit strictly 1 Upsert (zero churn), got: {evs:?}"
            );
            match &evs[0] {
                SyncEvent::Upsert(spec) => {
                    assert!(spec.is_internal, "round {round}: must win is_internal=true");
                    assert_eq!(spec.file_label, None, "round {round}: internal file_label must be None");
                }
                other => panic!("expected Upsert, got {other:?}"),
            }
        }
    }

    // 5. disable_default_kube_sync = false scans default_kube_dir_override!
    {
        let def_kube = dir.path().join("enabled-default-kube");
        fs::create_dir_all(&def_kube).unwrap();
        fs::write(
            def_kube.join("config"),
            minimal_kubeconfig("https://10.4.4.4:6443", "def-enabled-ctx", "      token: d\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(dir.path().join("def-enabled-cfg"));
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(def_kube);
        cfg.debounce_ms = 20;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start default-enabled");
        let evs = recv_events_until(&mut rx, 1000, |e| {
            e.iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "def-enabled-ctx"))
        })
        .await;
        svc.stop().await;
        assert!(
            evs.iter()
                .any(|ev| matches!(ev, SyncEvent::Upsert(s) if s.context_name == "def-enabled-ctx")),
            "disable_default_kube_sync=false must scan default_kube_dir_override, got: {evs:?}"
        );
    }
}

// =============================================================================
// Test 14: Client Builder & Discovery Regressions (Proxy Redaction, Whitespace
//          Tokens, Cert-Only Exec Parity, Multi-Group Impersonation, RBAC, No OpenShift Probe)
// =============================================================================

#[tokio::test]
async fn client_auth_proxy_and_discovery_regressions() {
    let dir = TestTempDir::new("auth-reg");
    let cfg_path = dir.path().join("cfg.yaml");

    // 1. Proxy credentials redacted from KubeError::Proxy AND Debug for BuiltClusterClients
    for bad_proxy in [
        "ftp://alice:UltraSecretPass99!@proxy.corp:8080",
        "http://alice:UltraSecretPass99!@bad proxy",
    ] {
        let err = resolve_effective_proxy(
            "https://10.0.0.1:6443",
            None,
            &ClusterPreferences::default(),
            &ClientBuildOptions {
                global_https_proxy: Some(bad_proxy.to_owned()),
                no_proxy_override: Some(String::new()),
                ..Default::default()
            },
        )
        .expect_err("bad proxy must error");
        let msg = err.to_string();
        assert!(
            !msg.contains("UltraSecretPass99!") && !msg.contains("alice"),
            "KubeError::Proxy leaked proxy credentials: {msg}"
        );
    }

    let captured_auth = Arc::new(parking_lot::Mutex::new(Vec::<Option<String>>::new()));
    let captured_groups = Arc::new(parking_lot::Mutex::new(Vec::<Vec<String>>::new()));
    let root_probe_hits = Arc::new(AtomicUsize::new(0));

    let router = Router::new()
        .route(
            "/",
            get({
                let hits = Arc::clone(&root_probe_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"paths": ["/api", "/apis"]}))
                    }
                }
            }),
        )
        .route(
            "/version",
            get({
                let auth_log = Arc::clone(&captured_auth);
                let grp_log = Arc::clone(&captured_groups);
                move |headers: HeaderMap| {
                    let auth_log = Arc::clone(&auth_log);
                    let grp_log = Arc::clone(&grp_log);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        auth_log.lock().push(auth);
                        let groups: Vec<String> = headers
                            .get_all("impersonate-group")
                            .iter()
                            .filter_map(|v| v.to_str().ok())
                            .map(str::to_owned)
                            .collect();
                        grp_log.lock().push(groups);
                        Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"}))
                    }
                }
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "uid": "u-1"}}))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "NodeList", "items": []}))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectRulesReview",
                    "spec": body["spec"],
                    "status": {
                        "incomplete": false,
                        "resourceRules": [
                            {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["only-one"], "verbs": ["*"]},
                            {"apiGroups": ["apps"], "verbs": ["*"]},
                            {"resources": ["pods"], "verbs": ["list"]},
                            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["list"]}
                        ],
                        "nonResourceRules": []
                    }
                }))
            }),
        );
    let (server_url, _srv_guard) = start_axum_server(router).await;

    // Verify Debug for BuiltClusterClients redacts valid proxy with credentials
    let plain_split = split_kubeconfig(
        &cfg_path,
        &minimal_kubeconfig(&server_url, "dbg-proxy", "      {}\n", ""),
    )
    .unwrap();
    let built_with_cred_proxy = build_cluster_clients(
        &cfg_path,
        &plain_split[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            global_https_proxy: Some("http://alice:SuperSecretDbg456@127.0.0.1:8888".to_owned()),
            no_proxy_override: Some(String::new()),
            ..Default::default()
        },
    )
    .await
    .expect("client builds with proxy");
    let dbg_str = format!("{built_with_cred_proxy:?}");
    assert!(
        !dbg_str.contains("SuperSecretDbg456") && !dbg_str.contains("alice"),
        "Debug for BuiltClusterClients leaked proxy credentials: {dbg_str}"
    );

    let no_proxy_opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    // 2. Whitespace-only inline token AND whitespace-only exec token rejected!
    let ws_inline_yaml = minimal_kubeconfig(&server_url, "ws-inline", "      token: \"   \\r\\n\"\n", "");
    let ws_inline_split = split_kubeconfig(&cfg_path, &ws_inline_yaml).unwrap();
    let ws_inline_err = build_cluster_clients(
        &cfg_path,
        &ws_inline_split[0].kubeconfig,
        &ClusterPreferences::default(),
        &no_proxy_opts,
    )
    .await
    .expect_err("whitespace-only inline token must be rejected");
    assert!(ws_inline_err.is_auth_failure());

    let ws_exec_script = dir.path().join("ws-exec.sh");
    fs::write(
        &ws_exec_script,
        "#!/bin/sh\nprintf '{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"   \\r\\n\"}}\\n'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ws_exec_script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ws_exec_yaml = minimal_kubeconfig(
        &server_url,
        "ws-exec",
        "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./ws-exec.sh\n",
        "",
    );
    let ws_exec_split = split_kubeconfig(&cfg_path, &ws_exec_yaml).unwrap();
    let ws_exec_err = build_cluster_clients(
        &cfg_path,
        &ws_exec_split[0].kubeconfig,
        &ClusterPreferences::default(),
        &no_proxy_opts,
    )
    .await
    .expect_err("whitespace-only exec token must be rejected");
    assert!(ws_exec_err.is_auth_failure());

    // 3. Cert-only exec plugin clears stale kubeconfig inline `token` on kube_client!
    let (ca_crt, ca_key, _srv_crt, _srv_key) =
        generate_ca_and_server_certs(dir.path(), "exec-cert", "Exec Test CA");
    let (cli_crt, cli_key) = generate_client_cert(dir.path(), "exec-cert", &ca_crt, &ca_key);
    let cert_exec_script = dir.path().join("cert-only-exec.py");
    fs::write(
        &cert_exec_script,
        format!(
            "#!/usr/bin/env python3\nimport json\nprint(json.dumps({{'apiVersion': 'client.authentication.k8s.io/v1', 'kind': 'ExecCredential', 'status': {{'clientCertificateData': open({:?}).read(), 'clientKeyData': open({:?}).read()}}}}))\n",
            cli_crt.to_str().unwrap(),
            cli_key.to_str().unwrap(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cert_exec_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cert_with_stale_tok_yaml = minimal_kubeconfig(
        &server_url,
        "cert-stale",
        "      token: stale-tok-must-not-leak\n      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./cert-only-exec.py\n",
        "",
    );
    let cert_split = split_kubeconfig(&cfg_path, &cert_with_stale_tok_yaml).unwrap();
    let built_cert = build_cluster_clients(
        &cfg_path,
        &cert_split[0].kubeconfig,
        &ClusterPreferences::default(),
        &no_proxy_opts,
    )
    .await
    .expect("build cert-only exec client");
    let _ = built_cert.kube_client.apiserver_version().await.unwrap();
    let _ = built_cert
        .http_client
        .get(format!("{server_url}/version"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        &captured_auth.lock()[..],
        &[None, None],
        "cert-only exec must strip stale inline token on BOTH kube_client and http_client"
    );
    captured_auth.lock().clear();
    captured_groups.lock().clear();

    // 4. Multi-group impersonation headers preserved in default_headers & forwarded by BOTH
    //    kube_client and built_imp.http_request(...) (working around reqwest 0.13.5's
    //    ClientBuilder::default_headers single-value overwrite limitation)!
    let imp_yaml = minimal_kubeconfig(
        &server_url,
        "imp-groups",
        "      token: imp-tok\n      as: alice\n      as-groups:\n        - group-alpha\n        - group-beta\n",
        "",
    );
    let imp_split = split_kubeconfig(&cfg_path, &imp_yaml).unwrap();
    let built_imp = build_cluster_clients(
        &cfg_path,
        &imp_split[0].kubeconfig,
        &ClusterPreferences::default(),
        &no_proxy_opts,
    )
    .await
    .expect("build impersonation client");
    assert!(
        !format!("{built_imp:?}").contains("imp-tok"),
        "Debug for BuiltClusterClients must never leak bearer tokens"
    );
    let header_groups: Vec<&str> = built_imp
        .default_headers
        .get_all("impersonate-group")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(header_groups, vec!["group-alpha", "group-beta"]);
    let _ = built_imp.kube_client.apiserver_version().await.unwrap();
    let _ = built_imp
        .http_request(reqwest::Method::GET, format!("{server_url}/version"))
        .send()
        .await
        .unwrap();
    let expected_groups = vec!["group-alpha".to_owned(), "group-beta".to_owned()];
    assert_eq!(
        &captured_groups.lock()[..],
        &[expected_groups.clone(), expected_groups],
        "both kube_client and http_request must send ALL impersonate-group headers"
    );

    // 5. detect_cluster_metadata must NOT issue OpenShift HTTP probes on known '+' distros like +k3s1!
    let meta = detect_cluster_metadata(
        &built_imp.kube_client,
        &built_imp.http_client,
        &built_imp.api_base_url,
        "k3s-ctx",
        Some("v1.31.2+k3s1"),
        None,
    )
    .await;
    assert_eq!(meta.distribution, ClusterDistribution::K3s);
    assert_eq!(
        root_probe_hits.load(Ordering::SeqCst),
        0,
        "known '+' distro (+k3s1) must NOT trigger redundant OpenShift HTTP probe"
    );

    // 6. Live SSRR compute_resources_to_show rejects resourceNames and omitted apiGroups/resources
    let known_rbac = vec![
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "secrets".to_owned(),
            kind: "Secret".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            api_version: "apps/v1".to_owned(),
            api_name: "deployments".to_owned(),
            kind: "Deployment".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "pods".to_owned(),
            kind: "Pod".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
        kh_kube::DiscoveredApiResource {
            group: String::new(),
            version: "v1".to_owned(),
            api_version: "v1".to_owned(),
            api_name: "configmaps".to_owned(),
            kind: "ConfigMap".to_owned(),
            namespaced: true,
            verbs: vec!["list".to_owned()],
            subresources: vec![],
            is_preferred: true,
        },
    ];
    let allowed_rbac = compute_resources_to_show(
        &built_imp.kube_client,
        &["default".to_owned()],
        &known_rbac,
    )
    .await;
    assert_eq!(
        allowed_rbac,
        vec!["configmaps".to_owned()],
        "RBAC must reject resourceNames-restricted and None apiGroups/resources rules"
    );
}

// =============================================================================
// Test 15: ClusterManager Regressions (Request Timeout, Full-Channel Non-Blocking,
//          Metadata Preservation, Dynamic Namespaces, Invalid Pref Atomicity, 4 Races)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_manager_regressions_timeout_metadata_channel_and_concurrency_races() {
    let dir = TestTempDir::new("mgr-reg");

    // 1. Stalled `/version` (sleeps 5s) MUST enforce request_timeout (200ms) -> Offline ("Connection timed out")!
    {
        let stall_router = Router::new().route(
            "/version",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.0"}))
            }),
        );
        let (stall_url, _stall_guard) = start_axum_server(stall_router).await;
        let kc_path = dir.path().join("stall.yaml");
        fs::write(
            &kc_path,
            minimal_kubeconfig(&stall_url, "stall-ctx", "      {}\n", ""),
        )
        .unwrap();

        let split = split_kubeconfig(&kc_path, &fs::read_to_string(&kc_path).unwrap()).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &ClientBuildOptions {
                request_timeout: Some(Duration::from_millis(200)),
                no_proxy_override: Some("*".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("build stalled client");
        assert_eq!(built.request_timeout, Duration::from_millis(200));

        let t0 = tokio::time::Instant::now();
        let h = check_cluster_health_with_timeout(&built.kube_client, built.request_timeout).await;
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "check_cluster_health_with_timeout must return within timeout"
        );
        assert_eq!(h.status, ClusterHealthStatus::Offline);
        assert_eq!(h.error_message.as_deref(), Some("Connection timed out"));

        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "stall-ctx");
        let cid = model.id.clone();
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("stall-tmp"),
            request_timeout: Duration::from_millis(200),
            health_poll_interval: Duration::from_secs(60),
            metadata_refresh_interval: Duration::from_secs(60),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect stalled");
        let mut saw_timeout_err = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && matches!(ev, ConnectionUpdate::Log { message, .. } if message == "Connection timed out")
            {
                saw_timeout_err = true;
                break;
            }
        }
        assert!(
            saw_timeout_err,
            "ClusterManager::connect must enforce request_timeout and emit 'Connection timed out'"
        );
        mgr.disconnect(&cid).expect("disconnect stalled");
    }

    // Shared fast mock K8s server for full-channel, metadata preservation, prefs, and races
    let version_status = Arc::new(AtomicU16::new(200));
    let version_hits = Arc::new(AtomicUsize::new(0));
    let fast_router = Router::new()
        .route(
            "/version",
            get({
                let vs = Arc::clone(&version_status);
                let vh = Arc::clone(&version_hits);
                move || {
                    let vs = Arc::clone(&vs);
                    let vh = Arc::clone(&vh);
                    async move {
                        vh.fetch_add(1, Ordering::SeqCst);
                        if vs.load(Ordering::SeqCst) == 200 {
                            (
                                StatusCode::OK,
                                Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"})),
                            )
                        } else {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"kind": "Status", "code": 503, "reason": "ServiceUnavailable", "message": "down"})),
                            )
                        }
                    }
                }
            }),
        )
        .route("/api", get(|| async { Json(json!({"versions": ["v1"]})) }))
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "groupVersion": "v1",
                    "resources": [
                        {"name": "pods", "singularName": "pod", "namespaced": true, "kind": "Pod", "verbs": ["get","list"]}
                    ]
                }))
            }),
        )
        .route("/apis", get(|| async { Json(json!({"groups": []})) }))
        .route(
            "/api/v1/namespaces",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "NamespaceList", "items": [{"metadata": {"name": "default"}}]}))
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "uid": "fast-uid"}}))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                Json(json!({"apiVersion": "v1", "kind": "NodeList", "items": [{"metadata": {"name": "n1"}}]}))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": body["spec"],
                    "status": {"allowed": true}
                }))
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectRulesReview",
                    "spec": body["spec"],
                    "status": {
                        "incomplete": false,
                        "resourceRules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}],
                        "nonResourceRules": []
                    }
                }))
            }),
        );
    let (fast_url, _fast_guard) = start_axum_server(fast_router).await;
    let fast_kc = dir.path().join("fast.yaml");
    fs::write(
        &fast_kc,
        minimal_kubeconfig(&fast_url, "fast-ctx", "      token: fast-tok\n", ""),
    )
    .unwrap();

    // 2. Full-channel non-blocking (>150 polls with undrained rx) + ClusterMetadata.prometheus/extra preservation
    //    + dynamic accessible_namespaces + invalid proxy preference atomicity!
    {
        let mut model = ClusterModel::new(fast_kc.to_string_lossy().into_owned(), "fast-ctx");
        let expected_prom = ClusterPrometheusMetadata {
            provider: Some("lens".to_owned()),
            auto_detected: Some(true),
            success: Some(true),
        };
        model.metadata.prometheus = Some(expected_prom.clone());
        model
            .metadata
            .extra
            .insert("ext.example/owner".to_owned(), json!("platform-team"));
        let cid = model.id.clone();

        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("fullchan-tmp"),
            health_poll_interval: Duration::from_millis(10),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        mgr.register_cluster(model.clone());

        // Keep `_undrained_rx` alive and NEVER call `.recv()` on it!
        let _undrained_rx = mgr.connect(&cid).expect("connect fullchan");

        // Wait until ready AND >150 health polls have executed without draining the 128-slot channel!
        let poll_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < poll_deadline {
            if mgr.state(&cid).is_some_and(|s| s.ready)
                && version_hits.load(Ordering::SeqCst) >= 160
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            version_hits.load(Ordering::SeqCst) >= 160,
            "health poll loop must NEVER block when 128-slot rx is undrained (hits={})",
            version_hits.load(Ordering::SeqCst)
        );

        // Verify metadata.prometheus & metadata.extra survived BOTH initial connect AND periodic refreshes!
        let meta = mgr.metadata(&cid).unwrap();
        assert_eq!(meta.prometheus, Some(expected_prom.clone()));
        assert_eq!(meta.extra.get("ext.example/owner"), Some(&json!("platform-team")));
        assert_eq!(meta.distribution, ClusterDistribution::K3s);

        // Verify ClusterConnectionContext exposes request_timeout
        let ctx = mgr.connection_context(&cid).expect("conn ctx");
        assert_eq!(ctx.request_timeout, Duration::from_secs(3));

        // Verify live 200 -> 503 -> 200 STILL transitions cleanly with completely full undrained rx!
        version_status.store(503, Ordering::SeqCst);
        let d1 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < d1 {
            if mgr.state(&cid).is_some_and(|s| !s.online && !s.accessible) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(mgr.state(&cid).is_some_and(|s| !s.online && !s.accessible));

        version_status.store(200, Ordering::SeqCst);
        let d2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < d2 {
            if mgr.state(&cid).is_some_and(|s| s.online && s.accessible && s.ready) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(mgr.state(&cid).is_some_and(|s| s.online && s.accessible && s.ready));

        // Update accessible_namespaces dynamically via register_cluster -> picked up on next refresh!
        let mut updated_model = model.clone();
        updated_model.accessible_namespaces = vec!["dyn-ns-a".to_owned(), "dyn-ns-b".to_owned()];
        mgr.register_cluster(updated_model);
        let d3 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < d3 {
            if mgr
                .state(&cid)
                .is_some_and(|s| s.allowed_namespaces == vec!["dyn-ns-a", "dyn-ns-b"])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            mgr.state(&cid).unwrap().allowed_namespaces,
            vec!["dyn-ns-a", "dyn-ns-b"]
        );

        // Invalid proxy pref must return Err(Proxy) AND MUST NOT mutate/persist stored preferences!
        let err = mgr
            .update_cluster_preferences(
                &cid,
                ClusterPreferences {
                    https_proxy: Some("ftp://invalid-scheme:21".to_owned()),
                    default_namespace: Some("should-not-persist".to_owned()),
                    ..Default::default()
                },
            )
            .expect_err("invalid proxy pref must fail");
        assert!(matches!(err, KubeError::Proxy(_)));
        let stored = mgr
            .list_clusters()
            .into_iter()
            .find(|c| c.id == cid)
            .unwrap();
        assert_eq!(stored.preferences.https_proxy, None);
        assert_eq!(stored.preferences.default_namespace, None);

        mgr.disconnect(&cid).expect("disconnect fullchan");
    }

    // 3. Concurrency Race A: 4 concurrent `connect(&id)` tasks -> 100% hooks fired, zero leaked files!
    {
        let tmp_dir = dir.path().join("race-concurrent-connect");
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: tmp_dir.clone(),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));
        let model = ClusterModel::new(fast_kc.to_string_lossy().into_owned(), "fast-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);

        let registered_hooks = Arc::new(AtomicUsize::new(0));
        let fired_hooks = Arc::new(AtomicUsize::new(0));

        for _ in 0..20 {
            let barrier = Arc::new(tokio::sync::Barrier::new(4));
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..4 {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                let reg = Arc::clone(&registered_hooks);
                let fired = Arc::clone(&fired_hooks);
                set.spawn(async move {
                    b.wait().await;
                    let _rx = m.connect(&id).expect("concurrent connect");
                    if m.register_disconnect_hook(
                        &id,
                        Arc::new(move || {
                            fired.fetch_add(1, Ordering::SeqCst);
                        }),
                    )
                    .is_ok()
                    {
                        reg.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
            while set.join_next().await.is_some() {}
        }
        mgr.disconnect(&cid).expect("final disconnect");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            fired_hooks.load(Ordering::SeqCst),
            registered_hooks.load(Ordering::SeqCst),
            "100% of registered DisconnectHooks must fire under concurrent connect()"
        );
        let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
            .map(|rd| rd.flatten().collect())
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "zero temp files may leak: {leftovers:?}");
    }

    // 4. Concurrency Race B: Fast supersede Gen 1 vs Gen 2 NEVER deletes Gen 2's live temp kubeconfig!
    {
        let tmp_dir = dir.path().join("race-supersede");
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: tmp_dir.clone(),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(fast_kc.to_string_lossy().into_owned(), "fast-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);

        for round in 0..30u64 {
            let _rx1 = mgr.connect(&cid).expect("gen1");
            tokio::time::sleep(Duration::from_micros((round * 73) % 2500)).await;
            let _rx2 = mgr.connect(&cid).expect("gen2");
            let d = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < d {
                if mgr.state(&cid).is_some_and(|s| s.ready) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            let p = mgr.temp_kubeconfig_path(&cid).expect("gen2 temp path");
            assert!(
                p.exists(),
                "round {round}: Gen 1 must NEVER delete Gen 2's live temp kubeconfig!"
            );
        }
        mgr.disconnect(&cid).expect("disconnect supersede");
    }

    // 5. Concurrency Race C: update_cluster_preferences racing disconnect() NEVER resurrects temp file!
    {
        let tmp_dir = dir.path().join("race-prefs-disc");
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: tmp_dir.clone(),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));
        let model = ClusterModel::new(fast_kc.to_string_lossy().into_owned(), "fast-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);

        for round in 0..25 {
            let _rx = mgr.connect(&cid).expect("connect");
            let d = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < d {
                if mgr.state(&cid).is_some_and(|s| s.ready) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let barrier = Arc::new(std::sync::Barrier::new(2));
            let t1 = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = m.update_cluster_preferences(
                        &id,
                        ClusterPreferences {
                            default_namespace: Some(format!("ns-{round}")),
                            ..Default::default()
                        },
                    );
                })
            };
            let t2 = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = m.disconnect(&id);
                })
            };
            t1.join().unwrap();
            t2.join().unwrap();

            let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
                .map(|rd| rd.flatten().collect())
                .unwrap_or_default();
            assert!(
                leftovers.is_empty(),
                "round {round}: update_cluster_preferences must NEVER resurrect temp file after disconnect: {leftovers:?}"
            );
        }
    }

    // 6. Concurrency Race D: Auth error (missing tokenFile) racing disconnect() NEVER corrupts Disconnected state!
    {
        let bad_auth_kc = dir.path().join("missing-tokenfile.yaml");
        fs::write(
            &bad_auth_kc,
            minimal_kubeconfig(&fast_url, "bad-auth", "      tokenFile: ./does-not-exist.tok\n", ""),
        )
        .unwrap();

        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("race-auth-disc"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));
        let model = ClusterModel::new(bad_auth_kc.to_string_lossy().into_owned(), "bad-auth");
        let cid = model.id.clone();
        mgr.register_cluster(model);

        for round in 0..100 {
            let _rx = mgr.connect(&cid).expect("connect bad-auth");
            if round % 3 == 0 {
                tokio::task::yield_now().await;
            }
            mgr.disconnect(&cid).expect("disconnect bad-auth");
            tokio::time::sleep(Duration::from_millis(2)).await;
            let st = mgr.state(&cid).unwrap();
            assert!(
                st.disconnected
                    && !st.online
                    && !st.accessible
                    && !st.ready
                    && st.phase == ClusterStatusPhase::Disconnected,
                "round {round}: stale emit_client_build_error corrupted disconnected state: {st:?}"
            );
        }
    }
}

// =============================================================================
// Test 16 (Iter 3): Kubeconfig Strict URI, Length Bound, Lexical `..` & Symlinks
// =============================================================================

#[tokio::test]
async fn iter3_kubeconfig_strict_uri_length_bound_lexical_dotdot_and_symlinks() {
    let dir = TestTempDir::new("iter3-kc");

    // 1. C1-I2-BUG3: Reject server URLs with embedded \n, \r, \t, or unescaped spaces
    //    in BOTH validate_kubeconfig_yaml and split_kubeconfig so kube::Config never diverges.
    let bad_urls = [
        "\"https://127.0.0.1\\n:6443\"",
        "\"https://127.0.0.1\\r:6443\"",
        "\"https://127.0.0.1\\t:6443\"",
        "\"https://127.0.0.1:6443/a b\"",
    ];
    for bad in bad_urls {
        let yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n  - name: c\n    cluster:\n      server: {bad}\nusers:\n  - name: u\n    user: {{}}\ncontexts:\n  - name: ctx\n    context:\n      cluster: c\n      user: u\ncurrent-context: ctx\n"
        );
        let val = validate_kubeconfig_yaml(&yaml);
        assert!(
            !val.valid,
            "server URL {bad} must fail validate_kubeconfig_yaml"
        );
        let split = split_kubeconfig(&dir.path().join("bad-uri.yaml"), &yaml)
            .expect("YAML itself parses");
        assert!(
            split.is_empty(),
            "server URL {bad} must be rejected by split_kubeconfig, got {split:?}"
        );
    }

    // Valid RFC 3986 URLs with percent-encoding/query/IPv6 pass validate, split, AND kube::Config.
    let good_yaml = minimal_kubeconfig("https://[::1]:6443/k8s%20api?v=1", "ok-ctx", "      token: t\n", "");
    assert!(validate_kubeconfig_yaml(&good_yaml).valid);
    let good_split = split_kubeconfig(&dir.path().join("good-uri.yaml"), &good_yaml).unwrap();
    assert_eq!(good_split.len(), 1);
    let kube_cfg = kube::Config::from_custom_kubeconfig(
        good_split[0].kubeconfig.clone(),
        &kube::config::KubeConfigOptions::default(),
    )
    .await;
    assert!(kube_cfg.is_ok(), "accepted URL must parse cleanly in kube::Config: {kube_cfg:?}");

    // 2. C1-I2-BUG5: Oversized 300-char ASCII alphanumeric ClusterId must hash safely (no ENAMETOOLONG).
    let long_id = ClusterId::new("a".repeat(300));
    let tmp_dir = dir.path().join("long-id-tmp");
    let expected_path = temp_kubeconfig_path(&tmp_dir, &long_id);
    let fname = expected_path.file_name().unwrap().to_str().unwrap();
    assert!(
        fname.len() <= 142,
        "temp filename must stay within Linux/eCryptfs limits: len={}",
        fname.len()
    );
    let written = write_temp_cli_kubeconfig(
        &tmp_dir,
        &long_id,
        &good_split[0].kubeconfig,
        Some("ns1"),
        None,
        false,
    )
    .expect("write_temp_cli_kubeconfig must succeed for 300-char ClusterId");
    assert_eq!(written, expected_path);
    assert!(written.exists());

    // 3. C1-I2-BUG6: Excess `..` past root must not leak `/..` into resolved relative paths.
    let dotdot_abs = PathBuf::from("/..").join(
        dir.path()
            .strip_prefix("/")
            .expect("temp dir under /")
            .join("rel-root-cfg.yaml"),
    );
    let rel_ca_yaml = minimal_kubeconfig(
        "https://127.0.0.1:6443",
        "rel-ctx",
        "      token: t\n",
        "      certificate-authority: ca.crt\n",
    );
    let rel_items = split_kubeconfig(&dotdot_abs, &rel_ca_yaml).unwrap();
    assert_eq!(rel_items.len(), 1);
    let resolved_ca = rel_items[0].kubeconfig.clusters[0]
        .cluster
        .as_ref()
        .unwrap()
        .certificate_authority
        .as_deref()
        .unwrap();
    assert!(
        !resolved_ca.starts_with("/.."),
        "excess `..` past root must be dropped cleanly, got: {resolved_ca}"
    );
    assert_eq!(Path::new(resolved_ca), dir.path().join("ca.crt"));

    // Relative path with multiple leading `..` targeting `<dir>/kubeconfigs/<uuid>` with config_dir=None.
    let rel_cfg_dir = dir.path().join("rel-none-cfg");
    let added_rel = add_cluster_from_yaml(
        &rel_cfg_dir,
        &minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
    )
    .unwrap();
    let cwd = std::env::current_dir().unwrap();
    let rel_from_cwd = make_relative_path(&cwd, &added_rel.path);
    let out_rel = delete_cluster_context(&rel_from_cwd, "only", None)
        .expect("delete via leading ../.. path");
    assert!(
        matches!(out_rel, DeleteContextOutcome::DeletedFile { .. }),
        "expected DeletedFile via relative path with leading .., got {out_rel:?}"
    );
    assert!(!added_rel.path.exists());

    // 4. C1-I2-BUG7: Symlinks inside `kubeconfigs/` must NEVER be split-brain deleted as DeletedFile
    //    (both config_dir = Some and config_dir = None), while regular files inside a symlinked
    //    config_dir still delete cleanly.
    #[cfg(unix)]
    {
        // (a) Internal symlink alias inside `<cfg>/kubeconfigs/` -> `<cfg>/kubeconfigs/<uuid>`
        let cfg_a = dir.path().join("bug7-cfg-a");
        let added_a = add_cluster_from_yaml(
            &cfg_a,
            &minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
        )
        .unwrap();
        let alias_link = cfg_a.join("kubeconfigs").join("alias-link");
        std::os::unix::fs::symlink(&added_a.path, &alias_link).unwrap();
        let out_a = delete_cluster_context_in(Some(&cfg_a), &alias_link, "only", None)
            .expect("delete via internal symlink alias");
        assert!(
            matches!(out_a, DeleteContextOutcome::UpdatedFile { .. }),
            "internal symlink alias must NOT return DeletedFile: {out_a:?}"
        );
        assert!(added_a.path.exists(), "real internal file must remain intact");

        // (b) config_dir == None: symlink named `<any>/kubeconfigs/<uuid>` -> external real file
        let ext_dir = dir.path().join("bug7-ext");
        let fake_kc_dir = dir.path().join("bug7-none").join("kubeconfigs");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&fake_kc_dir).unwrap();
        let real_ext = ext_dir.join("real.yaml");
        fs::write(
            &real_ext,
            minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
        )
        .unwrap();
        let uuid_link = fake_kc_dir.join(Uuid::new_v4().to_string());
        std::os::unix::fs::symlink(&real_ext, &uuid_link).unwrap();
        let out_b = delete_cluster_context(&uuid_link, "only", None)
            .expect("delete via none-branch uuid symlink");
        assert!(
            matches!(out_b, DeleteContextOutcome::UpdatedFile { .. }),
            "symlink inside kubeconfigs/ with config_dir=None must NOT return DeletedFile: {out_b:?}"
        );
        assert!(real_ext.exists(), "external target file must remain intact");

        // (c) Regular file accessed via symlinked config_dir STILL returns DeletedFile
        let real_cfg_c = dir.path().join("bug7-real-cfg-c");
        let added_c = add_cluster_from_yaml(
            &real_cfg_c,
            &minimal_kubeconfig("https://127.0.0.1:6443", "only", "      token: t\n", ""),
        )
        .unwrap();
        let sym_cfg_c = dir.path().join("bug7-sym-cfg-c");
        std::os::unix::fs::symlink(&real_cfg_c, &sym_cfg_c).unwrap();
        let via_sym_cfg = sym_cfg_c
            .join("kubeconfigs")
            .join(added_c.path.file_name().unwrap());
        let out_c = delete_cluster_context_in(Some(&sym_cfg_c), &via_sym_cfg, "only", None)
            .expect("delete regular file through symlinked config_dir");
        assert!(
            matches!(out_c, DeleteContextOutcome::DeletedFile { .. }),
            "regular file inside symlinked config_dir must still be DeletedFile: {out_c:?}"
        );
        assert!(!added_c.path.exists());
    }
}

// =============================================================================
// Test 17 (Iter 3): Sync Dir Recreate/Rename/Retarget, Type Flips & Dangling Symlinks
// =============================================================================

#[tokio::test]
async fn iter3_sync_dir_recreate_rename_retarget_type_flip_and_dangling_symlinks() {
    let dir = TestTempDir::new("iter3-sync");

    // 1. C1-I2-BUG1: Deleted & recreated UserFolder, Renamed & recreated UserFolder,
    //    Recreated DefaultKubeFolder, and Recreated UserFile parent dir ALL regain live watch after rescan().
    {
        let cfg_dir = dir.path().join("bug1-cfg");
        let default_kube = dir.path().join("bug1-default-kube");
        let user_folder_del = dir.path().join("bug1-user-del");
        let user_folder_mv = dir.path().join("bug1-user-mv");
        let user_file_parent = dir.path().join("bug1-userfile-parent");
        let user_file = user_file_parent.join("single.yaml");

        fs::create_dir_all(&default_kube).unwrap();
        fs::create_dir_all(&user_folder_del).unwrap();
        fs::create_dir_all(&user_folder_mv).unwrap();
        fs::create_dir_all(&user_file_parent).unwrap();
        fs::write(
            &user_file,
            minimal_kubeconfig("https://10.1.0.1:6443", "uf-init", "      token: t\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(default_kube.clone());
        cfg.debounce_ms = 30;
        cfg.sync_entries = vec![
            KubeconfigSyncEntry {
                file_path: user_folder_del.to_string_lossy().into_owned(),
            },
            KubeconfigSyncEntry {
                file_path: user_folder_mv.to_string_lossy().into_owned(),
            },
            KubeconfigSyncEntry {
                file_path: user_file.to_string_lossy().into_owned(),
            },
        ];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-init"))
        })
        .await;
        assert!(
            init.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-init"))
        );

        // (a) Delete & recreate UserFolder
        fs::remove_dir_all(&user_folder_del).unwrap();
        fs::create_dir_all(&user_folder_del).unwrap();
        fs::write(
            user_folder_del.join("a.yaml"),
            minimal_kubeconfig("https://10.1.1.1:6443", "del-a", "      token: t\n", ""),
        )
        .unwrap();
        svc.rescan().await.expect("rescan after del recreate");
        let after_rescan_a = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "del-a"))
        })
        .await;
        assert!(
            after_rescan_a
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "del-a"))
        );

        // Live write AFTER rescan must be detected without another rescan!
        fs::write(
            user_folder_del.join("b.yaml"),
            minimal_kubeconfig("https://10.1.1.2:6443", "del-b-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_b = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "del-b-live"))
        })
        .await;
        assert!(
            live_b
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "del-b-live")),
            "recreated UserFolder must regain live watching after rescan: {live_b:?}"
        );

        // (b) Rename & recreate UserFolder
        let moved_dir = dir.path().join("bug1-user-moved-away");
        fs::rename(&user_folder_mv, &moved_dir).unwrap();
        fs::create_dir_all(&user_folder_mv).unwrap();
        svc.rescan().await.expect("rescan after rename recreate");
        fs::write(
            user_folder_mv.join("b2.yaml"),
            minimal_kubeconfig("https://10.1.2.2:6443", "mv-b2-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_b2 = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "mv-b2-live"))
        })
        .await;
        assert!(
            live_b2
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "mv-b2-live")),
            "renamed+recreated UserFolder must regain live watching after rescan: {live_b2:?}"
        );

        // (c) Delete & recreate DefaultKubeFolder
        fs::remove_dir_all(&default_kube).unwrap();
        fs::create_dir_all(&default_kube).unwrap();
        svc.rescan().await.expect("rescan after default_kube recreate");
        fs::write(
            default_kube.join("k3.yaml"),
            minimal_kubeconfig("https://10.1.3.3:6443", "dk-k3-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_k3 = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-k3-live"))
        })
        .await;
        assert!(
            live_k3
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-k3-live")),
            "recreated DefaultKubeFolder must regain live watching after rescan: {live_k3:?}"
        );

        // (d) Delete & recreate UserFile parent dir
        fs::remove_dir_all(&user_file_parent).unwrap();
        fs::create_dir_all(&user_file_parent).unwrap();
        svc.rescan().await.expect("rescan after userfile parent recreate");
        fs::write(
            &user_file,
            minimal_kubeconfig("https://10.1.4.4:6443", "uf-u2-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_u2 = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-u2-live"))
        })
        .await;
        assert!(
            live_u2
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-u2-live")),
            "recreated UserFile parent dir must regain live watching after rescan: {live_u2:?}"
        );

        svc.stop().await;
    }

    // 2. C1-I2-BUG1 (symlinked folder retarget): `sym_dir -> real1` retargeted to `real2`
    #[cfg(unix)]
    {
        let cfg_dir = dir.path().join("bug1-sym-cfg");
        let real1 = dir.path().join("bug1-real1");
        let real2 = dir.path().join("bug1-real2");
        fs::create_dir_all(&real1).unwrap();
        fs::create_dir_all(&real2).unwrap();
        fs::write(
            real1.join("r1.yaml"),
            minimal_kubeconfig("https://10.2.1.1:6443", "sym-r1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            real2.join("r2.yaml"),
            minimal_kubeconfig("https://10.2.2.1:6443", "sym-r2", "      token: t\n", ""),
        )
        .unwrap();

        let sym_dir = dir.path().join("bug1-sym-dir");
        std::os::unix::fs::symlink(&real1, &sym_dir).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 30;
        cfg.sync_entries = vec![KubeconfigSyncEntry {
            file_path: sym_dir.to_string_lossy().into_owned(),
        }];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sym sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-r1"))
        })
        .await;
        assert!(
            init.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-r1"))
        );

        // Retarget symlink `sym_dir` -> `real2`
        fs::remove_file(&sym_dir).unwrap();
        std::os::unix::fs::symlink(&real2, &sym_dir).unwrap();

        // Live retarget (parent watch) discovers `sym-r2` automatically (and rescan reinforces it).
        let retarget_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-r2"))
        })
        .await;
        assert!(
            retarget_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-r2")),
            "retargeted symlinked folder must discover new target contents: {retarget_evs:?}"
        );

        // Subsequent file written into `real2` MUST emit live Upsert without rescan!
        fs::write(
            real2.join("c.yaml"),
            minimal_kubeconfig("https://10.2.2.2:6443", "sym-c-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_c = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-c-live"))
        })
        .await;
        assert!(
            live_c
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-c-live")),
            "retargeted symlinked folder must watch new target directory live: {live_c:?}"
        );

        svc.stop().await;
    }

    // 3. C1-I2-BUG2: Non-existent folder entry created later (missing -> dir) AND
    //    existing UserFolder replaced by regular file (dir -> file) both re-classify cleanly.
    {
        let cfg_dir = dir.path().join("bug2-cfg");
        let future_folder = dir.path().join("bug2-future-folder");
        let flip_entry = dir.path().join("bug2-dir-to-file");
        fs::create_dir_all(&flip_entry).unwrap();
        fs::write(
            flip_entry.join("old.yaml"),
            minimal_kubeconfig("https://10.3.0.1:6443", "flip-old-dir", "      token: t\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 30;
        cfg.sync_entries = vec![
            KubeconfigSyncEntry {
                file_path: future_folder.to_string_lossy().into_owned(),
            },
            KubeconfigSyncEntry {
                file_path: flip_entry.to_string_lossy().into_owned(),
            },
        ];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start bug2 sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "flip-old-dir"))
        })
        .await;
        assert!(
            init.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "flip-old-dir"))
        );

        // Promote non-existent entry -> UserFolder
        fs::create_dir_all(&future_folder).unwrap();
        fs::write(
            future_folder.join("late.yaml"),
            minimal_kubeconfig("https://10.3.1.1:6443", "late-folder-ctx", "      token: t\n", ""),
        )
        .unwrap();
        svc.rescan().await.expect("rescan future_folder");
        let evs_late = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "late-folder-ctx"))
        })
        .await;
        assert!(
            evs_late
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "late-folder-ctx")),
            "late-created user folder entry must promote from UserFile to UserFolder: {evs_late:?}"
        );

        // Subsequent file in promoted folder emits live event!
        fs::write(
            future_folder.join("late2.yaml"),
            minimal_kubeconfig("https://10.3.1.2:6443", "late-folder-live2", "      token: t\n", ""),
        )
        .unwrap();
        let evs_late2 = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "late-folder-live2"))
        })
        .await;
        assert!(
            evs_late2
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "late-folder-live2"))
        );

        // Demote UserFolder -> UserFile (replace directory with regular kubeconfig file)
        fs::remove_dir_all(&flip_entry).unwrap();
        fs::write(
            &flip_entry,
            minimal_kubeconfig("https://10.3.2.1:6443", "flip-now-file", "      token: t\n", ""),
        )
        .unwrap();
        svc.rescan().await.expect("rescan dir->file flip");
        let evs_flip = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "flip-now-file"))
        })
        .await;
        assert!(
            evs_flip
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "flip-now-file")),
            "UserFolder flipped to regular file must demote to UserFile and discover clusters: {evs_flip:?}"
        );

        svc.stop().await;
    }

    // 4. C1-I2-BUG4: Dangling symlinks inside watched folders track target creation at start()
    //    AND retain target watching across rescan() while temporarily dangling; circular loops
    //    produce 0 clusters cleanly without hanging.
    #[cfg(unix)]
    {
        let cfg_dir = dir.path().join("bug4-cfg");
        let watched = dir.path().join("bug4-watched");
        let target_dir = dir.path().join("bug4-targets");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&target_dir).unwrap();

        let dangling_target = target_dir.join("future-target.yaml");
        let dangling_link = watched.join("dangling.yaml");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

        let transient_target = target_dir.join("transient-target.yaml");
        fs::write(
            &transient_target,
            minimal_kubeconfig("https://10.4.0.1:6443", "trans-v1", "      token: t\n", ""),
        )
        .unwrap();
        let transient_link = watched.join("transient.yaml");
        std::os::unix::fs::symlink(&transient_target, &transient_link).unwrap();

        // Circular symlink loop inside watched folder must not hang or error
        let loop_a = watched.join("loop-a.yaml");
        let loop_b = watched.join("loop-b.yaml");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 30;
        cfg.sync_entries = vec![KubeconfigSyncEntry {
            file_path: watched.to_string_lossy().into_owned(),
        }];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start bug4 sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "trans-v1"))
        })
        .await;
        assert!(
            init.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "trans-v1"))
        );

        // (a) Create target of initially-dangling symlink -> must emit live Upsert!
        fs::write(
            &dangling_target,
            minimal_kubeconfig("https://10.4.1.1:6443", "dangling-born", "      token: t\n", ""),
        )
        .unwrap();
        let evs_3a = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dangling-born"))
        })
        .await;
        assert!(
            evs_3a
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dangling-born")),
            "dangling symlink in watched folder must track target creation live: {evs_3a:?}"
        );

        // (b) Delete target of valid symlink, run rescan() while dangling, then recreate target!
        fs::remove_file(&transient_target).unwrap();
        svc.rescan().await.expect("rescan while symlink dangling");
        let _ = recv_events_until(&mut rx, 1500, |evs| {
            evs.iter().any(|e| matches!(e, SyncEvent::Remove(_)))
        })
        .await;

        fs::write(
            &transient_target,
            minimal_kubeconfig("https://10.4.2.1:6443", "trans-reborn", "      token: t\n", ""),
        )
        .unwrap();
        let evs_3b = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "trans-reborn"))
        })
        .await;
        assert!(
            evs_3b
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "trans-reborn")),
            "temporarily dangling symlink must keep target parent watch across rescan: {evs_3b:?}"
        );

        svc.stop().await;
    }
}

// =============================================================================
// Test 18 (Iter 3): Proxy Redaction, as-user-extra & Basic Parity, NO_PROXY `+`,
//                   OpenShift Multi-Group Impersonation & Custom Group-Qualified Version
// =============================================================================

#[tokio::test]
async fn iter3_auth_proxy_redaction_as_user_extra_basic_noproxy_and_openshift_impersonation() {
    let dir = TestTempDir::new("iter3-auth");

    // 1. C2-I2-BUG2 + R1-NB2: Zero username/password leaks across ALL malformed proxy variants
    //    in resolve_effective_proxy, ClusterManager::update_cluster_preferences, AND connect logs.
    {
        let kc_path = dir.path().join("proxy-leak.yaml");
        fs::write(
            &kc_path,
            minimal_kubeconfig("https://127.0.0.1:6443", "p-ctx", "      token: t\n", ""),
        )
        .unwrap();

        let leak_cases = [
            "alice:VerySecretProxyPwd987@proxy.corp:8080",
            "socks5:alice:VerySecretProxyPwd987@proxy.corp:1080",
            "http://alice:p/VerySecretProxyPwd987@proxy.corp:8080",
            "http://alice:p?VerySecretProxyPwd987@proxy.corp:8080",
            "http://alice:p#VerySecretProxyPwd987@proxy.corp:8080",
        ];

        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("proxy-leak-tmp"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(2),
            no_proxy_override: Some(String::new()),
            ..Default::default()
        });

        for (idx, bad_proxy) in leak_cases.iter().enumerate() {
            let prefs = ClusterPreferences {
                https_proxy: Some((*bad_proxy).to_owned()),
                ..Default::default()
            };
            let direct_err = resolve_effective_proxy(
                "https://127.0.0.1:6443",
                None,
                &prefs,
                &ClientBuildOptions::default(),
            )
            .expect_err("malformed proxy must fail");
            let direct_msg = direct_err.to_string();
            assert!(
                !direct_msg.contains("alice") && !direct_msg.contains("VerySecretProxyPwd987"),
                "resolve_effective_proxy leaked credentials for {bad_proxy}: {direct_msg}"
            );

            let mut model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "p-ctx");
            model.id = ClusterId::new(format!("leak-cluster-{idx}"));
            let cid = model.id.clone();
            mgr.register_cluster(model.clone());

            let pref_err = mgr
                .update_cluster_preferences(&cid, prefs.clone())
                .expect_err("update_cluster_preferences must fail for malformed proxy");
            let pref_msg = pref_err.to_string();
            assert!(
                !pref_msg.contains("alice") && !pref_msg.contains("VerySecretProxyPwd987"),
                "update_cluster_preferences leaked credentials for {bad_proxy}: {pref_msg}"
            );

            model.preferences = prefs;
            mgr.register_cluster(model);
            let mut rx = mgr.connect(&cid).expect("start connect");
            let mut saw_error_log = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
                    Ok(Some(ConnectionUpdate::Log { level, message })) => {
                        assert!(
                            !message.contains("alice")
                                && !message.contains("VerySecretProxyPwd987"),
                            "ConnectionUpdate::Log leaked credentials for {bad_proxy}: {message}"
                        );
                        if level == ConnectionLogLevel::Error {
                            saw_error_log = true;
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            assert!(saw_error_log, "expected error log for bad proxy {bad_proxy}");
            mgr.disconnect(&cid).expect("disconnect");
        }

        // Also verify `http://alice:p@xx/VerySecretProxyPwd987@proxy.corp:8080` (valid URL with
        // second `@` in path) redacts completely in `Debug for BuiltClusterClients`!
        let split_p = split_kubeconfig(
            &kc_path,
            &minimal_kubeconfig("https://127.0.0.1:6443", "p-ctx", "      token: t\n", ""),
        )
        .unwrap();
        let built_p = build_cluster_clients(
            &kc_path,
            &split_p[0].kubeconfig,
            &ClusterPreferences {
                https_proxy: Some("http://alice:p@xx/VerySecretProxyPwd987@proxy.corp:8080".to_owned()),
                ..Default::default()
            },
            &ClientBuildOptions {
                no_proxy_override: Some(String::new()),
                ..Default::default()
            },
        )
        .await
        .expect("build client with dual-@ proxy");
        let dbg_str = format!("{built_p:?}");
        assert!(
            !dbg_str.contains("alice") && !dbg_str.contains("VerySecretProxyPwd987"),
            "Debug for BuiltClusterClients leaked credentials: {dbg_str}"
        );
    }

    // 2. C2-I2-BUG5: Live wire-header parity between `kube_client` and `http_request`
    //    for `as-user-extra` (including percent-escaped keys + multi-value) AND passwordless Basic auth.
    {
        type CapturedHeaders = Arc<parking_lot::Mutex<Vec<(String, Vec<(String, String)>)>>>;
        let captured: CapturedHeaders = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/version",
                get(
                    |State(cap): State<CapturedHeaders>, headers: HeaderMap| async move {
                        let pairs: Vec<(String, String)> = headers
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_owned(),
                                    v.to_str().unwrap_or("").to_owned(),
                                )
                            })
                            .collect();
                        cap.lock().push(("/version".to_owned(), pairs));
                        Json(json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.0" }))
                    },
                ),
            )
            .with_state(Arc::clone(&captured));
        let (url, _srv) = start_axum_server(app).await;

        // (a) `as-user-extra` parity
        let extra_yaml = minimal_kubeconfig(
            &url,
            "extra-ctx",
            "      token: imp-tok\n      as: alice-imp\n      as-uid: uid-99\n      as-groups:\n        - grp-a\n        - grp-b\n      as-user-extra:\n        scopes:\n          - read\n          - write\n        example.io/team:\n          - platform\n",
            "",
        );
        let extra_kc_path = dir.path().join("extra.yaml");
        let extra_split = split_kubeconfig(&extra_kc_path, &extra_yaml).unwrap();
        let built = build_cluster_clients(
            &extra_kc_path,
            &extra_split[0].kubeconfig,
            &ClusterPreferences::default(),
            &ClientBuildOptions {
                no_proxy_override: Some("*".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("build extra clients");

        let _ = built.kube_client.apiserver_version().await.expect("kube /version");
        let _ = built
            .http_request(reqwest::Method::GET, format!("{url}/version"))
            .send()
            .await
            .expect("http_request /version");

        let log = captured.lock().clone();
        assert_eq!(log.len(), 2);
        let extract = |pairs: &[(String, String)], name: &str| -> Vec<String> {
            pairs
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .collect()
        };
        for header_name in [
            "authorization",
            "impersonate-user",
            "impersonate-uid",
            "impersonate-group",
            "impersonate-extra-scopes",
            "impersonate-extra-example.io%2fteam",
        ] {
            let kube_vals = extract(&log[0].1, header_name);
            let http_vals = extract(&log[1].1, header_name);
            assert!(
                !kube_vals.is_empty(),
                "expected kube_client to send header {header_name}"
            );
            assert_eq!(
                kube_vals, http_vals,
                "kube_client vs http_request header mismatch on {header_name}"
            );
        }

        // (b) Passwordless Basic auth (`username: alice`, no `password`) parity
        captured.lock().clear();
        let basic_yaml = minimal_kubeconfig(&url, "basic-ctx", "      username: alice\n", "");
        let basic_kc_path = dir.path().join("basic-nopass.yaml");
        let basic_split = split_kubeconfig(&basic_kc_path, &basic_yaml).unwrap();
        let built_basic = build_cluster_clients(
            &basic_kc_path,
            &basic_split[0].kubeconfig,
            &ClusterPreferences::default(),
            &ClientBuildOptions {
                no_proxy_override: Some("*".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("build passwordless basic clients");

        let _ = built_basic
            .kube_client
            .apiserver_version()
            .await
            .expect("kube basic /version");
        let _ = built_basic
            .http_request(reqwest::Method::GET, format!("{url}/version"))
            .send()
            .await
            .expect("http_request basic /version");

        let basic_log = captured.lock().clone();
        assert_eq!(basic_log.len(), 2);
        let expected_auth = vec![format!("Basic {}", BASE64_STANDARD.encode("alice:"))];
        assert_eq!(extract(&basic_log[0].1, "authorization"), expected_auth);
        assert_eq!(extract(&basic_log[1].1, "authorization"), expected_auth);
    }

    // 3. C2-I2-BUG7: Reject leading `+` in NO_PROXY ports and CIDR prefixes
    {
        let ipv6 = reqwest::Url::parse("https://[::1]:6443").unwrap();
        let ipv4 = reqwest::Url::parse("https://127.0.0.1:6443").unwrap();
        assert!(!matches_no_proxy(&ipv6, "[::1]:+6443"));
        assert!(!matches_no_proxy(&ipv4, "127.0.0.1:+6443"));
        assert!(!matches_no_proxy(&ipv4, "127.0.0.0/+8"));
    }

    // 4. C2-I2-BUG3: End-to-end ClusterManager::connect OpenShift detection when server requires
    //    the FIRST of multiple `impersonate-group` headers on `GET /` and `GET /apis/project.openshift.io`.
    {
        let has_required_group = |headers: &HeaderMap| -> bool {
            headers
                .get_all("impersonate-group")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|g| g == "openshift-reader")
        };

        let app = Router::new()
            .route(
                "/version",
                get(move || async move {
                    Json(json!({ "major": "1", "minor": "28", "gitVersion": "v1.28.3+7b2c3d4" }))
                }),
            )
            .route(
                "/",
                get(move |headers: HeaderMap| async move {
                    if !has_required_group(&headers) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "kind": "Status", "status": "Failure", "code": 403 })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "paths": ["/api", "/apis", "/apis/project.openshift.io"] })),
                    )
                }),
            )
            .route(
                "/apis/project.openshift.io",
                get(move |headers: HeaderMap| async move {
                    if !has_required_group(&headers) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "kind": "Status", "status": "Failure", "code": 403 })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "name": "project.openshift.io" })),
                    )
                }),
            )
            .route(
                "/api",
                get(|| async { Json(json!({ "kind": "APIVersions", "versions": ["v1"] })) }),
            )
            .route(
                "/api/v1",
                get(|| async {
                    Json(json!({
                        "kind": "APIResourceList",
                        "groupVersion": "v1",
                        "resources": [
                            { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get", "list", "watch"] }
                        ]
                    }))
                }),
            )
            // Omit `project.openshift.io` from `/apis` so `detect_cluster_metadata` MUST run `probe_openshift_api`!
            .route(
                "/apis",
                get(|| async { Json(json!({ "kind": "APIGroupList", "groups": [] })) }),
            )
            .route(
                "/api/v1/namespaces",
                get(|| async {
                    Json(json!({
                        "apiVersion": "v1",
                        "kind": "NamespaceList",
                        "items": [{ "metadata": { "name": "default", "uid": "os-uid-1" } }]
                    }))
                }),
            )
            .route(
                "/api/v1/namespaces/default",
                get(|| async {
                    Json(json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "default", "uid": "os-uid-1" } }))
                }),
            )
            .route(
                "/api/v1/nodes",
                get(|| async { Json(json!({ "apiVersion": "v1", "kind": "NodeList", "items": [] })) }),
            )
            .route(
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                post(|| async { Json(json!({ "status": { "allowed": true } })) }),
            )
            .route(
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                post(|| async {
                    Json(json!({
                        "status": {
                            "incomplete": false,
                            "resourceRules": [{ "apiGroups": ["*"], "resources": ["*"], "verbs": ["*"] }]
                        }
                    }))
                }),
            );
        let (os_url, _srv) = start_axum_server(app).await;

        let os_kc = dir.path().join("openshift-imp.yaml");
        fs::write(
            &os_kc,
            minimal_kubeconfig(
                &os_url,
                "os-ctx",
                "      token: os-tok\n      as: os-user\n      as-groups:\n        - openshift-reader\n        - secondary-group\n",
                "",
            ),
        )
        .unwrap();

        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("os-tmp"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(os_kc.to_string_lossy().into_owned(), "os-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let _rx = mgr.connect(&cid).expect("connect openshift");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if mgr.state(&cid).is_some_and(|s| s.ready) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let meta = mgr.metadata(&cid).expect("openshift metadata");
        assert_eq!(
            meta.distribution,
            ClusterDistribution::Openshift,
            "OpenShift detection must forward all impersonate-group headers via kube_client"
        );
        mgr.disconnect(&cid).expect("disconnect openshift");
    }

    // 5. C2-I2-BUG6: ResourceKind::Custom with empty `group` and `version: "example.io/v1"`
    {
        let resolver = ApiResourceResolver::default();
        let res = resolver
            .resolve(&ResourceKind::Custom {
                group: String::new(),
                version: "example.io/v1".to_owned(),
                plural: "widgets".to_owned(),
                kind: "Widget".to_owned(),
                namespaced: true,
            })
            .expect("resolve custom");
        assert_eq!(res.api_resource.group, "example.io");
        assert_eq!(res.api_resource.version, "v1");
        assert_eq!(res.api_base_path, "/apis/example.io/v1/widgets");
    }
}

// =============================================================================
// Test 19 (Iter 3): ClusterManager connect/disconnect Lock Atomicity,
//                   SSRR Timeout Sidebar Preservation & Stable Per-ID Temp Locks
// =============================================================================

#[tokio::test]
async fn iter3_manager_connect_disconnect_lock_gap_ssrr_timeout_and_remove_reregister_lock() {
    let dir = TestTempDir::new("iter3-mgr");

    let ssrr_should_stall = Arc::new(AtomicBool::new(false));
    let app = Router::new()
        .route(
            "/version",
            get(|| async {
                Json(json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.2" }))
            }),
        )
        .route(
            "/api",
            get(|| async { Json(json!({ "kind": "APIVersions", "versions": ["v1"] })) }),
        )
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "kind": "APIResourceList",
                    "groupVersion": "v1",
                    "resources": [
                        { "name": "nodes", "namespaced": false, "kind": "Node", "verbs": ["get", "list"] },
                        { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get", "list", "watch"] },
                        { "name": "pods/log", "namespaced": true, "kind": "Pod", "verbs": ["get"] }
                    ]
                }))
            }),
        )
        .route(
            "/apis",
            get(|| async { Json(json!({ "kind": "APIGroupList", "groups": [] })) }),
        )
        .route(
            "/api/v1/namespaces",
            get(|| async {
                Json(json!({
                    "apiVersion": "v1",
                    "kind": "NamespaceList",
                    "items": [{ "metadata": { "name": "default", "uid": "mgr-uid-1" } }]
                }))
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "default", "uid": "mgr-uid-1" } }))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async { Json(json!({ "apiVersion": "v1", "kind": "NodeList", "items": [] })) }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post(|| async { Json(json!({ "status": { "allowed": true } })) }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post({
                let stall = Arc::clone(&ssrr_should_stall);
                move || {
                    let stall = Arc::clone(&stall);
                    async move {
                        if stall.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        Json(json!({
                            "status": {
                                "incomplete": false,
                                "resourceRules": [{
                                    "apiGroups": [""],
                                    "resources": ["nodes", "pods"],
                                    "verbs": ["list"]
                                }]
                            }
                        }))
                    }
                }
            }),
        );
    let (url, _srv) = start_axum_server(app).await;

    let kc_path = dir.path().join("iter3-mgr.yaml");
    fs::write(
        &kc_path,
        minimal_kubeconfig(&url, "iter3-ctx", "      token: t\n", ""),
    )
    .unwrap();

    // 1. C2-I2-BUG1: 60 barrier-synchronized multi-threaded rounds of connect() vs disconnect()
    //    with derived child tokens -> NEVER left stuck in Connecting after disconnect()!
    {
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("race-bug1"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));
        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "iter3-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);

        let rt_handle = tokio::runtime::Handle::current();
        for round in 0..60u64 {
            let _rx1 = mgr.connect(&cid).expect("gen1 connect");
            let d = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < d {
                if mgr.connection_context(&cid).is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // Attach derived child tokens to Gen 1 (as M2B/M2C subsystems do) so cancelling Gen 1
            // exercises real work inside connect()'s critical section.
            let mut held_children = Vec::new();
            if let Some(ctx) = mgr.connection_context(&cid) {
                for _ in 0..128 {
                    held_children.push(ctx.cancellation_token.child_token());
                }
            }

            let barrier = Arc::new(std::sync::Barrier::new(2));
            let delay_us = (round * 17) % 350;
            let t1 = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                let h = rt_handle.clone();
                std::thread::spawn(move || {
                    let _enter = h.enter();
                    b.wait();
                    let _ = m.connect(&id);
                })
            };
            let t2 = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    if delay_us > 0 {
                        std::thread::sleep(Duration::from_micros(delay_us));
                    }
                    let _ = m.disconnect(&id);
                })
            };
            t1.join().unwrap();
            t2.join().unwrap();
            drop(held_children);

            // If disconnect won (no active connection exists), state MUST be Disconnected!
            let is_active = mgr
                .register_disconnect_hook(&cid, Arc::new(|| {}))
                .is_ok();
            if !is_active {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let st = mgr.state(&cid).expect("state");
                assert!(
                    st.disconnected && st.phase == ClusterStatusPhase::Disconnected,
                    "round {round}: no active connection yet state stuck at {st:?}"
                );
            } else {
                mgr.disconnect(&cid).expect("cleanup winner");
            }
        }
    }

    // 2. C2-I2-BUG4 (Periodic refresh SSRR timeout): MUST retain prior `resources_to_show`
    //    and emit a warning rather than wiping sidebar to `[]`.
    {
        ssrr_should_stall.store(false, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("ssrr-periodic"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(50),
            request_timeout: Duration::from_millis(150),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "iter3-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect periodic ssrr");

        let d = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < d {
            if mgr
                .state(&cid)
                .is_some_and(|s| s.ready && s.resources_to_show == vec!["nodes", "pods"])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            mgr.state(&cid).unwrap().resources_to_show,
            vec!["nodes", "pods"]
        );

        // Drain initial messages, then flip SSRR to stall past request_timeout (150ms).
        while rx.try_recv().is_ok() {}
        ssrr_should_stall.store(true, Ordering::SeqCst);

        let mut saw_timeout_warning = false;
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < wait_deadline {
            match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
                Ok(Some(ConnectionUpdate::Log {
                    level: ConnectionLogLevel::Warning,
                    message,
                })) if message.contains("SelfSubjectRulesReview") => {
                    saw_timeout_warning = true;
                    break;
                }
                Ok(Some(_)) => {}
                _ => {}
            }
        }
        assert!(saw_timeout_warning, "expected SSRR timeout warning update");
        let after = mgr.state(&cid).unwrap();
        assert!(after.ready);
        assert_eq!(
            after.resources_to_show,
            vec!["nodes", "pods"],
            "periodic SSRR timeout must retain prior resources_to_show instead of wiping to []"
        );
        mgr.disconnect(&cid).expect("disconnect periodic ssrr");
    }

    // 3. C2-I2-BUG4 (Initial connect SSRR timeout): MUST fall back to discovered primary resource
    //    keys (excluding subresources like `pods/log`) instead of `[]`.
    {
        ssrr_should_stall.store(true, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("ssrr-initial"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_millis(150),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "iter3-ctx");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let _rx = mgr.connect(&cid).expect("connect initial ssrr timeout");

        let d = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < d {
            if mgr.state(&cid).is_some_and(|s| s.ready) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let st = mgr.state(&cid).unwrap();
        assert!(st.ready);
        assert_eq!(
            st.resources_to_show,
            vec!["nodes", "pods"],
            "initial SSRR timeout must fall back to discovered primary resources (excluding pods/log)"
        );
        mgr.disconnect(&cid).expect("disconnect initial ssrr");
        ssrr_should_stall.store(false, Ordering::SeqCst);
    }

    // 4. R1-NB4: Rapid remove_cluster(id) + immediate re-register_cluster(id) + connect(id)
    //    shares the stable per-ID temp_file_lock with zero deadlocks and zero leaked temp files.
    {
        let tmp_dir = dir.path().join("r1-nb4-remove-rereg");
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: tmp_dir.clone(),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));
        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "iter3-ctx");
        let cid = model.id.clone();
        let rt_handle = tokio::runtime::Handle::current();

        for _ in 0..25 {
            mgr.register_cluster(model.clone());
            let _rx = mgr.connect(&cid).expect("connect before remove");
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let t_remove = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = m.remove_cluster(&id);
                })
            };
            let t_rereg = {
                let m = Arc::clone(&mgr);
                let mdl = model.clone();
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                let h = rt_handle.clone();
                std::thread::spawn(move || {
                    let _enter = h.enter();
                    b.wait();
                    m.register_cluster(mdl);
                    let _ = m.connect(&id);
                })
            };
            t_remove.join().unwrap();
            t_rereg.join().unwrap();

            // Post-round consistency: if `cid` is registered with no active connection,
            // `ClusterState` MUST be Disconnected (never stranded in `Connecting`).
            if let Some(st) = mgr.state(&cid)
                && mgr.register_disconnect_hook(&cid, Arc::new(|| {})).is_err()
            {
                assert!(
                    st.disconnected && st.phase == ClusterStatusPhase::Disconnected,
                    "registered cluster with no active connection must be Disconnected, got {st:?}"
                );
            }
        }
        mgr.disconnect_all();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
            .map(|rd| rd.flatten().collect())
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "rapid remove+re-register must leak zero temp kubeconfigs: {leftovers:?}"
        );
    }
}

// =============================================================================
// Test 20 (Iter 4): remove_cluster / disconnect Atomicity Under Contention (R1-I3-B1 / C2-I3-BUG1)
//                   & Periodic Refresh Resilience on NS Timeout/500 & SSAR Timeout/500 (C2-I3-BUG2)
// =============================================================================

#[tokio::test]
async fn iter4_manager_remove_disconnect_atomicity_and_periodic_refresh_resilience() {
    let dir = TestTempDir::new("iter4-mgr");

    // Modes:
    // ns_mode:   0 = 200 OK ["default", "prod"], 1 = stall (timeout), 2 = HTTP 500, 3 = HTTP 403
    // ssar_mode: 0 = 200 OK allowed=true,        1 = stall (timeout), 2 = HTTP 500
    let ns_mode = Arc::new(AtomicU16::new(0));
    let ssar_mode = Arc::new(AtomicU16::new(0));

    let app = Router::new()
        .route(
            "/version",
            get(|| async {
                Json(json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.4" }))
            }),
        )
        .route(
            "/api",
            get(|| async { Json(json!({ "kind": "APIVersions", "versions": ["v1"] })) }),
        )
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "kind": "APIResourceList",
                    "groupVersion": "v1",
                    "resources": [
                        { "name": "nodes", "namespaced": false, "kind": "Node", "verbs": ["get", "list"] },
                        { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get", "list", "watch"] }
                    ]
                }))
            }),
        )
        .route(
            "/apis",
            get(|| async { Json(json!({ "kind": "APIGroupList", "groups": [] })) }),
        )
        .route(
            "/api/v1/namespaces",
            get({
                let mode = Arc::clone(&ns_mode);
                move || {
                    let mode = Arc::clone(&mode);
                    async move {
                        match mode.load(Ordering::SeqCst) {
                            1 => {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                (StatusCode::OK, Json(json!({ "apiVersion": "v1", "kind": "NamespaceList", "items": [] })))
                            }
                            2 => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({
                                    "kind": "Status",
                                    "status": "Failure",
                                    "message": "transient etcd blip",
                                    "code": 500
                                })),
                            ),
                            3 => (
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "kind": "Status",
                                    "status": "Failure",
                                    "reason": "Forbidden",
                                    "message": "namespaces is forbidden",
                                    "code": 403
                                })),
                            ),
                            _ => (
                                StatusCode::OK,
                                Json(json!({
                                    "apiVersion": "v1",
                                    "kind": "NamespaceList",
                                    "items": [
                                        { "metadata": { "name": "default", "uid": "ns-uid-def" } },
                                        { "metadata": { "name": "prod", "uid": "ns-uid-prod" } }
                                    ]
                                })),
                            ),
                        }
                    }
                }
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": { "name": "default", "uid": "ns-uid-def" }
                }))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async { Json(json!({ "apiVersion": "v1", "kind": "NodeList", "items": [] })) }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post({
                let mode = Arc::clone(&ssar_mode);
                move || {
                    let mode = Arc::clone(&mode);
                    async move {
                        match mode.load(Ordering::SeqCst) {
                            1 => {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                (StatusCode::OK, Json(json!({ "status": { "allowed": true } })))
                            }
                            2 => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({
                                    "kind": "Status",
                                    "status": "Failure",
                                    "message": "apiserver authz unavailable",
                                    "code": 500
                                })),
                            ),
                            _ => (
                                StatusCode::OK,
                                Json(json!({ "status": { "allowed": true } })),
                            ),
                        }
                    }
                }
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|| async {
                Json(json!({
                    "status": {
                        "incomplete": false,
                        "resourceRules": [{
                            "apiGroups": [""],
                            "resources": ["nodes", "pods"],
                            "verbs": ["list"]
                        }]
                    }
                }))
            }),
        );
    let (url, _srv) = start_axum_server(app).await;

    let kc_no_ns = dir.path().join("iter4-no-ns.yaml");
    fs::write(
        &kc_no_ns,
        minimal_kubeconfig(&url, "iter4-no-ns", "      token: t\n", ""),
    )
    .unwrap();

    let kc_with_ns = dir.path().join("iter4-with-ns.yaml");
    fs::write(
        &kc_with_ns,
        format!(
            r#"apiVersion: v1
kind: Config
clusters:
  - name: iter4-with-ns-cluster
    cluster:
      server: {url}
users:
  - name: iter4-with-ns-user
    user:
      token: t
contexts:
  - name: iter4-with-ns
    context:
      cluster: iter4-with-ns-cluster
      user: iter4-with-ns-user
      namespace: default
current-context: iter4-with-ns
"#
        ),
    )
    .unwrap();

    // 1. R1-I3-B1 / C2-I3-BUG1 (Part A): High-contention barrier stress test of
    //    `remove_cluster(id)` vs `register_cluster(id) + connect(id)` with bystander
    //    `active_connections` write contention -> NEVER stranded in `Connecting`.
    {
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-race-remove"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));

        let mut bystander = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        bystander.id = ClusterId::new("iter4-bystander-a");
        let bystander_id = bystander.id.clone();
        mgr.register_cluster(bystander);
        let _bystander_rx = mgr.connect(&bystander_id).expect("connect bystander");

        let model = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        let cid = model.id.clone();
        let rt_handle = tokio::runtime::Handle::current();

        for round in 0..80u64 {
            mgr.register_cluster(model.clone());
            let _rx1 = mgr.connect(&cid).expect("connect gen1");

            let barrier = Arc::new(std::sync::Barrier::new(3));
            let t_remove = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = m.remove_cluster(&id);
                })
            };
            let t_rereg = {
                let m = Arc::clone(&mgr);
                let mdl = model.clone();
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                let h = rt_handle.clone();
                std::thread::spawn(move || {
                    let _enter = h.enter();
                    b.wait();
                    m.register_cluster(mdl);
                    let _ = m.connect(&id);
                })
            };
            let t_bystander = {
                let m = Arc::clone(&mgr);
                let bid = bystander_id.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for _ in 0..6 {
                        let _ = m.register_disconnect_hook(&bid, Arc::new(|| {}));
                    }
                })
            };
            t_remove.join().unwrap();
            t_rereg.join().unwrap();
            t_bystander.join().unwrap();

            tokio::time::sleep(Duration::from_millis(2)).await;
            if let Some(st) = mgr.state(&cid)
                && mgr.register_disconnect_hook(&cid, Arc::new(|| {})).is_err()
            {
                assert!(
                    st.disconnected && st.phase == ClusterStatusPhase::Disconnected,
                    "remove_cluster race round {round}: active=false yet state={st:?}"
                );
            }
            let _ = mgr.disconnect(&cid);
        }
        mgr.disconnect_all();
    }

    // 2. R1-I3-B1 / C2-I3-BUG1 (Part B): High-contention barrier stress test of
    //    `disconnect(id)` vs `remove_cluster(id) + register_cluster(id) + connect(id)`.
    {
        let mgr = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-race-disconnect"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(3),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        }));

        let mut bystander = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        bystander.id = ClusterId::new("iter4-bystander-b");
        let bystander_id = bystander.id.clone();
        mgr.register_cluster(bystander);
        let _bystander_rx = mgr.connect(&bystander_id).expect("connect bystander b");

        let model = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        let cid = model.id.clone();
        let rt_handle = tokio::runtime::Handle::current();

        for round in 0..80u64 {
            mgr.register_cluster(model.clone());
            let _rx1 = mgr.connect(&cid).expect("connect gen1");

            let barrier = Arc::new(std::sync::Barrier::new(3));
            let t_disc = {
                let m = Arc::clone(&mgr);
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = m.disconnect(&id);
                })
            };
            let t_cycle = {
                let m = Arc::clone(&mgr);
                let mdl = model.clone();
                let id = cid.clone();
                let b = Arc::clone(&barrier);
                let h = rt_handle.clone();
                std::thread::spawn(move || {
                    let _enter = h.enter();
                    b.wait();
                    let _ = m.remove_cluster(&id);
                    m.register_cluster(mdl);
                    let _ = m.connect(&id);
                })
            };
            let t_bystander = {
                let m = Arc::clone(&mgr);
                let bid = bystander_id.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for _ in 0..6 {
                        let _ = m.register_disconnect_hook(&bid, Arc::new(|| {}));
                    }
                })
            };
            t_disc.join().unwrap();
            t_cycle.join().unwrap();
            t_bystander.join().unwrap();

            tokio::time::sleep(Duration::from_millis(2)).await;
            if let Some(st) = mgr.state(&cid)
                && mgr.register_disconnect_hook(&cid, Arc::new(|| {})).is_err()
            {
                assert!(
                    st.disconnected && st.phase == ClusterStatusPhase::Disconnected,
                    "disconnect race round {round}: active=false yet state={st:?}"
                );
            }
            let _ = mgr.disconnect(&cid);
        }
        mgr.disconnect_all();
    }

    // Helper for C2-I3-BUG2 periodic refresh fault scenarios
    async fn wait_until_healthy(mgr: &ClusterManager, cid: &ClusterId) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Some(st) = mgr.state(cid)
                && st.ready
                && st.is_admin
                && st.is_global_watch_enabled
                && st.allowed_namespaces == vec!["default", "prod"]
                && st.resources_to_show == vec!["nodes", "pods"]
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "cluster did not reach healthy initial state: {:?}",
            mgr.state(cid)
        );
    }

    async fn wait_for_warning_and_state(
        rx: &mut mpsc::Receiver<ConnectionUpdate>,
        needle: &str,
    ) -> (bool, bool) {
        let mut saw_warning = false;
        let mut saw_forbidden = false;
        let mut saw_state_after_warning = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
                Ok(Some(ConnectionUpdate::Log {
                    level: ConnectionLogLevel::Warning,
                    message,
                })) if message.contains(needle) => {
                    saw_warning = true;
                }
                Ok(Some(ConnectionUpdate::NamespaceListForbidden { .. })) => {
                    saw_forbidden = true;
                }
                Ok(Some(ConnectionUpdate::StateChanged(_))) if saw_warning => {
                    saw_state_after_warning = true;
                    break;
                }
                Ok(Some(_)) => {}
                _ => {}
            }
        }
        assert!(
            saw_state_after_warning || saw_warning,
            "expected warning containing {needle:?}"
        );
        (saw_warning, saw_forbidden)
    }

    // 3a. C2-I3-BUG2: Periodic `/api/v1/namespaces` timeout WITHOUT `context.namespace`
    {
        ns_mode.store(0, Ordering::SeqCst);
        ssar_mode.store(0, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-ns-timeout-no-ctx"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_millis(120),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect 3a");
        wait_until_healthy(&mgr, &cid).await;
        while rx.try_recv().is_ok() {}

        ns_mode.store(1, Ordering::SeqCst);
        let (saw_warn, saw_forbidden) =
            wait_for_warning_and_state(&mut rx, "Namespace discovery timed out").await;
        assert!(saw_warn);
        assert!(!saw_forbidden, "timeout must NOT emit NamespaceListForbidden");

        let st = mgr.state(&cid).unwrap();
        assert!(st.ready);
        assert!(st.is_admin);
        assert!(st.is_global_watch_enabled);
        assert_eq!(st.allowed_namespaces, vec!["default", "prod"]);
        assert_eq!(st.resources_to_show, vec!["nodes", "pods"]);
        mgr.disconnect(&cid).expect("disconnect 3a");
    }

    // 3b. C2-I3-BUG2: Periodic `/api/v1/namespaces` timeout WITH `context.namespace: default`
    {
        ns_mode.store(0, Ordering::SeqCst);
        ssar_mode.store(0, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-ns-timeout-with-ctx"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_millis(120),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_with_ns.to_string_lossy().into_owned(), "iter4-with-ns");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect 3b");
        wait_until_healthy(&mgr, &cid).await;
        while rx.try_recv().is_ok() {}

        ns_mode.store(1, Ordering::SeqCst);
        let (saw_warn, saw_forbidden) =
            wait_for_warning_and_state(&mut rx, "Namespace discovery timed out").await;
        assert!(saw_warn);
        assert!(!saw_forbidden);

        let st = mgr.state(&cid).unwrap();
        assert_eq!(
            st.allowed_namespaces,
            vec!["default", "prod"],
            "periodic timeout must retain full namespace list rather than collapsing to [default]"
        );
        assert_eq!(st.resources_to_show, vec!["nodes", "pods"]);
        mgr.disconnect(&cid).expect("disconnect 3b");
    }

    // 3c. C2-I3-BUG2: Periodic `/api/v1/namespaces` HTTP 500 WITHOUT `context.namespace`
    {
        ns_mode.store(0, Ordering::SeqCst);
        ssar_mode.store(0, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-ns-500"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_millis(150),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect 3c");
        wait_until_healthy(&mgr, &cid).await;
        while rx.try_recv().is_ok() {}

        ns_mode.store(2, Ordering::SeqCst);
        let (saw_warn, saw_forbidden) =
            wait_for_warning_and_state(&mut rx, "Namespace discovery failed").await;
        assert!(saw_warn);
        assert!(!saw_forbidden, "HTTP 500 must NOT emit NamespaceListForbidden");

        let st = mgr.state(&cid).unwrap();
        assert_eq!(st.allowed_namespaces, vec!["default", "prod"]);
        assert_eq!(st.resources_to_show, vec!["nodes", "pods"]);
        mgr.disconnect(&cid).expect("disconnect 3c");
    }

    // 3d. C2-I3-BUG2: Periodic SSAR timeout AND SSAR HTTP 500 preserve `is_admin` & `is_global_watch_enabled`
    {
        ns_mode.store(0, Ordering::SeqCst);
        ssar_mode.store(0, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-ssar-faults"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_millis(120),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_no_ns.to_string_lossy().into_owned(), "iter4-no-ns");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect 3d");
        wait_until_healthy(&mgr, &cid).await;
        while rx.try_recv().is_ok() {}

        // Timeout
        ssar_mode.store(1, Ordering::SeqCst);
        let (saw_warn, _) = wait_for_warning_and_state(&mut rx, "SelfSubjectAccessReview").await;
        assert!(saw_warn);
        let st_timeout = mgr.state(&cid).unwrap();
        assert!(
            st_timeout.is_admin && st_timeout.is_global_watch_enabled,
            "periodic SSAR timeout must retain is_admin & is_global_watch_enabled: {st_timeout:?}"
        );
        assert_eq!(st_timeout.allowed_namespaces, vec!["default", "prod"]);
        assert_eq!(st_timeout.resources_to_show, vec!["nodes", "pods"]);

        // HTTP 500
        while rx.try_recv().is_ok() {}
        ssar_mode.store(2, Ordering::SeqCst);
        let (saw_warn_500, _) = wait_for_warning_and_state(&mut rx, "SelfSubjectAccessReview").await;
        assert!(saw_warn_500);
        let st_500 = mgr.state(&cid).unwrap();
        assert!(
            st_500.is_admin && st_500.is_global_watch_enabled,
            "periodic SSAR 500 must retain is_admin & is_global_watch_enabled: {st_500:?}"
        );
        mgr.disconnect(&cid).expect("disconnect 3d");
    }

    // 3e. C2-I3-BUG2 control: Genuine HTTP 403 on `/api/v1/namespaces` MUST still fall back
    //     to `[context.namespace]` and emit `ConnectionUpdate::NamespaceListForbidden`.
    {
        ns_mode.store(0, Ordering::SeqCst);
        ssar_mode.store(0, Ordering::SeqCst);
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("iter4-ns-403"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_millis(40),
            request_timeout: Duration::from_millis(150),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        let model = ClusterModel::new(kc_with_ns.to_string_lossy().into_owned(), "iter4-with-ns");
        let cid = model.id.clone();
        mgr.register_cluster(model);
        let mut rx = mgr.connect(&cid).expect("connect 3e");
        wait_until_healthy(&mgr, &cid).await;
        while rx.try_recv().is_ok() {}

        ns_mode.store(3, Ordering::SeqCst);
        let mut saw_forbidden_event = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
                Ok(Some(ConnectionUpdate::NamespaceListForbidden {
                    fallback_namespace,
                    ..
                })) => {
                    assert_eq!(fallback_namespace.as_deref(), Some("default"));
                    saw_forbidden_event = true;
                }
                Ok(Some(ConnectionUpdate::StateChanged(st))) if saw_forbidden_event => {
                    assert_eq!(st.allowed_namespaces, vec!["default"]);
                    assert_eq!(st.resources_to_show, vec!["nodes", "pods"]);
                    break;
                }
                Ok(Some(_)) => {}
                _ => {}
            }
        }
        assert!(
            saw_forbidden_event,
            "genuine HTTP 403 on /api/v1/namespaces must emit NamespaceListForbidden"
        );
        assert_eq!(mgr.state(&cid).unwrap().allowed_namespaces, vec!["default"]);
        mgr.disconnect(&cid).expect("disconnect 3e");
    }
}

// =============================================================================
// Test 21 (Iter 4): Strict RFC 3986 Proxy URI Parity (C2-I3-BUG3) &
//                   Symlinked DefaultKubeFolder Non-Atomic Retargeting (C1-I3-BUG1)
// =============================================================================

#[tokio::test]
async fn iter4_proxy_strict_uri_parity_and_symlinked_default_kube_nonatomic_retarget() {
    let dir = TestTempDir::new("iter4-proxy-sync");

    // 1. C2-I3-BUG3: `resolve_effective_proxy`, `update_cluster_preferences` (both disconnected
    //    and connected, with zero preference/temp-kubeconfig mutation), and `build_cluster_clients`
    //    identically reject proxy URIs containing whitespace/control/invalid RFC 3986 chars
    //    with all credentials redacted.
    {
        let app = Router::new()
            .route(
                "/version",
                get(|| async {
                    Json(json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.4" }))
                }),
            )
            .route(
                "/api",
                get(|| async { Json(json!({ "kind": "APIVersions", "versions": ["v1"] })) }),
            )
            .route(
                "/api/v1",
                get(|| async {
                    Json(json!({
                        "kind": "APIResourceList",
                        "groupVersion": "v1",
                        "resources": [
                            { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get", "list"] }
                        ]
                    }))
                }),
            )
            .route(
                "/apis",
                get(|| async { Json(json!({ "kind": "APIGroupList", "groups": [] })) }),
            )
            .route(
                "/api/v1/namespaces",
                get(|| async {
                    Json(json!({
                        "apiVersion": "v1",
                        "kind": "NamespaceList",
                        "items": [{ "metadata": { "name": "default", "uid": "p-uid-1" } }]
                    }))
                }),
            )
            .route(
                "/api/v1/namespaces/default",
                get(|| async {
                    Json(json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "default", "uid": "p-uid-1" } }))
                }),
            )
            .route(
                "/api/v1/nodes",
                get(|| async { Json(json!({ "apiVersion": "v1", "kind": "NodeList", "items": [] })) }),
            )
            .route(
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                post(|| async { Json(json!({ "status": { "allowed": true } })) }),
            )
            .route(
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                post(|| async {
                    Json(json!({
                        "status": {
                            "incomplete": false,
                            "resourceRules": [{ "apiGroups": ["*"], "resources": ["*"], "verbs": ["*"] }]
                        }
                    }))
                }),
            );
        let (url, _srv) = start_axum_server(app).await;

        let kc_path = dir.path().join("proxy-parity.yaml");
        let yaml = minimal_kubeconfig(&url, "pp-ctx", "      token: t\n", "");
        fs::write(&kc_path, &yaml).unwrap();
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();

        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join("proxy-parity-tmp"),
            health_poll_interval: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(2),
            no_proxy_override: Some(String::new()),
            ..Default::default()
        });
        let mut model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "pp-ctx");
        model.preferences.default_namespace = Some("keep-me".to_owned());
        let cid = model.id.clone();
        mgr.register_cluster(model);

        let bad_proxies = [
            "http://alice:pass word@proxy.corp:8080",
            "http://alice:pass\nword@proxy.corp:8080",
            "http://alice:pass\r\tword@proxy.corp:8080",
            "http://proxy.corp:8080/bad path",
            "http://alice:SuperSecret99@proxy.corp:8080/<bad>",
        ];

        // (a) Disconnected: resolve_effective_proxy, build_cluster_clients, and update_cluster_preferences
        for bad in bad_proxies {
            let bad_prefs = ClusterPreferences {
                https_proxy: Some(bad.to_owned()),
                default_namespace: Some("should-not-commit".to_owned()),
                ..Default::default()
            };
            let opts = ClientBuildOptions {
                no_proxy_override: Some(String::new()),
                ..Default::default()
            };

            let r_err = resolve_effective_proxy(&url, None, &bad_prefs, &opts)
                .expect_err("resolve_effective_proxy must reject invalid RFC 3986 proxy");
            let b_err = build_cluster_clients(&kc_path, &split[0].kubeconfig, &bad_prefs, &opts)
                .await
                .expect_err("build_cluster_clients must reject invalid RFC 3986 proxy");
            let p_err = mgr
                .update_cluster_preferences(&cid, bad_prefs)
                .expect_err("disconnected update_cluster_preferences must reject invalid proxy");

            for msg in [r_err.to_string(), b_err.to_string(), p_err.to_string()] {
                assert!(
                    !msg.contains("alice")
                        && !msg.contains("pass")
                        && !msg.contains("SuperSecret99"),
                    "error leaked proxy credentials for {bad:?}: {msg}"
                );
            }
        }
        let stored_disc = mgr
            .list_clusters()
            .into_iter()
            .find(|c| c.id == cid)
            .expect("cluster still registered");
        assert_eq!(
            stored_disc.preferences.default_namespace.as_deref(),
            Some("keep-me"),
            "rejected preferences must never mutate stored preferences"
        );
        assert!(stored_disc.preferences.https_proxy.is_none());

        // (b) Connected: update_cluster_preferences MUST also reject atomically without touching temp file
        let _rx = mgr.connect(&cid).expect("connect proxy parity");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if mgr.temp_kubeconfig_path(&cid).is_some_and(|p| p.exists()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let temp_path = mgr
            .temp_kubeconfig_path(&cid)
            .expect("temp kubeconfig path");
        let before_yaml = fs::read_to_string(&temp_path).expect("read temp kubeconfig before");

        for bad in bad_proxies {
            let bad_prefs = ClusterPreferences {
                https_proxy: Some(bad.to_owned()),
                default_namespace: Some("mutated-ns".to_owned()),
                ..Default::default()
            };
            let err = mgr
                .update_cluster_preferences(&cid, bad_prefs)
                .expect_err("connected update_cluster_preferences must reject invalid proxy");
            let msg = err.to_string();
            assert!(
                !msg.contains("alice") && !msg.contains("pass") && !msg.contains("SuperSecret99"),
                "connected update_cluster_preferences leaked credentials: {msg}"
            );
        }

        let after_yaml = fs::read_to_string(&temp_path).expect("read temp kubeconfig after");
        assert_eq!(
            before_yaml, after_yaml,
            "rejected proxy update must never mutate connected temp CLI kubeconfig"
        );
        let stored_conn = mgr
            .list_clusters()
            .into_iter()
            .find(|c| c.id == cid)
            .expect("cluster registered");
        assert_eq!(
            stored_conn.preferences.default_namespace.as_deref(),
            Some("keep-me")
        );
        assert!(stored_conn.preferences.https_proxy.is_none());
        mgr.disconnect(&cid).expect("disconnect proxy parity");
    }

    // 2. C1-I3-BUG1: Non-atomic retargeting (`remove_file` -> wait for `Remove` past `debounce_ms`
    //    -> `symlink` to `r2`) of a symlinked `DefaultKubeFolder` MUST emit live `Upsert` for `r2`
    //    AND live `Upsert` for a new file subsequently written into `r2` WITHOUT calling `rescan()`.
    #[cfg(unix)]
    {
        let cfg_dir = dir.path().join("sync-cfg");
        let r1 = dir.path().join("dk-r1");
        let r2 = dir.path().join("dk-r2");
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();

        fs::write(
            r1.join("config"),
            minimal_kubeconfig("https://10.44.1.1:6443", "dk-r1-ctx", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r2.join("config"),
            minimal_kubeconfig("https://10.44.2.1:6443", "dk-r2-ctx", "      token: t\n", ""),
        )
        .unwrap();

        let dk_sym = dir.path().join("dot-kube-sym");
        std::os::unix::fs::symlink(&r1, &dk_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(dk_sym.clone());
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start default kube sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r1-ctx"))
        })
        .await;
        assert!(
            init_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r1-ctx")),
            "expected initial dk-r1-ctx Upsert: {init_evs:?}"
        );

        // Non-atomic retarget: unlink symlink, wait for Remove + pause well past debounce_ms.
        fs::remove_file(&dk_sym).unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter().any(|e| matches!(e, SyncEvent::Remove(_)))
        })
        .await;
        assert!(
            rm_evs.iter().any(|e| matches!(e, SyncEvent::Remove(_))),
            "expected Remove after unlinking symlinked DefaultKubeFolder: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Recreate symlink pointing to `r2` -> MUST detect `dk-r2-ctx` live WITHOUT rescan()!
        std::os::unix::fs::symlink(&r2, &dk_sym).unwrap();
        let r2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r2-ctx"))
        })
        .await;
        assert!(
            r2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r2-ctx")),
            "non-atomic symlink retarget of DefaultKubeFolder must emit live Upsert without rescan(): {r2_evs:?}"
        );

        // Write a new kubeconfig file inside `r2` -> MUST emit live Upsert WITHOUT rescan()!
        fs::write(
            r2.join("live-added.yaml"),
            minimal_kubeconfig("https://10.44.2.2:6443", "dk-r2-live", "      token: t\n", ""),
        )
        .unwrap();
        let live_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r2-live"))
        })
        .await;
        assert!(
            live_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-r2-live")),
            "live watch inside retargeted DefaultKubeFolder target must stay active without rescan(): {live_evs:?}"
        );

        // Bonus check: replacing the symlink with a regular directory cleanly releases parent watch
        // and continues watching the new regular directory live.
        fs::remove_file(&dk_sym).unwrap();
        let _ = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter().any(|e| matches!(e, SyncEvent::Remove(_)))
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        fs::create_dir(&dk_sym).unwrap();
        fs::write(
            dk_sym.join("regular.yaml"),
            minimal_kubeconfig("https://10.44.3.1:6443", "dk-reg-ctx", "      token: t\n", ""),
        )
        .unwrap();
        let reg_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-reg-ctx"))
        })
        .await;
        assert!(
            reg_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-reg-ctx")),
            "replacing unlinked symlinked DefaultKubeFolder with regular dir must emit live Upsert: {reg_evs:?}"
        );

        svc.stop().await;
    }
}

// =============================================================================
// Test 22 (Iter 5): Pre-existing Symlinked InternalFolder Retargeting (C1-I4-BUG1)
//                   & Symlinked Folder Regular-File Replacement Recovery (C1-I4-BUG2)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter5_internal_folder_presymlink_retarget_and_symlink_regular_file_recovery() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("iter5-sync");

    // -------------------------------------------------------------------------
    // Part A (C1-I4-BUG1): Pre-existing symlink `<config_dir>/kubeconfigs -> r1`
    // -------------------------------------------------------------------------
    {
        let cfg_dir = dir.path().join("int-cfg");
        let r1 = dir.path().join("int-r1");
        let r2 = dir.path().join("int-r2");
        let r3 = dir.path().join("int-r3");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();
        fs::create_dir_all(&r3).unwrap();

        fs::write(
            r1.join("c1.yaml"),
            minimal_kubeconfig("https://10.55.1.1:6443", "int-r1-ctx", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r2.join("c2.yaml"),
            minimal_kubeconfig("https://10.55.2.1:6443", "int-r2-ctx", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r3.join("c3.yaml"),
            minimal_kubeconfig("https://10.55.3.1:6443", "int-r3-ctx", "      token: t\n", ""),
        )
        .unwrap();

        let kc_sym = cfg_dir.join("kubeconfigs");
        symlink(&r1, &kc_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal presym sync");

        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-r1-ctx"))
        })
        .await;
        let r1_spec = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-r1-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("initial int-r1-ctx Upsert");
        assert!(r1_spec.is_internal);
        assert!(r1_spec.file_label.is_none());

        // 1. Atomic retarget `<config_dir>/kubeconfigs -> r2`
        let tmp_link = cfg_dir.join(".tmp-retarget-kubeconfigs");
        symlink(&r2, &tmp_link).unwrap();
        fs::rename(&tmp_link, &kc_sym).unwrap();

        let atomic_evs = recv_events_until(&mut rx, 2000, |evs| {
            let saw_rm = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_spec.id));
            let saw_r2 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-r2-ctx"));
            saw_rm && saw_r2
        })
        .await;
        assert!(
            atomic_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_spec.id)),
            "atomic retarget must emit Remove(r1): {atomic_evs:?}"
        );
        let r2_spec = atomic_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-r2-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("atomic retarget must emit live Upsert(r2) without rescan()");
        assert!(r2_spec.is_internal);
        assert!(r2_spec.file_label.is_none());

        // 2. `add_cluster_from_yaml(&cfg_dir, ...)` must sync live AND match ClusterId!
        let added_r2 = add_cluster_from_yaml(
            &cfg_dir,
            &minimal_kubeconfig(
                "https://10.55.2.2:6443",
                "added-r2-ctx",
                "      token: t\n",
                "",
            ),
        )
        .expect("add cluster into retargeted r2");
        assert_eq!(added_r2.contexts.len(), 1);
        let added_r2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "added-r2-ctx"))
        })
        .await;
        let synced_added_r2 = added_r2_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "added-r2-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("add_cluster_from_yaml into retargeted internal dir must emit live Upsert");
        assert_eq!(
            synced_added_r2.id, added_r2.contexts[0].id,
            "ClusterId from sync must match add_cluster_from_yaml exactly"
        );
        assert_eq!(synced_added_r2.kubeconfig_path, added_r2.path);
        assert!(synced_added_r2.is_internal);

        // 3. Writing into abandoned `r1` must emit ZERO phantom events!
        fs::write(
            r1.join("phantom-r1.yaml"),
            minimal_kubeconfig("https://10.55.1.9:6443", "phantom-r1", "      token: t\n", ""),
        )
        .unwrap();
        let phantom_evs = recv_events_until(&mut rx, 250, |evs| !evs.is_empty()).await;
        assert!(
            phantom_evs.is_empty(),
            "writing to abandoned r1 must emit ZERO phantom events, got: {phantom_evs:?}"
        );

        // 4. Non-atomic retarget (`remove_file` -> wait for Remove + pause -> `symlink` to `r3`)
        fs::remove_file(&kc_sym).unwrap();
        let rm_r2_evs = recv_events_until(&mut rx, 2000, |evs| {
            let rm_c2 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r2_spec.id));
            let rm_added = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == synced_added_r2.id));
            rm_c2 && rm_added
        })
        .await;
        assert!(
            rm_r2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r2_spec.id)),
            "non-atomic unlink must emit Remove(r2): {rm_r2_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        symlink(&r3, &kc_sym).unwrap();
        let r3_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-r3-ctx"))
        })
        .await;
        let r3_spec = r3_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-r3-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("non-atomic retarget to r3 must emit live Upsert(r3) without rescan()");
        assert!(r3_spec.is_internal);

        // `add_cluster_from_yaml` after non-atomic retarget also syncs live with exact ClusterId
        let added_r3 = add_cluster_from_yaml(
            &cfg_dir,
            &minimal_kubeconfig(
                "https://10.55.3.2:6443",
                "added-r3-ctx",
                "      token: t\n",
                "",
            ),
        )
        .expect("add cluster into r3");
        let added_r3_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "added-r3-ctx"))
        })
        .await;
        let synced_added_r3 = added_r3_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "added-r3-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("live Upsert for add_cluster_from_yaml after non-atomic retarget");
        assert_eq!(synced_added_r3.id, added_r3.contexts[0].id);

        // `rescan()` stays pinned to `r3` and never resurrects `r1`/`r2`; abandoned `r2` emits 0 events.
        fs::write(
            r2.join("phantom-r2.yaml"),
            minimal_kubeconfig("https://10.55.2.9:6443", "phantom-r2", "      token: t\n", ""),
        )
        .unwrap();
        svc.rescan().await.expect("rescan after retarget");
        let after_rescan = recv_events_until(&mut rx, 250, |evs| !evs.is_empty()).await;
        assert!(
            after_rescan.is_empty(),
            "rescan() and abandoned r2 write must emit ZERO phantom events, got: {after_rescan:?}"
        );

        // InternalFolder deduplication priority stays intact if `r3` is also added as a UserFolder
        svc.update_sync_entries(vec![KubeconfigSyncEntry {
            file_path: r3.to_string_lossy().into_owned(),
        }])
        .await
        .expect("add r3 as user folder");
        let dup_evs = recv_events_until(&mut rx, 200, |evs| !evs.is_empty()).await;
        assert!(
            dup_evs.is_empty(),
            "InternalFolder priority must prevent duplicate/downgrade events for r3: {dup_evs:?}"
        );
        svc.update_sync_entries(Vec::new())
            .await
            .expect("remove r3 user folder");
        let after_rm_user = recv_events_until(&mut rx, 200, |evs| !evs.is_empty()).await;
        assert!(
            after_rm_user.is_empty(),
            "removing overlapping UserFolder must preserve InternalFolder clusters: {after_rm_user:?}"
        );

        svc.stop().await;
    }

    // Bonus check: when `config_dir` itself is a symlink, `add_cluster_from_yaml` and sync still
    // produce matching `ClusterId`s with `is_internal = true`.
    {
        let real_cfg = dir.path().join("real-cfg-dir");
        fs::create_dir_all(&real_cfg).unwrap();
        let sym_cfg = dir.path().join("sym-cfg-dir");
        symlink(&real_cfg, &sym_cfg).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&sym_cfg);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start symlinked config_dir");

        let added = add_cluster_from_yaml(
            &sym_cfg,
            &minimal_kubeconfig("https://10.55.9.1:6443", "sym-cfg-ctx", "      token: t\n", ""),
        )
        .expect("add_cluster_from_yaml via symlinked config_dir");
        let evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "sym-cfg-ctx"))
        })
        .await;
        let synced = evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "sym-cfg-ctx" => Some(s.clone()),
                _ => None,
            })
            .expect("live Upsert for symlinked config_dir");
        assert_eq!(synced.id, added.contexts[0].id);
        assert!(synced.is_internal);

        svc.stop().await;
    }

    // -------------------------------------------------------------------------
    // Part B (C1-I4-BUG2): Symlinked DefaultKubeFolder & InternalFolder replaced
    // by a regular file (paused past debounce_ms), then restored to symlink or
    // regular directory -> MUST recover live WITHOUT calling rescan()!
    // -------------------------------------------------------------------------
    {
        let cfg_dir = dir.path().join("file-rec-cfg");
        let dk_r1 = dir.path().join("dk-file-r1");
        let dk_r2 = dir.path().join("dk-file-r2");
        fs::create_dir_all(&dk_r1).unwrap();
        fs::create_dir_all(&dk_r2).unwrap();

        fs::write(
            dk_r1.join("config"),
            minimal_kubeconfig("https://10.56.1.1:6443", "dk-file-r1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            dk_r2.join("config"),
            minimal_kubeconfig("https://10.56.2.1:6443", "dk-file-r2", "      token: t\n", ""),
        )
        .unwrap();

        let dk_sym = dir.path().join("dk-file-sym");
        symlink(&dk_r1, &dk_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(dk_sym.clone());
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start dk regular-file test");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-r1"))
        })
        .await;
        let dk_r1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "dk-file-r1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial dk-file-r1 Upsert");

        // 1. Replace symlinked DefaultKubeFolder with a regular file and pause well past debounce_ms
        fs::remove_file(&dk_sym).unwrap();
        fs::write(&dk_sym, "accidental regular file replacing ~/.kube").unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_r1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_r1_id)),
            "replacing symlinked DefaultKubeFolder with regular file must emit Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Restore as symlink -> r2: MUST recover live without rescan()
        fs::remove_file(&dk_sym).unwrap();
        symlink(&dk_r2, &dk_sym).unwrap();
        let rec_sym_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-r2"))
        })
        .await;
        assert!(
            rec_sym_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-r2")),
            "restoring symlink after regular-file replacement must emit live Upsert without rescan(): {rec_sym_evs:?}"
        );

        // Live follow-up write inside r2 must also sync without rescan()
        fs::write(
            dk_r2.join("extra.yaml"),
            minimal_kubeconfig(
                "https://10.56.2.2:6443",
                "dk-file-r2-extra",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();
        let extra_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-r2-extra"))
        })
        .await;
        assert!(
            extra_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-r2-extra")),
            "live write after regular-file -> symlink recovery must sync: {extra_evs:?}"
        );

        // 2. Replace symlinked DefaultKubeFolder with a regular file AGAIN, pause past debounce_ms,
        //    then replace with a regular directory -> MUST recover live without rescan()!
        fs::remove_file(&dk_sym).unwrap();
        fs::write(&dk_sym, "second regular file placeholder").unwrap();
        let rm2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .filter(|e| matches!(e, SyncEvent::Remove(_)))
                .count()
                >= 2
        })
        .await;
        assert!(
            rm2_evs
                .iter()
                .filter(|e| matches!(e, SyncEvent::Remove(_)))
                .count()
                >= 2,
            "expected Remove for both r2 contexts after regular-file replacement: {rm2_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::remove_file(&dk_sym).unwrap();
        fs::create_dir(&dk_sym).unwrap();
        fs::write(
            dk_sym.join("reg1.yaml"),
            minimal_kubeconfig("https://10.56.3.1:6443", "dk-file-reg1", "      token: t\n", ""),
        )
        .unwrap();
        let reg1_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-reg1"))
        })
        .await;
        assert!(
            reg1_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-reg1")),
            "restoring regular directory after regular-file replacement must emit live Upsert without rescan(): {reg1_evs:?}"
        );

        // Follow-up write into regular directory continues syncing live
        fs::write(
            dk_sym.join("reg2.yaml"),
            minimal_kubeconfig("https://10.56.3.2:6443", "dk-file-reg2", "      token: t\n", ""),
        )
        .unwrap();
        let reg2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-reg2"))
        })
        .await;
        assert!(
            reg2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-file-reg2")),
            "live write inside recovered regular directory must sync: {reg2_evs:?}"
        );

        svc.stop().await;
    }

    // 3. Symlinked InternalFolder replaced by regular file (paused past debounce_ms), then restored
    //    to symlink `r2` -> MUST recover live without rescan()!
    {
        let cfg_dir = dir.path().join("int-file-rec-cfg");
        let r1 = dir.path().join("int-file-r1");
        let r2 = dir.path().join("int-file-r2");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();

        fs::write(
            r1.join("c1"),
            minimal_kubeconfig("https://10.57.1.1:6443", "int-file-r1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r2.join("c2"),
            minimal_kubeconfig("https://10.57.2.1:6443", "int-file-r2", "      token: t\n", ""),
        )
        .unwrap();

        let kc_sym = cfg_dir.join("kubeconfigs");
        symlink(&r1, &kc_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal regular-file");

        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-file-r1"))
        })
        .await;
        let r1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-file-r1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial int-file-r1 Upsert");

        fs::remove_file(&kc_sym).unwrap();
        fs::write(&kc_sym, "regular file replacing internal kubeconfigs symlink").unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id)),
            "expected Remove for int-file-r1 after regular-file replacement: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::remove_file(&kc_sym).unwrap();
        symlink(&r2, &kc_sym).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-file-r2"))
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-file-r2")),
            "restoring symlinked InternalFolder after regular-file replacement must emit live Upsert without rescan(): {rec_evs:?}"
        );

        svc.stop().await;
    }
}

// =============================================================================
// Test 23 (Iter 5): Uppercase/Mixed-Case Proxy Scheme Normalization (C2-I4-BUG1)
//                   & Proxy Credential Redaction Parity (C2-I4-BUG2)
// =============================================================================

#[tokio::test]
async fn iter5_uppercase_proxy_schemes_and_error_redaction_parity() {
    let dir = TestTempDir::new("iter5-proxy");

    let app = Router::new()
        .route(
            "/version",
            get(|| async {
                Json(json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.4" }))
            }),
        )
        .route(
            "/api",
            get(|| async { Json(json!({ "kind": "APIVersions", "versions": ["v1"] })) }),
        )
        .route(
            "/api/v1",
            get(|| async {
                Json(json!({
                    "kind": "APIResourceList",
                    "groupVersion": "v1",
                    "resources": [
                        { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get", "list"] }
                    ]
                }))
            }),
        )
        .route(
            "/apis",
            get(|| async { Json(json!({ "kind": "APIGroupList", "groups": [] })) }),
        )
        .route(
            "/api/v1/namespaces",
            get(|| async {
                Json(json!({
                    "apiVersion": "v1",
                    "kind": "NamespaceList",
                    "items": [{ "metadata": { "name": "default", "uid": "u-proxy-5" } }]
                }))
            }),
        )
        .route(
            "/api/v1/namespaces/default",
            get(|| async {
                Json(json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": { "name": "default", "uid": "u-proxy-5" }
                }))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async { Json(json!({ "apiVersion": "v1", "kind": "NodeList", "items": [] })) }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            post(|| async { Json(json!({ "status": { "allowed": true } })) }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            post(|| async {
                Json(json!({
                    "status": {
                        "incomplete": false,
                        "resourceRules": [{ "apiGroups": ["*"], "resources": ["*"], "verbs": ["*"] }]
                    }
                }))
            }),
        );
    let (url, _srv) = start_axum_server(app).await;

    let kc_path = dir.path().join("upper-proxy.yaml");
    let yaml = minimal_kubeconfig(&url, "upper-proxy-ctx", "      token: t\n", "");
    fs::write(&kc_path, &yaml).unwrap();
    let split = split_kubeconfig(&kc_path, &yaml).unwrap();

    let opts = ClientBuildOptions {
        no_proxy_override: Some(String::new()),
        ..Default::default()
    };

    let mgr = ClusterManager::new(ClusterManagerConfig {
        temp_dir: dir.path().join("upper-proxy-tmp"),
        health_poll_interval: Duration::from_secs(30),
        metadata_refresh_interval: Duration::from_secs(30),
        request_timeout: Duration::from_secs(2),
        no_proxy_override: Some(String::new()),
        ..Default::default()
    });
    let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), "upper-proxy-ctx");
    let cid = model.id.clone();
    mgr.register_cluster(model);

    let cases = [
        (
            "SOCKS5://alice:SecretUpper1@proxy.corp:1080",
            "socks5://alice:SecretUpper1@proxy.corp:1080",
            "SecretUpper1",
        ),
        (
            "SOCKS5H://alice:SecretUpper2@proxy.corp:1080",
            "socks5h://alice:SecretUpper2@proxy.corp:1080",
            "SecretUpper2",
        ),
        (
            "Socks5://alice:SecretUpper3@proxy.corp:1080",
            "socks5://alice:SecretUpper3@proxy.corp:1080",
            "SecretUpper3",
        ),
        (
            "Socks5H://alice:SecretUpper4@proxy.corp:1080",
            "socks5h://alice:SecretUpper4@proxy.corp:1080",
            "SecretUpper4",
        ),
        (
            "HTTP://alice:SecretUpper5@proxy.corp:8080",
            "http://alice:SecretUpper5@proxy.corp:8080",
            "SecretUpper5",
        ),
        (
            "HTTPS://alice:SecretUpper6@proxy.corp:8443",
            "https://alice:SecretUpper6@proxy.corp:8443",
            "SecretUpper6",
        ),
    ];

    // 1. Disconnected parity: resolve_effective_proxy, update_cluster_preferences, build_cluster_clients
    for (input, expected, secret) in cases {
        let prefs = ClusterPreferences {
            https_proxy: Some(input.to_owned()),
            ..Default::default()
        };

        let resolved = resolve_effective_proxy(&url, None, &prefs, &opts)
            .expect("resolve_effective_proxy must normalize valid uppercase/mixed-case scheme");
        assert_eq!(resolved.as_deref(), Some(expected));

        mgr.update_cluster_preferences(&cid, prefs.clone())
            .expect("disconnected update_cluster_preferences must accept uppercase/mixed-case scheme");

        let built = build_cluster_clients(&kc_path, &split[0].kubeconfig, &prefs, &opts)
            .await
            .expect("build_cluster_clients must accept normalized uppercase/mixed-case scheme");
        assert_eq!(built.effective_proxy.as_deref(), Some(expected));
        let dbg_str = format!("{built:?}");
        assert!(
            !dbg_str.contains("alice") && !dbg_str.contains(secret),
            "BuiltClusterClients Debug leaked credentials: {dbg_str}"
        );
    }

    // Clear proxy, connect cleanly to local mock K8s, then verify connected `update_cluster_preferences`
    // writes normalized lowercase proxy URL into the `0o600` temp CLI kubeconfig.
    mgr.update_cluster_preferences(&cid, ClusterPreferences::default())
        .expect("clear proxy before connect");
    let _rx = mgr.connect(&cid).expect("connect cluster");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if mgr.temp_kubeconfig_path(&cid).is_some_and(|p| p.exists()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let temp_path = mgr
        .temp_kubeconfig_path(&cid)
        .expect("connected temp kubeconfig path");

    for (input, expected, _) in cases {
        let prefs = ClusterPreferences {
            https_proxy: Some(input.to_owned()),
            ..Default::default()
        };
        mgr.update_cluster_preferences(&cid, prefs)
            .expect("connected update_cluster_preferences must accept uppercase/mixed-case scheme");
        let temp_yaml = fs::read_to_string(&temp_path).expect("read rewritten temp kubeconfig");
        assert!(
            temp_yaml.contains(expected),
            "expected normalized lowercase proxy {expected:?} in temp CLI kubeconfig:\n{temp_yaml}"
        );
    }
    mgr.disconnect(&cid).expect("disconnect cluster");

    // 2. Kubeconfig-embedded `cluster.proxy-url: SOCKS5://...` and `SOCKS5H://...`
    for (kc_proxy, expected, secret) in [
        (
            "SOCKS5://bob:KubeconfigSecret1@proxy.corp:1080",
            "socks5://bob:KubeconfigSecret1@proxy.corp:1080",
            "KubeconfigSecret1",
        ),
        (
            "SOCKS5H://bob:KubeconfigSecret2@proxy.corp:1080",
            "socks5h://bob:KubeconfigSecret2@proxy.corp:1080",
            "KubeconfigSecret2",
        ),
    ] {
        let kc_with_proxy_path = dir.path().join("kc-upper-socks.yaml");
        let kc_with_proxy_yaml = minimal_kubeconfig(
            &url,
            "kc-socks-ctx",
            "      token: t\n",
            &format!("      proxy-url: {kc_proxy}\n"),
        );
        fs::write(&kc_with_proxy_path, &kc_with_proxy_yaml).unwrap();
        let kc_split = split_kubeconfig(&kc_with_proxy_path, &kc_with_proxy_yaml).unwrap();
        let built = build_cluster_clients(
            &kc_with_proxy_path,
            &kc_split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .expect("kubeconfig uppercase SOCKS5/SOCKS5H proxy-url must build cleanly");
        assert_eq!(built.effective_proxy.as_deref(), Some(expected));
        let dbg_str = format!("{built:?}");
        assert!(
            !dbg_str.contains("bob") && !dbg_str.contains(secret),
            "BuiltClusterClients Debug leaked kubeconfig proxy credentials: {dbg_str}"
        );
    }

    // 3. End-to-end `ClusterManager::connect` with unsupported proxy scheme never leaks credentials
    //    into `ConnectionUpdate::Log`.
    {
        let bad_kc_path = dir.path().join("bad-scheme-proxy.yaml");
        let bad_kc_yaml = minimal_kubeconfig(
            &url,
            "bad-proxy-ctx",
            "      token: t\n",
            "      proxy-url: FTP://carol:ConnectLogSecret@proxy.corp:21\n",
        );
        fs::write(&bad_kc_path, &bad_kc_yaml).unwrap();
        let bad_model =
            ClusterModel::new(bad_kc_path.to_string_lossy().into_owned(), "bad-proxy-ctx");
        let bad_id = bad_model.id.clone();
        mgr.register_cluster(bad_model);
        let mut rx = mgr.connect(&bad_id).expect("connect bad proxy");

        let mut saw_error_log = false;
        let log_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < log_deadline {
            match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
                Ok(Some(ConnectionUpdate::Log {
                    level: ConnectionLogLevel::Error,
                    message,
                })) => {
                    assert!(
                        !message.contains("carol") && !message.contains("ConnectLogSecret"),
                        "ConnectionUpdate::Log leaked proxy credentials: {message}"
                    );
                    saw_error_log = true;
                    break;
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        assert!(saw_error_log, "expected error log on unsupported proxy scheme");
        mgr.disconnect(&bad_id).expect("disconnect bad proxy");
    }
}

// =============================================================================
// Test 24 (Iter 6): Ambient HTTPS_PROXY / NO_PROXY Isolation & Precedence (C2-I5-BUG1)
// =============================================================================

const ITER6_ENV_PROXY_CASE_VAR: &str = "KH_ITER6_ENV_PROXY_CASE";

#[test]
fn iter6_ambient_env_proxy_isolation_and_precedence() {
    let exe = std::env::current_exe().expect("locate current integration test binary");
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "ws_padded_socks5_non_bypass",
            &[
                (
                    "HTTPS_PROXY",
                    "  SOCKS5://alice:EnvPadSecret@proxy.corp:1080  ",
                ),
                ("NO_PROXY", "other.corp"),
            ],
        ),
        (
            "ws_padded_socks5_bypass",
            &[
                (
                    "HTTPS_PROXY",
                    "  SOCKS5://alice:EnvPadSecret@proxy.corp:1080  ",
                ),
                ("NO_PROXY", "127.0.0.1"),
            ],
        ),
        (
            "ws_only_upper_fallback_to_lower",
            &[
                ("HTTPS_PROXY", "   "),
                (
                    "https_proxy",
                    "SOCKS5://alice:LowerFallbackSecret@proxy.corp:1080",
                ),
            ],
        ),
        (
            "broken_env_overridden_by_cluster_prefs",
            &[(
                "HTTPS_PROXY",
                "http://alice:BadEnvSecret@bad proxy:8080",
            )],
        ),
        (
            "broken_env_overridden_by_global_prefs",
            &[(
                "HTTPS_PROXY",
                "http://alice:BadEnvSecret@bad proxy:8080",
            )],
        ),
        (
            "broken_env_overridden_by_kubeconfig_proxy",
            &[(
                "HTTPS_PROXY",
                "http://alice:BadEnvSecret@bad proxy:8080",
            )],
        ),
        (
            "noproxy_empty_segments_bypass",
            &[
                ("HTTPS_PROXY", "SOCKS5://alice:EnvSecret@proxy.corp:1080"),
                ("NO_PROXY", "localhost,,127.0.0.0/8,"),
            ],
        ),
        (
            "noproxy_empty_segments_override_empty",
            &[
                ("HTTPS_PROXY", "SOCKS5://alice:EnvSecret@proxy.corp:1080"),
                ("NO_PROXY", "localhost,,127.0.0.0/8,"),
            ],
        ),
        (
            "noproxy_whitespace_only",
            &[
                ("HTTPS_PROXY", "SOCKS5://alice:EnvSecret@proxy.corp:1080"),
                ("NO_PROXY", "   "),
            ],
        ),
        (
            "noproxy_invalid_cidr_ignored_when_overridden",
            &[
                ("HTTPS_PROXY", "SOCKS5://alice:EnvSecret@proxy.corp:1080"),
                ("NO_PROXY", "10.0.0.0/99"),
            ],
        ),
        (
            "noproxy_ws_only_upper_fallback_to_lower",
            &[
                ("HTTPS_PROXY", "SOCKS5://alice:EnvSecret@proxy.corp:1080"),
                ("NO_PROXY", "   "),
                ("no_proxy", "127.0.0.1"),
            ],
        ),
        (
            "broken_env_without_override_redacts_error",
            &[(
                "HTTPS_PROXY",
                "http://alice:BadEnvSecret@bad proxy:8080",
            )],
        ),
    ];

    for (case_name, env_pairs) in cases {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "iter6_ambient_env_proxy_isolation_child",
            "--nocapture",
        ]);
        for var in [
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            ITER6_ENV_PROXY_CASE_VAR,
        ] {
            cmd.env_remove(var);
        }
        for (k, v) in *env_pairs {
            cmd.env(k, v);
        }
        cmd.env(ITER6_ENV_PROXY_CASE_VAR, case_name);

        let out = cmd
            .output()
            .unwrap_or_else(|e| panic!("failed to spawn child test for {case_name}: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "env isolation case '{case_name}' failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
    }
}

#[tokio::test]
async fn iter6_ambient_env_proxy_isolation_child() {
    let Ok(case_name) = std::env::var(ITER6_ENV_PROXY_CASE_VAR) else {
        return;
    };

    let dir = TestTempDir::new("iter6-env-child");
    let kc_path = dir.path().join("env-proxy.yaml");
    let server = "https://127.0.0.1:6443";

    let (cluster_extra, prefs, opts, expected_ok, secret_to_check) = match case_name.as_str() {
        "ws_padded_socks5_non_bypass" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(Some("socks5://alice:EnvPadSecret@proxy.corp:1080")),
            Some("EnvPadSecret"),
        ),
        "ws_padded_socks5_bypass" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(None),
            Some("EnvPadSecret"),
        ),
        "ws_only_upper_fallback_to_lower" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(Some("socks5://alice:LowerFallbackSecret@proxy.corp:1080")),
            Some("LowerFallbackSecret"),
        ),
        "broken_env_overridden_by_cluster_prefs" => (
            "",
            ClusterPreferences {
                https_proxy: Some("SOCKS5://bob:ClusterSecret@cluster.proxy:1080".to_owned()),
                ..Default::default()
            },
            ClientBuildOptions::default(),
            Some(Some("socks5://bob:ClusterSecret@cluster.proxy:1080")),
            Some("ClusterSecret"),
        ),
        "broken_env_overridden_by_global_prefs" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions {
                global_https_proxy: Some("SOCKS5H://bob:GlobalSecret@global.proxy:1080".to_owned()),
                ..Default::default()
            },
            Some(Some("socks5h://bob:GlobalSecret@global.proxy:1080")),
            Some("GlobalSecret"),
        ),
        "broken_env_overridden_by_kubeconfig_proxy" => (
            "      proxy-url: HTTP://bob:KcSecret@kc.proxy:8080\n",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(Some("http://bob:KcSecret@kc.proxy:8080")),
            Some("KcSecret"),
        ),
        "noproxy_empty_segments_bypass" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(None),
            Some("EnvSecret"),
        ),
        "noproxy_empty_segments_override_empty" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions {
                no_proxy_override: Some(String::new()),
                ..Default::default()
            },
            Some(Some("socks5://alice:EnvSecret@proxy.corp:1080")),
            Some("EnvSecret"),
        ),
        "noproxy_whitespace_only" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(Some("socks5://alice:EnvSecret@proxy.corp:1080")),
            Some("EnvSecret"),
        ),
        "noproxy_invalid_cidr_ignored_when_overridden" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions {
                no_proxy_override: Some(String::new()),
                ..Default::default()
            },
            Some(Some("socks5://alice:EnvSecret@proxy.corp:1080")),
            Some("EnvSecret"),
        ),
        "noproxy_ws_only_upper_fallback_to_lower" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            Some(None),
            Some("EnvSecret"),
        ),
        "broken_env_without_override_redacts_error" => (
            "",
            ClusterPreferences::default(),
            ClientBuildOptions::default(),
            None,
            Some("BadEnvSecret"),
        ),
        other => panic!("unknown env proxy test case: {other}"),
    };

    let yaml = minimal_kubeconfig(server, "env-ctx", "      token: t\n", cluster_extra);
    fs::write(&kc_path, &yaml).unwrap();
    let split = split_kubeconfig(&kc_path, &yaml).unwrap();
    let kc_proxy = split[0].kubeconfig.clusters[0]
        .cluster
        .as_ref()
        .and_then(|c| c.proxy_url.as_deref());

    let resolved = resolve_effective_proxy(server, kc_proxy, &prefs, &opts);
    let built = build_cluster_clients(&kc_path, &split[0].kubeconfig, &prefs, &opts).await;

    match expected_ok {
        Some(expected_proxy) => {
            let resolved_proxy = resolved.unwrap_or_else(|e| {
                panic!("case '{case_name}': resolve_effective_proxy failed: {e}")
            });
            assert_eq!(
                resolved_proxy.as_deref(),
                expected_proxy,
                "case '{case_name}': resolve_effective_proxy mismatch"
            );

            let clients = built.unwrap_or_else(|e| {
                panic!("case '{case_name}': build_cluster_clients failed: {e}")
            });
            assert_eq!(
                clients.effective_proxy.as_deref(),
                expected_proxy,
                "case '{case_name}': build_cluster_clients effective_proxy mismatch"
            );

            let dbg_str = format!("{clients:?}");
            if let Some(secret) = secret_to_check {
                assert!(
                    !dbg_str.contains(secret) && !dbg_str.contains("BadEnvSecret"),
                    "case '{case_name}': BuiltClusterClients Debug leaked secret: {dbg_str}"
                );
            }
        }
        None => {
            let resolve_err = resolved.expect_err("expected resolve_effective_proxy error");
            let build_err = built.expect_err("expected build_cluster_clients error");
            assert!(
                matches!(resolve_err, KubeError::Proxy(_))
                    && matches!(build_err, KubeError::Proxy(_)),
                "expected KubeError::Proxy on both paths: resolve={resolve_err:?} build={build_err:?}"
            );
            for rendered in [
                resolve_err.to_string(),
                format!("{resolve_err:?}"),
                build_err.to_string(),
                format!("{build_err:?}"),
            ] {
                assert!(
                    !rendered.contains("alice") && !rendered.contains("BadEnvSecret"),
                    "case '{case_name}': proxy error leaked credentials: {rendered}"
                );
            }
        }
    }
}

// =============================================================================
// Test 25 (Iter 6): Insecure TLS Skips Missing/Corrupt CA & tls-server-name Parity (C2-I5-BUG2)
// =============================================================================

#[tokio::test]
async fn iter6_insecure_tls_skips_missing_or_corrupt_ca_and_preserves_tls_server_name() {
    let dir = TestTempDir::new("iter6-insecure-ca");
    let (ca_crt, _ca_key, srv_crt, srv_key) =
        generate_ca_and_server_certs(dir.path(), "iter6", "KH Iter6 Test CA");
    let (https_url, _https_srv) = spawn_python_https_server(&srv_crt, &srv_key, None);

    let kc_path = dir.path().join("ca-test.yaml");
    let secure_opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };
    let allow_untrusted_opts = ClientBuildOptions {
        allow_untrusted_cas: true,
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    let missing_ca_path = dir.path().join("definitely-missing-ca.pem");
    assert!(!missing_ca_path.exists());

    // 1. Missing certificate-authority file succeeds under `insecure-skip-tls-verify: true`
    let yaml_missing_insec = minimal_kubeconfig(
        &https_url,
        "missing-insec",
        "      {}\n",
        &format!(
            "      certificate-authority: {}\n      insecure-skip-tls-verify: true\n",
            missing_ca_path.display()
        ),
    );
    let split = split_kubeconfig(&kc_path, &yaml_missing_insec).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect("insecure-skip-tls-verify must skip missing certificate-authority file");
    assert!(built.effective_insecure_tls);
    assert_eq!(
        built.kube_client.apiserver_version().await.unwrap().git_version,
        "v1.31.2+k3s1"
    );
    assert!(
        built
            .http_client
            .get(format!("{https_url}/version"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    // 2. Missing certificate-authority file succeeds under `options.allow_untrusted_cas = true`
    //    and STILL fails cleanly with KubeError::Tls when `effective_insecure_tls == false`.
    let yaml_missing_plain = minimal_kubeconfig(
        &https_url,
        "missing-plain",
        "      {}\n",
        &format!(
            "      certificate-authority: {}\n",
            missing_ca_path.display()
        ),
    );
    let split = split_kubeconfig(&kc_path, &yaml_missing_plain).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &allow_untrusted_opts,
    )
    .await
    .expect("allow_untrusted_cas must skip missing certificate-authority file");
    assert!(built.effective_insecure_tls);
    assert_eq!(
        built.kube_client.apiserver_version().await.unwrap().git_version,
        "v1.31.2+k3s1"
    );
    assert!(
        built
            .http_client
            .get(format!("{https_url}/version"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    let err_missing_secure = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect_err("secure mode must still reject missing certificate-authority file");
    assert!(
        matches!(err_missing_secure, KubeError::Tls(_)),
        "expected KubeError::Tls for missing CA in secure mode, got: {err_missing_secure:?}"
    );

    // 3. Corrupt base64 `certificate-authority-data` succeeds under BOTH insecure-skip-tls-verify
    //    and allow_untrusted_cas, while failing cleanly in secure mode.
    let yaml_corrupt_insec = minimal_kubeconfig(
        &https_url,
        "corrupt-insec",
        "      {}\n",
        "      certificate-authority-data: \"!!!not-valid-base64!!!\"\n      insecure-skip-tls-verify: true\n",
    );
    let split = split_kubeconfig(&kc_path, &yaml_corrupt_insec).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect("insecure-skip-tls-verify must skip corrupt certificate-authority-data");
    assert!(built.effective_insecure_tls);
    assert_eq!(
        built.kube_client.apiserver_version().await.unwrap().git_version,
        "v1.31.2+k3s1"
    );

    let yaml_corrupt_plain = minimal_kubeconfig(
        &https_url,
        "corrupt-plain",
        "      {}\n",
        "      certificate-authority-data: \"!!!not-valid-base64!!!\"\n",
    );
    let split = split_kubeconfig(&kc_path, &yaml_corrupt_plain).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &allow_untrusted_opts,
    )
    .await
    .expect("allow_untrusted_cas must skip corrupt certificate-authority-data");
    assert!(built.effective_insecure_tls);
    assert_eq!(
        built.kube_client.apiserver_version().await.unwrap().git_version,
        "v1.31.2+k3s1"
    );
    assert!(
        built
            .http_client
            .get(format!("{https_url}/version"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    let err_corrupt_secure = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect_err("secure mode must still reject corrupt certificate-authority-data");
    assert!(
        matches!(err_corrupt_secure, KubeError::Tls(_)),
        "expected KubeError::Tls for corrupt CA data in secure mode, got: {err_corrupt_secure:?}"
    );

    // 4. Valid base64 of non-PEM garbage also succeeds under allow_untrusted_cas and fails in secure mode.
    let yaml_non_pem = minimal_kubeconfig(
        &https_url,
        "non-pem",
        "      {}\n",
        "      certificate-authority-data: bm90LWEtcGVt\n",
    );
    let split = split_kubeconfig(&kc_path, &yaml_non_pem).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &allow_untrusted_opts,
    )
    .await
    .expect("allow_untrusted_cas must skip non-PEM certificate-authority-data");
    assert_eq!(
        built.kube_client.apiserver_version().await.unwrap().git_version,
        "v1.31.2+k3s1"
    );
    let err_non_pem_secure = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect_err("secure mode must still reject non-PEM certificate-authority-data");
    assert!(matches!(err_non_pem_secure, KubeError::Tls(_)));

    // 5. Verify direct `kube::Config::new` construction still preserves `tls-server-name`:
    //    matching SAN (`localhost`) succeeds while mismatched SNI (`wrong-sni.invalid`) fails TLS.
    let yaml_sni_ok = minimal_kubeconfig(
        &https_url,
        "sni-ok",
        "      {}\n",
        &format!(
            "      certificate-authority: {}\n      tls-server-name: localhost\n",
            ca_crt.display()
        ),
    );
    let split = split_kubeconfig(&kc_path, &yaml_sni_ok).unwrap();
    let built_ok = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect("matching tls-server-name client");
    assert_eq!(
        built_ok
            .kube_client
            .apiserver_version()
            .await
            .unwrap()
            .git_version,
        "v1.31.2+k3s1"
    );

    let yaml_sni_bad = minimal_kubeconfig(
        &https_url,
        "sni-bad",
        "      {}\n",
        &format!(
            "      certificate-authority: {}\n      tls-server-name: wrong-sni.invalid\n",
            ca_crt.display()
        ),
    );
    let split = split_kubeconfig(&kc_path, &yaml_sni_bad).unwrap();
    let built_bad = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect("mismatched tls-server-name client builds");
    assert!(
        built_bad.kube_client.apiserver_version().await.is_err(),
        "kube_config.tls_server_name must be enforced during TLS verification"
    );
}

// =============================================================================
// Test 26 (Iter 6, Unix): Symlinked UserFolder Parent chmod 0o000->0o755 & 0o311 Flip (C1-I5-BUG1)
// =============================================================================

#[cfg(unix)]
struct DirPermRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for DirPermRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn iter6_user_folder_symlink_parent_chmod_and_wx_flip_recovery() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter6-uf-chmod");

    // Part A: Symlinked UserFolder under `parent` -> chmod 0o000 -> live Remove -> chmod 0o755
    // -> live Upsert recovery + subsequent live write + live atomic retarget WITHOUT rescan().
    {
        let cfg_dir = dir.path().join("cfg-a");
        let parent = dir.path().join("parent-a");
        let r1 = dir.path().join("r1-a");
        let r2 = dir.path().join("r2-a");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: parent.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("c1.yaml"),
            minimal_kubeconfig("https://10.61.1.1:6443", "uf-r1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r2.join("c2.yaml"),
            minimal_kubeconfig("https://10.61.2.1:6443", "uf-r2", "      token: t\n", ""),
        )
        .unwrap();

        let uf_sym = parent.join("uf");
        symlink(&r1, &uf_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            uf_sym.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start UserFolder sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-r1"))
        })
        .await;
        let r1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "uf-r1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial uf-r1 Upsert");

        // Restrict parent to 0o000 -> must emit live Remove while keeping parent's kernel watch!
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            fs::metadata(&uf_sym).is_err(),
            "expected chmod 0o000 on parent to deny traversal to symlinked UserFolder"
        );
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id)),
            "chmod 0o000 on symlinked UserFolder parent must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Restore parent to 0o755 -> MUST recover live WITHOUT rescan()!
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == r1_id))
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == r1_id)),
            "chmod 0o755 on symlinked UserFolder parent must recover live Upsert without rescan(): {rec_evs:?}"
        );

        // Follow-up live write inside r1 must continue syncing
        fs::write(
            r1.join("after755.yaml"),
            minimal_kubeconfig(
                "https://10.61.1.2:6443",
                "uf-r1-after",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();
        let write_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-r1-after"))
        })
        .await;
        assert!(
            write_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-r1-after")),
            "follow-up live write into r1 after chmod recovery must sync: {write_evs:?}"
        );

        // Follow-up atomic retarget uf -> r2 must also sync live without rescan()
        let staging_link = parent.join(".tmp-uf-retarget");
        symlink(&r2, &staging_link).unwrap();
        fs::rename(&staging_link, &uf_sym).unwrap();
        let retarget_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-r2"))
                && evs
                    .iter()
                    .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id))
        })
        .await;
        assert!(
            retarget_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-r2")),
            "atomic retarget uf -> r2 after chmod recovery must emit live Upsert: {retarget_evs:?}"
        );
        assert!(
            retarget_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == r1_id)),
            "atomic retarget uf -> r2 must remove old r1 cluster: {retarget_evs:?}"
        );

        svc.stop().await;
    }

    // Part B: Write+execute only parent (`chmod 0o311`) — flipping symlinked UserFolder to a
    // regular file and back to symlink `r2` MUST preserve parent watch & recover live!
    {
        let cfg_dir = dir.path().join("cfg-b");
        let parent = dir.path().join("parent-b");
        let r1 = dir.path().join("r1-b");
        let r2 = dir.path().join("r2-b");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: parent.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("c1.yaml"),
            minimal_kubeconfig("https://10.62.1.1:6443", "wx-r1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            r2.join("c2.yaml"),
            minimal_kubeconfig("https://10.62.2.1:6443", "wx-r2", "      token: t\n", ""),
        )
        .unwrap();

        let uf_sym = parent.join("uf");
        symlink(&r1, &uf_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            uf_sym.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start 0o311 UserFolder sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "wx-r1"))
        })
        .await;
        let wx_r1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "wx-r1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial wx-r1 Upsert");

        // Remove read bit from parent (0o311 = wx-only): inotify_add_watch would fail with EACCES
        // if reconcile_user_roots ever dropped the existing watch on `parent`.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o311)).unwrap();

        fs::remove_file(&uf_sym).unwrap();
        fs::write(&uf_sym, "regular file replacing symlinked UserFolder").unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == wx_r1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == wx_r1_id)),
            "replacing UserFolder symlink with regular file under 0o311 parent must emit Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        fs::remove_file(&uf_sym).unwrap();
        symlink(&r2, &uf_sym).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "wx-r2"))
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "wx-r2")),
            "restoring UserFolder symlink under 0o311 parent must recover live Upsert without rescan(): {rec_evs:?}"
        );

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        svc.stop().await;
    }
}

// =============================================================================
// Test 27 (Iter 6, Unix): Watch-Transition Rescan on Parent chmod & Sibling Target Move (C1-I5-BUG2)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter6_watch_transition_rescan_chmod_and_sibling_target_recovery() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter6-watch-trans");

    // Part A: Symlinked DefaultKubeFolder (`parent/.kube -> r1`):
    // chmod 0o000 parent -> live Remove; write into r1 while locked; chmod 0o755 parent -> live
    // Upsert of BOTH pre-existing and newly written clusters WITHOUT rescan().
    {
        let cfg_dir = dir.path().join("cfg-dk-chmod");
        let parent = dir.path().join("home-dk-chmod");
        let r1 = dir.path().join("r1-dk-chmod");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&r1).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: parent.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("config"),
            minimal_kubeconfig(
                "https://10.63.1.1:6443",
                "dk-chmod-1",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();

        let dk_sym = parent.join(".kube");
        symlink(&r1, &dk_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(dk_sym.clone());
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start dk chmod sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-1"))
        })
        .await;
        let dk_1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "dk-chmod-1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial dk-chmod-1 Upsert");

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(fs::metadata(&dk_sym).is_err());
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_1_id)),
            "chmod 0o000 on symlinked DefaultKubeFolder parent must emit live Remove: {rm_evs:?}"
        );

        // Write a new kubeconfig into r1 while `parent` is 0o000 (unreachable via `parent/.kube`).
        fs::write(
            r1.join("added-while-locked.yaml"),
            minimal_kubeconfig(
                "https://10.63.1.2:6443",
                "dk-chmod-2",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Restore 0o755 on parent -> sync_watched_dirs re-attaches `parent/.kube` and rescans!
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            let has_1 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-1"));
            let has_2 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-2"));
            has_1 && has_2
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-1")),
            "chmod 0o755 must recover dk-chmod-1 live without rescan(): {rec_evs:?}"
        );
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-2")),
            "chmod 0o755 must discover file written during 0o000 live without rescan(): {rec_evs:?}"
        );

        // Follow-up live write in r1 continues syncing
        fs::write(
            r1.join("after-755.yaml"),
            minimal_kubeconfig(
                "https://10.63.1.3:6443",
                "dk-chmod-3",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();
        let after_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-3"))
        })
        .await;
        assert!(
            after_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-chmod-3")),
            "follow-up live write after DefaultKubeFolder chmod recovery must sync: {after_evs:?}"
        );

        svc.stop().await;
    }

    // Part B: Pre-existing symlinked InternalFolder (`cfg/kubeconfigs -> r1`):
    // chmod 0o000 cfg -> live Remove -> chmod 0o755 cfg -> live Upsert (is_internal=true).
    {
        let cfg_dir = dir.path().join("cfg-int-chmod");
        let r1 = dir.path().join("r1-int-chmod");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&r1).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: cfg_dir.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("c1"),
            minimal_kubeconfig(
                "https://10.64.1.1:6443",
                "int-chmod-1",
                "      token: t\n",
                "",
            ),
        )
        .unwrap();

        let kc_sym = cfg_dir.join("kubeconfigs");
        symlink(&r1, &kc_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal chmod sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-chmod-1"))
        })
        .await;
        let int_1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-chmod-1" => {
                    assert!(s.is_internal);
                    Some(s.id.clone())
                }
                _ => None,
            })
            .expect("initial int-chmod-1 Upsert");

        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(fs::metadata(&kc_sym).is_err());
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == int_1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == int_1_id)),
            "chmod 0o000 on symlinked InternalFolder parent must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter().any(|e| {
                matches!(e, SyncEvent::Upsert(s) if s.id == int_1_id && s.is_internal)
            })
        })
        .await;
        assert!(
            rec_evs.iter().any(|e| {
                matches!(e, SyncEvent::Upsert(s) if s.id == int_1_id && s.is_internal)
            }),
            "chmod 0o755 on symlinked InternalFolder parent must recover live Upsert without rescan(): {rec_evs:?}"
        );

        svc.stop().await;
    }

    // Part C1: Relative sibling target directory for InternalFolder (`cfg/kubeconfigs -> r1`):
    // `rm -rf cfg/r1` -> live Remove -> pause > debounce_ms -> `mv r2 cfg/r1` -> live Upsert!
    {
        let cfg_dir = dir.path().join("cfg-int-sib");
        let r1 = cfg_dir.join("r1");
        let staging_r2 = dir.path().join("staging-int-r2");
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&staging_r2).unwrap();

        fs::write(
            r1.join("c1"),
            minimal_kubeconfig("https://10.65.1.1:6443", "int-sib-1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            staging_r2.join("c2"),
            minimal_kubeconfig("https://10.65.2.1:6443", "int-sib-2", "      token: t\n", ""),
        )
        .unwrap();

        // Relative symlink pointing to sibling directory `r1` inside `cfg_dir`
        symlink(Path::new("r1"), cfg_dir.join("kubeconfigs")).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal sibling sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-sib-1"))
        })
        .await;
        let sib_1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-sib-1" => {
                    assert!(s.is_internal);
                    Some(s.id.clone())
                }
                _ => None,
            })
            .expect("initial int-sib-1 Upsert");

        fs::remove_dir_all(&r1).unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == sib_1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == sib_1_id)),
            "deleting relative sibling target r1 must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::rename(&staging_r2, &r1).unwrap();
        let mv_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter().any(|e| {
                matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-sib-2" && s.is_internal)
            })
        })
        .await;
        assert!(
            mv_evs.iter().any(|e| {
                matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-sib-2" && s.is_internal)
            }),
            "moving replacement dir into relative sibling target r1 must emit live Upsert without rescan(): {mv_evs:?}"
        );

        fs::write(
            r1.join("c3"),
            minimal_kubeconfig("https://10.65.2.2:6443", "int-sib-3", "      token: t\n", ""),
        )
        .unwrap();
        let c3_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-sib-3"))
        })
        .await;
        assert!(
            c3_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-sib-3")),
            "follow-up live write inside replaced sibling target r1 must sync: {c3_evs:?}"
        );

        svc.stop().await;
    }

    // Part C2: Relative sibling target directory for DefaultKubeFolder (`home/.kube -> r1`):
    // `rm -rf home/r1` -> live Remove -> pause > debounce_ms -> `mv r2 home/r1` -> live Upsert!
    {
        let cfg_dir = dir.path().join("cfg-dk-sib");
        let home = dir.path().join("home-dk-sib");
        let r1 = home.join("r1");
        let staging_r2 = dir.path().join("staging-dk-r2");
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&staging_r2).unwrap();

        fs::write(
            r1.join("config"),
            minimal_kubeconfig("https://10.66.1.1:6443", "dk-sib-1", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            staging_r2.join("config"),
            minimal_kubeconfig("https://10.66.2.1:6443", "dk-sib-2", "      token: t\n", ""),
        )
        .unwrap();

        let dk_sym = home.join(".kube");
        symlink(Path::new("r1"), &dk_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(dk_sym);
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start dk sibling sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-sib-1"))
        })
        .await;
        let dk_sib_1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "dk-sib-1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial dk-sib-1 Upsert");

        fs::remove_dir_all(&r1).unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_sib_1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == dk_sib_1_id)),
            "deleting relative sibling target home/r1 must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::rename(&staging_r2, &r1).unwrap();
        let mv_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-sib-2"))
        })
        .await;
        assert!(
            mv_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-sib-2")),
            "moving replacement dir into relative sibling target home/r1 must emit live Upsert without rescan(): {mv_evs:?}"
        );

        fs::write(
            r1.join("extra.yaml"),
            minimal_kubeconfig("https://10.66.2.2:6443", "dk-sib-3", "      token: t\n", ""),
        )
        .unwrap();
        let c3_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-sib-3"))
        })
        .await;
        assert!(
            c3_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-sib-3")),
            "follow-up live write inside replaced sibling target home/r1 must sync: {c3_evs:?}"
        );

        svc.stop().await;
    }
}

// =============================================================================
// Test 28 (Iter 7): `cluster.tls-server-name` Normalization & KUBERNETES_EXEC_INFO (C2-I6-BUG1)
// =============================================================================

fn spawn_python_full_k8s_https_server(srv_crt: &Path, srv_key: &Path) -> (String, ChildGuard) {
    let script = r#"
import http.server, json, ssl, sys

cert_file, key_file = sys.argv[1], sys.argv[2]

class Handler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/version":
            self._send_json(200, {"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"})
        elif p == "/api":
            self._send_json(200, {"versions": ["v1"]})
        elif p == "/api/v1":
            self._send_json(200, {"groupVersion": "v1", "resources": [
                {"name": "pods", "singularName": "pod", "namespaced": True, "kind": "Pod", "verbs": ["get", "list"]}
            ]})
        elif p == "/apis":
            self._send_json(200, {"groups": []})
        elif p == "/api/v1/namespaces":
            self._send_json(200, {"apiVersion": "v1", "kind": "NamespaceList", "items": [{"metadata": {"name": "default"}}]})
        elif p == "/api/v1/namespaces/default":
            self._send_json(200, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "uid": "tls-ns-uid"}})
        elif p == "/api/v1/nodes":
            self._send_json(200, {"apiVersion": "v1", "kind": "NodeList", "items": [{"metadata": {"name": "n1"}}]})
        else:
            self._send_json(200, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8"))
        p = self.path.split("?", 1)[0]
        if p.endswith("/selfsubjectaccessreviews"):
            self._send_json(200, {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectAccessReview",
                "spec": req.get("spec", {}),
                "status": {"allowed": True},
            })
        elif p.endswith("/selfsubjectrulesreviews"):
            self._send_json(200, {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectRulesReview",
                "spec": req.get("spec", {}),
                "status": {
                    "incomplete": False,
                    "resourceRules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}],
                    "nonResourceRules": [],
                },
            })
        else:
            self._send_json(200, {})

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"PORT={httpd.server_address[1]}", flush=True)
httpd.serve_forever()
"#;

    let mut cmd = Command::new("python3");
    cmd.args([
        "-u",
        "-c",
        script,
        srv_crt.to_str().unwrap(),
        srv_key.to_str().unwrap(),
    ]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn python3 full k8s https server");
    let stdout = child.stdout.take().expect("capture stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read bound port from python3 full k8s server");
    let port: u16 = line
        .trim()
        .strip_prefix("PORT=")
        .expect("expected PORT=<n>")
        .parse()
        .expect("parse port");

    (format!("https://127.0.0.1:{port}"), ChildGuard { child })
}

#[tokio::test]
async fn iter7_tls_server_name_normalization_and_exec_info_c2_i6_bug1() {
    let dir = TestTempDir::new("iter7-tls-sni");
    let (ca_crt, _ca_key, srv_crt, srv_key) =
        generate_ca_and_server_certs(dir.path(), "iter7-sni", "KH Iter7 SNI CA");
    let (https_url, _https_srv) = spawn_python_full_k8s_https_server(&srv_crt, &srv_key);

    let http_router = Router::new().route(
        "/version",
        get(|| async { Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"})) }),
    );
    let (http_url, _http_guard) = start_axum_server(http_router).await;

    let kc_path = dir.path().join("sni-test.yaml");
    let secure_opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };
    let allow_untrusted_opts = ClientBuildOptions {
        allow_untrusted_cas: true,
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };

    // 1. Empty `""`, whitespace-only `"   "`, and padded `"  localhost  "` must all succeed
    //    across secure HTTPS, insecure-skip-tls-verify, allow_untrusted_cas, and plain http://.
    let sni_cases = [
        ("empty", "\"\""),
        ("whitespace", "\"   \\t  \""),
        ("padded_localhost", "\"  localhost  \""),
    ];

    for (label, sni_yaml_val) in sni_cases {
        // (a) Secure HTTPS with custom CA
        let yaml_secure = minimal_kubeconfig(
            &https_url,
            &format!("sec-{label}"),
            "      {}\n",
            &format!(
                "      certificate-authority: {}\n      tls-server-name: {sni_yaml_val}\n",
                ca_crt.display()
            ),
        );
        let split = split_kubeconfig(&kc_path, &yaml_secure).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &secure_opts,
        )
        .await
        .unwrap_or_else(|e| panic!("secure HTTPS build failed for tls-server-name {label}: {e}"));
        assert_eq!(
            built.kube_client.apiserver_version().await.unwrap().git_version,
            "v1.31.2+k3s1"
        );
        assert!(
            built
                .http_request(reqwest::Method::GET, format!("{https_url}/version"))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        // (b) `insecure-skip-tls-verify: true`
        let yaml_insec = minimal_kubeconfig(
            &https_url,
            &format!("insec-{label}"),
            "      {}\n",
            &format!("      insecure-skip-tls-verify: true\n      tls-server-name: {sni_yaml_val}\n"),
        );
        let split = split_kubeconfig(&kc_path, &yaml_insec).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &secure_opts,
        )
        .await
        .unwrap_or_else(|e| panic!("insecure-skip-tls-verify build failed for {label}: {e}"));
        assert_eq!(
            built.kube_client.apiserver_version().await.unwrap().git_version,
            "v1.31.2+k3s1"
        );

        // (c) `options.allow_untrusted_cas = true`
        let yaml_untrusted = minimal_kubeconfig(
            &https_url,
            &format!("untrusted-{label}"),
            "      {}\n",
            &format!("      tls-server-name: {sni_yaml_val}\n"),
        );
        let split = split_kubeconfig(&kc_path, &yaml_untrusted).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &allow_untrusted_opts,
        )
        .await
        .unwrap_or_else(|e| panic!("allow_untrusted_cas build failed for {label}: {e}"));
        assert_eq!(
            built.kube_client.apiserver_version().await.unwrap().git_version,
            "v1.31.2+k3s1"
        );

        // (d) Plain `http://` server
        let yaml_http = minimal_kubeconfig(
            &http_url,
            &format!("http-{label}"),
            "      {}\n",
            &format!("      tls-server-name: {sni_yaml_val}\n"),
        );
        let split = split_kubeconfig(&kc_path, &yaml_http).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &secure_opts,
        )
        .await
        .unwrap_or_else(|e| panic!("plain http:// build failed for {label}: {e}"));
        assert_eq!(
            built.kube_client.apiserver_version().await.unwrap().git_version,
            "v1.31.2+k3s1"
        );
    }

    // 2. Non-empty mismatched SNI MUST still be strictly enforced on secure HTTPS!
    let yaml_bad_sni = minimal_kubeconfig(
        &https_url,
        "bad-sni",
        "      {}\n",
        &format!(
            "      certificate-authority: {}\n      tls-server-name: wrong.sni.invalid\n",
            ca_crt.display()
        ),
    );
    let split = split_kubeconfig(&kc_path, &yaml_bad_sni).unwrap();
    let built_bad = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &secure_opts,
    )
    .await
    .expect("client constructs with syntactically valid DNS name");
    assert!(
        built_bad.kube_client.apiserver_version().await.is_err(),
        "mismatched non-empty tls-server-name must still fail TLS verification"
    );

    // 3. Live `ClusterManager::connect` against HTTPS with `tls-server-name: ""` AND `"  localhost  "`
    for (idx, sni_yaml_val) in ["\"\"", "\"  localhost  \""].iter().enumerate() {
        let mgr_kc = dir.path().join(format!("mgr-sni-{idx}.yaml"));
        let ctx_name = format!("mgr-sni-{idx}");
        fs::write(
            &mgr_kc,
            minimal_kubeconfig(
                &https_url,
                &ctx_name,
                "      {}\n",
                &format!(
                    "      certificate-authority: {}\n      tls-server-name: {sni_yaml_val}\n",
                    ca_crt.display()
                ),
            ),
        )
        .unwrap();

        let model = ClusterModel::new(mgr_kc.to_string_lossy().into_owned(), &ctx_name);
        let cid = model.id.clone();
        let mgr = ClusterManager::new(ClusterManagerConfig {
            temp_dir: dir.path().join(format!("mgr-tmp-{idx}")),
            request_timeout: Duration::from_secs(5),
            health_poll_interval: Duration::from_secs(60),
            metadata_refresh_interval: Duration::from_secs(60),
            no_proxy_override: Some("*".to_owned()),
            ..Default::default()
        });
        mgr.register_cluster(model);
        let _rx = mgr.connect(&cid).expect("connect sni cluster");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if mgr
                .state(&cid)
                .is_some_and(|s| s.online && s.accessible && s.ready)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = mgr.state(&cid).expect("cluster state");
        assert!(
            st.online && st.accessible && st.ready,
            "ClusterManager::connect failed for tls-server-name={sni_yaml_val}: state={st:?}"
        );
        mgr.disconnect(&cid).expect("disconnect sni cluster");
    }

    // 4. Live `exec` plugin with `provideClusterInfo: true` verifies `KUBERNETES_EXEC_INFO`
    //    omits empty/whitespace `tls-server-name` and trims padded `"  localhost  "`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dump_file = dir.path().join("exec-info-dump.json");
        let exec_script = dir.path().join("dump-exec-info.py");
        fs::write(
            &exec_script,
            format!(
                "#!/usr/bin/env python3\nimport json, os\nopen({:?}, 'w').write(os.environ.get('KUBERNETES_EXEC_INFO', ''))\nprint(json.dumps({{'apiVersion': 'client.authentication.k8s.io/v1', 'kind': 'ExecCredential', 'status': {{'token': 'exec-sni-tok'}}}}))\n",
                dump_file.to_str().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&exec_script, fs::Permissions::from_mode(0o755)).unwrap();

        for (sni_yaml_val, expected_tsn) in [
            ("\"\"", None),
            ("\"   \"", None),
            ("\"  localhost  \"", Some("localhost")),
        ] {
            let yaml = minimal_kubeconfig(
                &https_url,
                "exec-sni-ctx",
                "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: ./dump-exec-info.py\n        provideClusterInfo: true\n",
                &format!(
                    "      certificate-authority: {}\n      tls-server-name: {sni_yaml_val}\n",
                    ca_crt.display()
                ),
            );
            let split = split_kubeconfig(&kc_path, &yaml).unwrap();
            let _built = build_cluster_clients(
                &kc_path,
                &split[0].kubeconfig,
                &ClusterPreferences::default(),
                &secure_opts,
            )
            .await
            .expect("exec provideClusterInfo build");
            let info: Value =
                serde_json::from_str(&fs::read_to_string(&dump_file).unwrap()).unwrap();
            assert_eq!(
                info["spec"]["cluster"]
                    .get("tls-server-name")
                    .and_then(Value::as_str),
                expected_tsn,
                "unexpected KUBERNETES_EXEC_INFO tls-server-name for {sni_yaml_val}: {info}"
            );
        }
    }
}

// =============================================================================
// Test 29 (Iter 7): Client Cert/Key Data Normalization & Sibling Auth Parity (C2-I6-BUG2)
// =============================================================================

#[tokio::test]
async fn iter7_client_cert_key_data_normalization_and_sibling_auth_c2_i6_bug2() {
    let dir = TestTempDir::new("iter7-mtls-norm");
    let (ca_crt, ca_key, srv_crt, srv_key) =
        generate_ca_and_server_certs(dir.path(), "iter7-mtls", "KH Iter7 mTLS CA");
    let (cli_crt, cli_key) = generate_client_cert(dir.path(), "iter7-mtls", &ca_crt, &ca_key);

    // Server REQUIRES a valid client certificate signed by `ca_crt`!
    let (mtls_url, _mtls_srv) = spawn_python_https_server(&srv_crt, &srv_key, Some(&ca_crt));

    let cli_crt_b64 = BASE64_STANDARD.encode(fs::read(&cli_crt).unwrap());
    let cli_key_b64 = BASE64_STANDARD.encode(fs::read(&cli_key).unwrap());

    fn wrap_64(s: &str, indent: &str) -> String {
        let mut out = String::new();
        for chunk in s.as_bytes().chunks(64) {
            out.push_str(indent);
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out
    }

    let kc_path = dir.path().join("mtls-norm.yaml");
    let opts = ClientBuildOptions {
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    };
    let ca_extra = format!("      certificate-authority: {}\n", ca_crt.display());

    // 1. YAML literal block scalar `|` (contains trailing `\n`)
    let user_literal_block = format!(
        "      client-certificate-data: |\n        {cli_crt_b64}\n      client-key-data: |\n        {cli_key_b64}\n"
    );
    // 2. 64-char line-wrapped base64 in YAML literal block scalar
    let user_wrapped_64 = format!(
        "      client-certificate-data: |\n{}      client-key-data: |\n{}",
        wrap_64(&cli_crt_b64, "        "),
        wrap_64(&cli_key_b64, "        "),
    );
    // 3. Space-padded single-line base64
    let user_space_padded = format!(
        "      client-certificate-data: \"  {cli_crt_b64}  \"\n      client-key-data: \"  {cli_key_b64}  \"\n"
    );
    // 4. Empty `client-certificate-data: ""` / `client-key-data: ""` falling back to file paths
    let user_empty_fallback = format!(
        "      client-certificate-data: \"\"\n      client-key-data: \"   \"\n      client-certificate: {}\n      client-key: {}\n",
        cli_crt.display(),
        cli_key.display()
    );

    for (label, user_body) in [
        ("yaml_literal_block", user_literal_block),
        ("wrapped_64_base64", user_wrapped_64),
        ("space_padded_base64", user_space_padded),
        ("empty_data_file_fallback", user_empty_fallback),
    ] {
        let yaml = minimal_kubeconfig(&mtls_url, label, &user_body, &ca_extra);
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .unwrap_or_else(|e| panic!("mTLS build failed for {label}: {e}"));

        let ver = built
            .kube_client
            .apiserver_version()
            .await
            .unwrap_or_else(|e| panic!("kube_client mTLS /version failed for {label}: {e}"));
        assert_eq!(ver.git_version, "v1.31.2+k3s1");

        let resp = built
            .http_request(reqwest::Method::GET, format!("{mtls_url}/version"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("http_client mTLS /version failed for {label}: {e}"));
        assert!(
            resp.status().is_success(),
            "http_client mTLS non-2xx for {label}: {}",
            resp.status()
        );
    }

    // 5. Non-mTLS bearer & basic users with Go zero-value empty cert/impersonation/token fields
    //    must match 100% across `kube_client` and `http_request` without poisoning headers or TLS.
    let captured = Arc::new(parking_lot::Mutex::new(Vec::<(
        Option<String>,
        Option<String>,
        Option<String>,
        Vec<String>,
    )>::new()));
    let router = Router::new().route(
        "/version",
        get({
            let log = Arc::clone(&captured);
            move |headers: HeaderMap| {
                let log = Arc::clone(&log);
                async move {
                    let get_hdr = |name: &str| {
                        headers
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    };
                    let groups: Vec<String> = headers
                        .get_all("impersonate-group")
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .collect();
                    log.lock().push((
                        get_hdr("authorization"),
                        get_hdr("impersonate-user"),
                        get_hdr("impersonate-uid"),
                        groups,
                    ));
                    Json(json!({"major": "1", "minor": "31", "gitVersion": "v1.31.2+k3s1"}))
                }
            }
        }),
    );
    let (http_url, _http_guard) = start_axum_server(router).await;

    // (a) Bearer user with empty cert-data & empty impersonation zero-values
    let bearer_empty_yaml = minimal_kubeconfig(
        &http_url,
        "bearer-zero-vals",
        "      token: real-bearer-tok\n      client-certificate-data: \"\"\n      client-key-data: \"\"\n      as: \"\"\n      as-uid: \"   \"\n      as-groups:\n        - \"\"\n        - \"   \"\n",
        "",
    );
    let split = split_kubeconfig(&kc_path, &bearer_empty_yaml).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &opts,
    )
    .await
    .expect("bearer user with empty cert-data and empty impersonation must succeed");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built
        .http_request(reqwest::Method::GET, format!("{http_url}/version"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        &captured.lock()[..],
        &[
            (Some("Bearer real-bearer-tok".to_owned()), None, None, vec![]),
            (Some("Bearer real-bearer-tok".to_owned()), None, None, vec![]),
        ],
        "empty cert/impersonation zero-values must not leak bogus headers on either client"
    );
    captured.lock().clear();

    // (b) Go zero-value `token: ""` with passwordless basic auth (`username: alice, password: ""`)
    let basic_zero_tok_yaml = minimal_kubeconfig(
        &http_url,
        "basic-zero-tok",
        "      token: \"\"\n      username: alice\n      password: \"\"\n      client-certificate-data: \"\"\n      client-key-data: \"\"\n",
        "",
    );
    let split = split_kubeconfig(&kc_path, &basic_zero_tok_yaml).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &opts,
    )
    .await
    .expect("passwordless basic auth with empty token zero-value must succeed");
    let _ = built.kube_client.apiserver_version().await.unwrap();
    let _ = built
        .http_request(reqwest::Method::GET, format!("{http_url}/version"))
        .send()
        .await
        .unwrap();
    let expected_basic = format!("Basic {}", BASE64_STANDARD.encode("alice:"));
    assert_eq!(
        &captured.lock()[..],
        &[
            (Some(expected_basic.clone()), None, None, vec![]),
            (Some(expected_basic), None, None, vec![]),
        ],
        "passwordless basic auth with empty token zero-value must match on both clients"
    );
}

// =============================================================================
// Linux `/proc/self/fdinfo` Kernel `inotify` Watch Inspection Helper (Zero Unsafe)
// =============================================================================

#[cfg(target_os = "linux")]
fn is_dir_watched_by_inotify(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    let target_ino = meta.ino();
    let raw_dev = meta.dev();
    let major = ((raw_dev >> 8) & 0xfff) | ((raw_dev >> 32) & !0xfff);
    let minor = (raw_dev & 0xff) | ((raw_dev >> 12) & !0xff);
    let target_sdev = (major << 20) | minor;

    let Ok(entries) = fs::read_dir("/proc/self/fdinfo") else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(contents) = fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in contents.lines() {
            if !line.starts_with("inotify ") {
                continue;
            }
            let mut ino_val: Option<u64> = None;
            let mut sdev_val: Option<u64> = None;
            for tok in line.split_whitespace() {
                if let Some(hex) = tok.strip_prefix("ino:") {
                    ino_val = u64::from_str_radix(hex, 16).ok();
                } else if let Some(hex) = tok.strip_prefix("sdev:") {
                    sdev_val = u64::from_str_radix(hex, 16).ok();
                }
            }
            if ino_val == Some(target_ino) && sdev_val == Some(target_sdev) {
                return true;
            }
        }
    }
    false
}

// =============================================================================
// Test 30 (Iter 7, Unix): Non-File & Cycle Symlinks Leak Zero Kernel Watches (C1-I6-BUG1)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter7_nonfile_and_cycle_symlinks_leak_zero_inotify_watches_c1_i6_bug1() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("iter7-nonfile-noleak");
    let cfg_dir = dir.path().join("cfg");
    let dk_dir = dir.path().join("home/.kube");
    let uf_dir = dir.path().join("user-folder");
    let ext_dk_parent = dir.path().join("ext-dk-parent");
    let ext_int_parent = dir.path().join("ext-int-parent");
    let ext_uf_parent = dir.path().join("ext-uf-parent");
    let ext_fifo_parent = dir.path().join("ext-fifo-parent");
    let ext_loop_parent = dir.path().join("ext-loop-parent");
    let ext_flip_parent = dir.path().join("ext-flip-parent");

    for d in [
        &cfg_dir,
        &dk_dir,
        &uf_dir,
        &ext_dk_parent,
        &ext_int_parent,
        &ext_uf_parent,
        &ext_fifo_parent,
        &ext_loop_parent,
        &ext_flip_parent,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::create_dir_all(ext_dk_parent.join("cache_dir")).unwrap();
    fs::create_dir_all(ext_int_parent.join("sub_dir")).unwrap();
    fs::create_dir_all(ext_uf_parent.join("sub_dir")).unwrap();

    // Create a real FIFO in ext_fifo_parent
    let fifo_path = ext_fifo_parent.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("spawn mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");

    // Pre-create a valid file symlink that we will later replace with a directory!
    let flip_target = ext_flip_parent.join("target.yaml");
    fs::write(
        &flip_target,
        minimal_kubeconfig("https://10.70.1.1:6443", "flip-ctx", "      token: t\n", ""),
    )
    .unwrap();
    symlink(&flip_target, uf_dir.join("flip_link")).unwrap();

    let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
    cfg.disable_default_kube_sync = false;
    cfg.default_kube_dir_override = Some(dk_dir.clone());
    cfg.sync_entries = vec![KubeconfigSyncEntry::new(
        uf_dir.to_string_lossy().into_owned(),
    )];
    cfg.debounce_ms = 35;

    let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start nonfile no-leak sync");
    let init_evs = recv_events_until(&mut rx, 2000, |evs| {
        evs.iter()
            .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "flip-ctx"))
    })
    .await;
    let flip_id = init_evs
        .iter()
        .find_map(|e| match e {
            SyncEvent::Upsert(s) if s.context_name == "flip-ctx" => Some(s.id.clone()),
            _ => None,
        })
        .expect("initial flip-ctx Upsert");

    #[cfg(target_os = "linux")]
    assert!(
        is_dir_watched_by_inotify(&ext_flip_parent),
        "valid file symlink target parent must initially be watched"
    );

    // Live creation of directory symlinks (in DefaultKubeFolder, InternalFolder, UserFolder),
    // a FIFO symlink, and a cross-directory symlink cycle:
    symlink(ext_dk_parent.join("cache_dir"), dk_dir.join("cache")).unwrap();
    symlink(
        ext_int_parent.join("sub_dir"),
        cfg_dir.join("kubeconfigs/sub"),
    )
    .unwrap();
    symlink(ext_uf_parent.join("sub_dir"), uf_dir.join("sub")).unwrap();
    symlink(&fifo_path, uf_dir.join("fifo_link")).unwrap();

    let cycle_a = dk_dir.join("cycle_a");
    let cycle_b = ext_loop_parent.join("cycle_b");
    symlink(&cycle_b, &cycle_a).unwrap();
    symlink(&cycle_a, &cycle_b).unwrap();

    // Replace the valid file symlink target with a directory!
    fs::remove_file(&flip_target).unwrap();
    fs::create_dir(&flip_target).unwrap();

    let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
        evs.iter()
            .any(|e| matches!(e, SyncEvent::Remove(id) if *id == flip_id))
    })
    .await;
    assert!(
        rm_evs
            .iter()
            .any(|e| matches!(e, SyncEvent::Remove(id) if *id == flip_id)),
        "replacing symlink target file with directory must emit live Remove: {rm_evs:?}"
    );

    // Wait past debounce so all live notify events from directory/FIFO/cycle symlinks are processed
    tokio::time::sleep(Duration::from_millis(160)).await;

    #[cfg(target_os = "linux")]
    {
        for (name, p) in [
            ("ext_dk_parent (DefaultKubeFolder dir symlink)", &ext_dk_parent),
            ("ext_int_parent (InternalFolder dir symlink)", &ext_int_parent),
            ("ext_uf_parent (UserFolder dir symlink)", &ext_uf_parent),
            ("ext_fifo_parent (FIFO symlink)", &ext_fifo_parent),
            ("ext_loop_parent (cross-dir symlink cycle)", &ext_loop_parent),
            ("ext_flip_parent (target replaced with dir)", &ext_flip_parent),
        ] {
            assert!(
                !is_dir_watched_by_inotify(p),
                "leaked kernel inotify watch on {name} before rescan()!"
            );
        }
    }

    // rescan() must produce zero unexpected events and keep zero watches on all non-file parents
    svc.rescan().await.expect("rescan");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut stray = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        stray.push(ev);
    }
    assert!(
        stray.is_empty(),
        "rescan() must emit zero diff events after non-file/cycle symlinks: {stray:?}"
    );

    svc.stop().await;
}

// =============================================================================
// Test 31 (Iter 7, Unix): 2-Hop File Symlink Live Recovery (C1-I6-BUG2)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter7_two_hop_file_symlink_live_recovery_c1_i6_bug2() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter7-two-hop");

    // Part A: 2-hop file symlink inside watched UserFolder (`watched/link -> mid/hop -> ext/target.yaml`)
    // recovers live across `chmod 0o000 ext -> 0o755 ext` AND `rm ext/target.yaml -> pause -> recreate`
    {
        let cfg_dir = dir.path().join("cfg-a");
        let watched = dir.path().join("watched-a");
        let mid = dir.path().join("mid-a");
        let ext = dir.path().join("ext-a");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&mid).unwrap();
        fs::create_dir_all(&ext).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: ext.clone(),
            mode: 0o755,
        };

        let target = ext.join("target.yaml");
        fs::write(
            &target,
            minimal_kubeconfig("https://10.71.1.1:6443", "h2-v1", "      token: t\n", ""),
        )
        .unwrap();
        symlink(&target, mid.join("hop")).unwrap();
        symlink(mid.join("hop"), watched.join("link")).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            watched.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start 2-hop folder sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "h2-v1"))
        })
        .await;
        let v1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "h2-v1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial h2-v1 Upsert");

        #[cfg(target_os = "linux")]
        {
            assert!(is_dir_watched_by_inotify(&ext), "ext must be watched initially");
            assert!(!is_dir_watched_by_inotify(&mid), "mid must NOT be watched");
        }

        // 1. chmod 0o000 ext -> live Remove, ext stays watched, mid stays unwatched
        fs::set_permissions(&ext, fs::Permissions::from_mode(0o000)).unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == v1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == v1_id)),
            "chmod 0o000 ext must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        #[cfg(target_os = "linux")]
        {
            assert!(
                is_dir_watched_by_inotify(&ext),
                "ext kernel watch must NOT drop during chmod 0o000 on 2-hop symlink"
            );
            assert!(
                !is_dir_watched_by_inotify(&mid),
                "mid must NOT be watched instead of ext during chmod 0o000"
            );
        }

        // 2. chmod 0o755 ext -> live Upsert WITHOUT rescan()!
        fs::set_permissions(&ext, fs::Permissions::from_mode(0o755)).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == v1_id))
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == v1_id)),
            "chmod 0o755 ext must emit live Upsert without rescan(): {rec_evs:?}"
        );

        // 3. rm ext/target.yaml -> live Remove -> pause -> recreate -> live Upsert WITHOUT rescan()!
        fs::remove_file(&target).unwrap();
        let rm2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == v1_id))
        })
        .await;
        assert!(
            rm2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == v1_id)),
            "rm ext/target.yaml must emit live Remove: {rm2_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::write(
            &target,
            minimal_kubeconfig("https://10.71.1.2:6443", "h2-v2", "      token: t\n", ""),
        )
        .unwrap();
        let rec2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "h2-v2"))
        })
        .await;
        assert!(
            rec2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "h2-v2")),
            "recreating 2-hop target must emit live Upsert without rescan(): {rec2_evs:?}"
        );

        svc.stop().await;
    }

    // Part B: Start-dangling 2-hop symlink inside watched folder discovers live on target creation
    {
        let cfg_dir = dir.path().join("cfg-b");
        let watched = dir.path().join("watched-b");
        let mid = dir.path().join("mid-b");
        let ext = dir.path().join("ext-b");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&mid).unwrap();
        fs::create_dir_all(&ext).unwrap();

        let late_target = ext.join("late.yaml");
        symlink(&late_target, mid.join("hop")).unwrap();
        symlink(mid.join("hop"), watched.join("dangling_link")).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            watched.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start dangling 2-hop sync");
        tokio::time::sleep(Duration::from_millis(100)).await;

        fs::write(
            &late_target,
            minimal_kubeconfig("https://10.71.2.1:6443", "h2-late", "      token: t\n", ""),
        )
        .unwrap();
        let late_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "h2-late"))
        })
        .await;
        assert!(
            late_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "h2-late")),
            "start-dangling 2-hop symlink must discover target live without rescan(): {late_evs:?}"
        );

        svc.stop().await;
    }

    // Part C: `UserFile` 2-hop symlink recovers live across chmod 0o000 -> 0o755 and rm -> recreate
    {
        let cfg_dir = dir.path().join("cfg-c");
        let entry_dir = dir.path().join("entry-c");
        let mid = dir.path().join("mid-c");
        let ext = dir.path().join("ext-c");
        fs::create_dir_all(&entry_dir).unwrap();
        fs::create_dir_all(&mid).unwrap();
        fs::create_dir_all(&ext).unwrap();

        let _perm_guard = DirPermRestoreGuard {
            path: ext.clone(),
            mode: 0o755,
        };

        let target = ext.join("uf_target.yaml");
        fs::write(
            &target,
            minimal_kubeconfig("https://10.71.3.1:6443", "uf-h2-v1", "      token: t\n", ""),
        )
        .unwrap();
        let mid_hop = mid.join("hop");
        let user_file_link = entry_dir.join("uf_link");
        symlink(&target, &mid_hop).unwrap();
        symlink(&mid_hop, &user_file_link).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            user_file_link.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start UserFile 2-hop sync");
        let init_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-h2-v1"))
        })
        .await;
        let uf_v1_id = init_evs
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "uf-h2-v1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial uf-h2-v1 Upsert");

        fs::set_permissions(&ext, fs::Permissions::from_mode(0o000)).unwrap();
        let rm_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == uf_v1_id))
        })
        .await;
        assert!(
            rm_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == uf_v1_id)),
            "UserFile 2-hop chmod 0o000 ext must emit live Remove: {rm_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;

        fs::set_permissions(&ext, fs::Permissions::from_mode(0o755)).unwrap();
        let rec_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == uf_v1_id))
        })
        .await;
        assert!(
            rec_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == uf_v1_id)),
            "UserFile 2-hop chmod 0o755 ext must recover live without rescan(): {rec_evs:?}"
        );

        fs::remove_file(&target).unwrap();
        let rm2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == uf_v1_id))
        })
        .await;
        assert!(
            rm2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == uf_v1_id)),
            "UserFile 2-hop rm target must emit live Remove: {rm2_evs:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        fs::write(
            &target,
            minimal_kubeconfig("https://10.71.3.2:6443", "uf-h2-v2", "      token: t\n", ""),
        )
        .unwrap();
        let rec2_evs = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-h2-v2"))
        })
        .await;
        assert!(
            rec2_evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-h2-v2")),
            "UserFile 2-hop recreate target must emit live Upsert without rescan(): {rec2_evs:?}"
        );

        svc.stop().await;
    }
}

// =============================================================================
// Test 32 (Iter 7, Unix): `chmod 0o111` on Symlinked Folders Never Resurrects (C1-I6-BUG3)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter7_chmod_0111_symlinked_folders_no_resurrection_c1_i6_bug3() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter7-chmod-0111");

    // 1. Symlinked UserFolder (`parent/uf -> r1`)
    {
        let cfg_dir = dir.path().join("cfg-uf");
        let parent = dir.path().join("parent-uf");
        let r1 = dir.path().join("r1-uf");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&r1).unwrap();
        let _perm = DirPermRestoreGuard {
            path: r1.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("c1.yaml"),
            minimal_kubeconfig("https://10.72.1.1:6443", "uf-111-ctx", "      token: t\n", ""),
        )
        .unwrap();
        let uf_sym = parent.join("uf");
        symlink(&r1, &uf_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            uf_sym.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start uf 0111 sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-111-ctx"))
        })
        .await;
        let cid = init
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "uf-111-ctx" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial uf-111-ctx");

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o111)).unwrap();
        assert!(fs::read_dir(&uf_sym).is_err(), "0o111 must deny read_dir");
        assert!(
            fs::read_to_string(uf_sym.join("c1.yaml")).is_ok(),
            "0o111 still allows direct file open"
        );

        let rm = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid))
        })
        .await;
        assert!(
            rm.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid)),
            "chmod 0o111 on symlinked UserFolder target must emit live Remove (no resurrection): {rm:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut stray = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray.push(ev);
        }
        assert!(
            !stray
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid)),
            "symlinked UserFolder must NOT resurrect cluster under chmod 0o111: {stray:?}"
        );

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o755)).unwrap();
        let rec = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid))
        })
        .await;
        assert!(
            rec.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid)),
            "chmod 0o755 on symlinked UserFolder target must recover live Upsert: {rec:?}"
        );
        svc.stop().await;
    }

    // 2. Symlinked DefaultKubeFolder (`home/.kube -> r1`)
    {
        let cfg_dir = dir.path().join("cfg-dk");
        let home = dir.path().join("home-dk");
        let r1 = dir.path().join("r1-dk");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&r1).unwrap();
        let _perm = DirPermRestoreGuard {
            path: r1.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("config"),
            minimal_kubeconfig("https://10.72.2.1:6443", "dk-111-ctx", "      token: t\n", ""),
        )
        .unwrap();
        let dk_sym = home.join(".kube");
        symlink(&r1, &dk_sym).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = false;
        cfg.default_kube_dir_override = Some(dk_sym);
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start dk 0111 sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "dk-111-ctx"))
        })
        .await;
        let cid = init
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "dk-111-ctx" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial dk-111-ctx");

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o111)).unwrap();
        let rm = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid))
        })
        .await;
        assert!(
            rm.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid)),
            "chmod 0o111 on symlinked DefaultKubeFolder target must emit live Remove: {rm:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut stray = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray.push(ev);
        }
        assert!(
            !stray
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid)),
            "symlinked DefaultKubeFolder must NOT resurrect cluster under chmod 0o111: {stray:?}"
        );

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o755)).unwrap();
        let rec = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid))
        })
        .await;
        assert!(
            rec.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid)),
            "chmod 0o755 on symlinked DefaultKubeFolder target must recover live Upsert: {rec:?}"
        );
        svc.stop().await;
    }

    // 3. Symlinked InternalFolder (`cfg/kubeconfigs -> r1`)
    {
        let cfg_dir = dir.path().join("cfg-int");
        let r1 = dir.path().join("r1-int");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&r1).unwrap();
        let _perm = DirPermRestoreGuard {
            path: r1.clone(),
            mode: 0o755,
        };

        fs::write(
            r1.join("c1"),
            minimal_kubeconfig("https://10.72.3.1:6443", "int-111-ctx", "      token: t\n", ""),
        )
        .unwrap();
        symlink(&r1, cfg_dir.join("kubeconfigs")).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start internal 0111 sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "int-111-ctx"))
        })
        .await;
        let cid = init
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "int-111-ctx" => {
                    assert!(s.is_internal);
                    Some(s.id.clone())
                }
                _ => None,
            })
            .expect("initial int-111-ctx");

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o111)).unwrap();
        let rm = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid))
        })
        .await;
        assert!(
            rm.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid)),
            "chmod 0o111 on symlinked InternalFolder target must emit live Remove: {rm:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut stray = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray.push(ev);
        }
        assert!(
            !stray
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid)),
            "symlinked InternalFolder must NOT resurrect cluster under chmod 0o111: {stray:?}"
        );

        fs::set_permissions(&r1, fs::Permissions::from_mode(0o755)).unwrap();
        let rec = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid && s.is_internal))
        })
        .await;
        assert!(
            rec.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.id == cid && s.is_internal)),
            "chmod 0o755 on symlinked InternalFolder target must recover live Upsert (is_internal=true): {rec:?}"
        );
        svc.stop().await;
    }
}

// =============================================================================
// Linux `/proc/self/fdinfo` Kernel `inotify` Watch Descriptor (`wd`) Helper (Zero Unsafe)
// =============================================================================

#[cfg(target_os = "linux")]
fn inotify_wds_for_dir(dir: &Path) -> Vec<u64> {
    use std::os::unix::fs::MetadataExt;

    let Ok(meta) = fs::metadata(dir) else {
        return Vec::new();
    };
    let target_ino = meta.ino();
    let raw_dev = meta.dev();
    let major = ((raw_dev >> 8) & 0xfff) | ((raw_dev >> 32) & !0xfff);
    let minor = (raw_dev & 0xff) | ((raw_dev >> 12) & !0xff);
    let target_sdev = (major << 20) | minor;

    let mut wds = Vec::new();
    let Ok(entries) = fs::read_dir("/proc/self/fdinfo") else {
        return wds;
    };
    for entry in entries.flatten() {
        let Ok(contents) = fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in contents.lines() {
            if !line.starts_with("inotify ") {
                continue;
            }
            let mut wd_val: Option<u64> = None;
            let mut ino_val: Option<u64> = None;
            let mut sdev_val: Option<u64> = None;
            for tok in line.split_whitespace() {
                if let Some(hex) = tok.strip_prefix("wd:") {
                    wd_val = u64::from_str_radix(hex, 16).ok();
                } else if let Some(hex) = tok.strip_prefix("ino:") {
                    ino_val = u64::from_str_radix(hex, 16).ok();
                } else if let Some(hex) = tok.strip_prefix("sdev:") {
                    sdev_val = u64::from_str_radix(hex, 16).ok();
                }
            }
            if ino_val == Some(target_ino)
                && sdev_val == Some(target_sdev)
                && let Some(wd) = wd_val
            {
                wds.push(wd);
            }
        }
    }
    wds.sort_unstable();
    wds
}

#[cfg(unix)]
fn atomic_retarget_symlink(target: &Path, link_path: &Path) {
    use std::os::unix::fs::symlink;
    let tmp = link_path
        .parent()
        .expect("link parent")
        .join(format!(".tmp-retarget-{}", Uuid::new_v4().simple()));
    symlink(target, &tmp).expect("create temp symlink");
    fs::rename(&tmp, link_path).expect("atomic rename symlink");
}

// =============================================================================
// Test 33 (Iter 8, Unix): Retain-Before-Release Preserves Exact Kernel `wd` on
// Same-Parent Retargets (`0o311`/`0o111`/`0o000`) & Forward Symlink Renames (C1-I7-BUG1)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter8_symlink_retarget_and_rename_preserve_kernel_wd_c1_i7_bug1() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter8-retain-before-release");

    // Part A: Folder symlink atomic retarget (`ext/a.yaml -> ext/b.yaml`) under 0o311, 0o111, 0o000
    for (label, mode) in [("0311", 0o311u32), ("0111", 0o111u32), ("0000", 0o000u32)] {
        let cfg_dir = dir.path().join(format!("cfg-f-{label}"));
        let watched = dir.path().join(format!("watched-f-{label}"));
        let ext = dir.path().join(format!("ext-f-{label}"));
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&ext).unwrap();
        let _perm = DirPermRestoreGuard {
            path: ext.clone(),
            mode: 0o755,
        };

        let a_path = ext.join("a.yaml");
        let b_path = ext.join("b.yaml");
        fs::write(
            &a_path,
            minimal_kubeconfig("https://10.81.1.1:6443", "ctx-a", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            &b_path,
            minimal_kubeconfig("https://10.81.1.2:6443", "ctx-b1", "      token: t\n", ""),
        )
        .unwrap();
        let link = watched.join("link");
        symlink(&a_path, &link).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            watched.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-a"))
        })
        .await;
        assert!(
            init.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-a")),
            "[{label}] missing initial ctx-a: {init:?}"
        );

        #[cfg(target_os = "linux")]
        let wd_before = {
            let wds = inotify_wds_for_dir(&ext);
            assert!(!wds.is_empty(), "[{label}] ext must have active kernel wd");
            wds
        };

        fs::set_permissions(&ext, fs::Permissions::from_mode(mode)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        atomic_retarget_symlink(&b_path, &link);
        tokio::time::sleep(Duration::from_millis(140)).await;

        #[cfg(target_os = "linux")]
        {
            let wd_after = inotify_wds_for_dir(&ext);
            assert_eq!(
                wd_after, wd_before,
                "[{label}] same-parent retarget MUST preserve exact kernel wd on ext!"
            );
        }

        if mode == 0o000 {
            // Restore permissions -> live Upsert for b.yaml WITHOUT rescan()!
            fs::set_permissions(&ext, fs::Permissions::from_mode(0o755)).unwrap();
            let rec = recv_events_until(&mut rx, 2000, |evs| {
                evs.iter()
                    .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-b1"))
            })
            .await;
            assert!(
                rec.iter()
                    .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-b1")),
                "[0000] chmod 0o755 ext after retarget must deliver live Upsert(ctx-b1): {rec:?}"
            );
        } else {
            // Under 0o311 and 0o111, b.yaml is directly writable: write v2 -> live Upsert WITHOUT rescan()!
            fs::write(
                &b_path,
                minimal_kubeconfig("https://10.81.1.3:6443", "ctx-b2", "      token: t\n", ""),
            )
            .unwrap();
            let live = recv_events_until(&mut rx, 2000, |evs| {
                evs.iter()
                    .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-b2"))
            })
            .await;
            assert!(
                live.iter()
                    .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ctx-b2")),
                "[{label}] live edit on retargeted b.yaml must deliver Upsert(ctx-b2) without rescan(): {live:?}"
            );
        }

        svc.stop().await;
    }

    // Part B: `UserFile` symlink atomic retarget (`ext/a.yaml -> ext/b.yaml`) under 0o311
    {
        let cfg_dir = dir.path().join("cfg-uf");
        let entry_dir = dir.path().join("entry-uf");
        let ext = dir.path().join("ext-uf");
        fs::create_dir_all(&entry_dir).unwrap();
        fs::create_dir_all(&ext).unwrap();
        let _perm = DirPermRestoreGuard {
            path: ext.clone(),
            mode: 0o755,
        };

        let a_path = ext.join("a.yaml");
        let b_path = ext.join("b.yaml");
        fs::write(
            &a_path,
            minimal_kubeconfig("https://10.81.2.1:6443", "uf-a", "      token: t\n", ""),
        )
        .unwrap();
        fs::write(
            &b_path,
            minimal_kubeconfig("https://10.81.2.2:6443", "uf-b1", "      token: t\n", ""),
        )
        .unwrap();
        let uf_link = entry_dir.join("uf_link");
        symlink(&a_path, &uf_link).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            uf_link.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start UserFile sync");
        let _ = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-a"))
        })
        .await;

        #[cfg(target_os = "linux")]
        let wd_before = {
            let wds = inotify_wds_for_dir(&ext);
            assert!(!wds.is_empty(), "UserFile ext must have active kernel wd");
            wds
        };

        fs::set_permissions(&ext, fs::Permissions::from_mode(0o311)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        atomic_retarget_symlink(&b_path, &uf_link);
        tokio::time::sleep(Duration::from_millis(140)).await;

        #[cfg(target_os = "linux")]
        assert_eq!(
            inotify_wds_for_dir(&ext),
            wd_before,
            "UserFile same-parent retarget under 0o311 must preserve exact kernel wd"
        );

        fs::write(
            &b_path,
            minimal_kubeconfig("https://10.81.2.3:6443", "uf-b2", "      token: t\n", ""),
        )
        .unwrap();
        let live = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-b2"))
        })
        .await;
        assert!(
            live.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-b2")),
            "UserFile retargeted live edit must deliver Upsert(uf-b2) without rescan(): {live:?}"
        );
        svc.stop().await;
    }

    // Part C: Forward lexicographical symlink rename `mv a_link z_link` under 0o311
    {
        let cfg_dir = dir.path().join("cfg-ren");
        let watched = dir.path().join("watched-ren");
        let ext = dir.path().join("ext-ren");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&ext).unwrap();
        let _perm = DirPermRestoreGuard {
            path: ext.clone(),
            mode: 0o755,
        };

        let target = ext.join("a.yaml");
        fs::write(
            &target,
            minimal_kubeconfig("https://10.81.3.1:6443", "ren-v1", "      token: t\n", ""),
        )
        .unwrap();
        let a_link = watched.join("a_link");
        let z_link = watched.join("z_link");
        symlink(&target, &a_link).unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            watched.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start rename sync");
        let _ = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ren-v1"))
        })
        .await;

        #[cfg(target_os = "linux")]
        let wd_before = {
            let wds = inotify_wds_for_dir(&ext);
            assert!(!wds.is_empty(), "rename ext must have active kernel wd");
            wds
        };

        fs::set_permissions(&ext, fs::Permissions::from_mode(0o311)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        fs::rename(&a_link, &z_link).unwrap();
        tokio::time::sleep(Duration::from_millis(160)).await;

        #[cfg(target_os = "linux")]
        assert_eq!(
            inotify_wds_for_dir(&ext),
            wd_before,
            "mv a_link z_link under 0o311 must preserve exact kernel wd on ext!"
        );

        fs::write(
            &target,
            minimal_kubeconfig("https://10.81.3.2:6443", "ren-v2", "      token: t\n", ""),
        )
        .unwrap();
        let live = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ren-v2"))
        })
        .await;
        assert!(
            live.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "ren-v2")),
            "live edit after mv a_link z_link under 0o311 must deliver Upsert(ren-v2): {live:?}"
        );
        svc.stop().await;
    }
}

// =============================================================================
// Test 34 (Iter 8, Unix): Trailing `/.` Symlinks Leak Zero Kernel Watches (C1-I7-BUG2)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter8_trailing_dot_symlinks_leak_zero_inotify_watches_c1_i7_bug2() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("iter8-trailing-dot-noleak");
    let cfg_dir = dir.path().join("cfg");
    let int_dir = cfg_dir.join("kubeconfigs");
    let dk_dir = dir.path().join("home/.kube");
    let uf_dir = dir.path().join("user-folder");
    let ufile_parent = dir.path().join("user-file-parent");
    let mid_dir = dir.path().join("mid");

    let ext_dk = dir.path().join("ext-dk");
    let ext_int = dir.path().join("ext-int");
    let ext_uf = dir.path().join("ext-uf");
    let ext_2hop = dir.path().join("ext-2hop");
    let ext_enotdir = dir.path().join("ext-enotdir");
    let ext_ufile = dir.path().join("ext-ufile");

    for d in [
        &int_dir,
        &dk_dir,
        &uf_dir,
        &ufile_parent,
        &mid_dir,
        &ext_dk,
        &ext_int,
        &ext_uf,
        &ext_2hop,
        &ext_enotdir,
        &ext_ufile,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // Real kubeconfig file for the ENOTDIR `real.yaml/.` symlink test
    let real_file = ext_enotdir.join("real.yaml");
    fs::write(
        &real_file,
        minimal_kubeconfig("https://10.82.1.1:6443", "should-not-load", "      token: t\n", ""),
    )
    .unwrap();

    // Populate trailing `/.` symlinks across ALL 4 root kinds (plus 2-hop and ENOTDIR)
    symlink(ext_dk.join("missing/."), dk_dir.join("dot_dk")).unwrap();
    symlink(ext_int.join("missing/./."), int_dir.join("dot_int")).unwrap();
    symlink(ext_uf.join("missing/."), uf_dir.join("dot_uf")).unwrap();

    let mid_h2 = mid_dir.join("h2");
    symlink(ext_2hop.join("missing/."), &mid_h2).unwrap();
    symlink(&mid_h2, uf_dir.join("dot_2hop")).unwrap();

    symlink(real_file.join("."), uf_dir.join("dot_enotdir")).unwrap();

    let ufile_link = ufile_parent.join("dot_ufile");
    symlink(ext_ufile.join("missing/."), &ufile_link).unwrap();

    let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
    cfg.disable_default_kube_sync = false;
    cfg.default_kube_dir_override = Some(dk_dir.clone());
    cfg.debounce_ms = 35;
    cfg.sync_entries = vec![
        KubeconfigSyncEntry::new(uf_dir.to_string_lossy().into_owned()),
        KubeconfigSyncEntry::new(ufile_link.to_string_lossy().into_owned()),
    ];

    let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start trailing-dot sync");
    tokio::time::sleep(Duration::from_millis(160)).await;

    #[cfg(target_os = "linux")]
    let all_exts: &[(&str, &Path)] = &[
        ("ext_dk (DefaultKubeFolder missing/.)", ext_dk.as_path()),
        ("ext_int (InternalFolder missing/./.)", ext_int.as_path()),
        ("ext_uf (UserFolder missing/.)", ext_uf.as_path()),
        ("ext_2hop (2-hop h2 -> missing/.)", ext_2hop.as_path()),
        ("ext_enotdir (ENOTDIR real.yaml/.)", ext_enotdir.as_path()),
        ("ext_ufile (UserFile missing/.)", ext_ufile.as_path()),
    ];

    #[cfg(target_os = "linux")]
    for (name, p) in all_exts {
        assert!(
            !is_dir_watched_by_inotify(p),
            "leaked kernel inotify watch on {name} before rescan()!"
        );
    }

    // Trigger live rescan() and verify ZERO watches leak afterward as well
    svc.rescan().await.expect("rescan");
    tokio::time::sleep(Duration::from_millis(100)).await;

    #[cfg(target_os = "linux")]
    for (name, p) in all_exts {
        assert!(
            !is_dir_watched_by_inotify(p),
            "leaked kernel inotify watch on {name} after rescan()!"
        );
    }

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(
        events.is_empty(),
        "trailing /. symlinks must emit zero SyncEvents: {events:?}"
    );

    svc.stop().await;
}

// =============================================================================
// Test 35 (Iter 8, Unix): Unreadable `0o111`/`0o311` Folder Direct Child Writes
// Never Resurrect Clusters Across All 4 Folder Kinds (C1-I7-BUG3)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter8_unreadable_folder_child_writes_never_resurrect_c1_i7_bug3() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("iter8-unreadable-child-no-resurrect");

    // 1. Regular UserFolder: chmod 0o111 -> direct edit c1.yaml -> NO resurrection;
    //    chmod 0o311 -> create new c2.yaml -> NO resurrection; chmod 0o755 -> both recover live!
    {
        let cfg_dir = dir.path().join("cfg-reg");
        let uf = dir.path().join("reg-uf");
        fs::create_dir_all(&uf).unwrap();
        let _perm = DirPermRestoreGuard {
            path: uf.clone(),
            mode: 0o755,
        };

        let c1 = uf.join("c1.yaml");
        fs::write(
            &c1,
            minimal_kubeconfig("https://10.83.1.1:6443", "reg-c1-v1", "      token: t\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(uf.to_string_lossy().into_owned())];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start reg uf");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "reg-c1-v1"))
        })
        .await;
        let cid1 = init
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == "reg-c1-v1" => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial reg-c1-v1");

        // chmod 0o111 -> live Remove -> settle
        fs::set_permissions(&uf, fs::Permissions::from_mode(0o111)).unwrap();
        let rm = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid1))
        })
        .await;
        assert!(
            rm.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid1)),
            "reg UserFolder chmod 0o111 must emit live Remove: {rm:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        // Direct write to existing c1.yaml under 0o111 -> MUST NOT resurrect!
        fs::write(
            &c1,
            minimal_kubeconfig("https://10.83.1.2:6443", "reg-c1-v2", "      token: t\n", ""),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(160)).await;
        let mut stray_111 = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray_111.push(ev);
        }
        assert!(
            stray_111.is_empty(),
            "direct child write inside 0o111 regular UserFolder must NOT resurrect: {stray_111:?}"
        );

        // chmod 0o311 -> create new c2.yaml -> MUST NOT resurrect!
        fs::set_permissions(&uf, fs::Permissions::from_mode(0o311)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        fs::write(
            uf.join("c2.yaml"),
            minimal_kubeconfig("https://10.83.1.3:6443", "reg-c2", "      token: t\n", ""),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(160)).await;
        let mut stray_311 = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray_311.push(ev);
        }
        assert!(
            stray_311.is_empty(),
            "new child creation inside 0o311 regular UserFolder must NOT resurrect: {stray_311:?}"
        );

        // chmod 0o755 -> both reg-c1-v2 and reg-c2 recover live!
        fs::set_permissions(&uf, fs::Permissions::from_mode(0o755)).unwrap();
        let rec = recv_events_until(&mut rx, 2000, |evs| {
            let has1 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "reg-c1-v2"));
            let has2 = evs
                .iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "reg-c2"));
            has1 && has2
        })
        .await;
        assert!(
            rec.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "reg-c1-v2"))
                && rec
                    .iter()
                    .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "reg-c2")),
            "chmod 0o755 regular UserFolder must recover both clusters live: {rec:?}"
        );
        svc.stop().await;
    }

    // 2. Symlinked UserFolder, DefaultKubeFolder, and InternalFolder under 0o111
    for kind in ["sym-uf", "sym-dk", "sym-int"] {
        let cfg_dir = dir.path().join(format!("cfg-{kind}"));
        let parent = dir.path().join(format!("parent-{kind}"));
        let real_dir = dir.path().join(format!("real-{kind}"));
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&real_dir).unwrap();
        let _perm = DirPermRestoreGuard {
            path: real_dir.clone(),
            mode: 0o755,
        };

        let fname = if kind == "sym-dk" { "config" } else { "c1.yaml" };
        let child_file = real_dir.join(fname);
        let ctx_v1 = format!("{kind}-v1");
        let ctx_v2 = format!("{kind}-v2");
        fs::write(
            &child_file,
            minimal_kubeconfig("https://10.83.2.1:6443", &ctx_v1, "      token: t\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.debounce_ms = 35;
        match kind {
            "sym-uf" => {
                let sym = parent.join("uf");
                symlink(&real_dir, &sym).unwrap();
                cfg.disable_default_kube_sync = true;
                cfg.sync_entries = vec![KubeconfigSyncEntry::new(
                    sym.to_string_lossy().into_owned(),
                )];
            }
            "sym-dk" => {
                let sym = parent.join(".kube");
                symlink(&real_dir, &sym).unwrap();
                cfg.disable_default_kube_sync = false;
                cfg.default_kube_dir_override = Some(sym);
            }
            "sym-int" => {
                symlink(&real_dir, cfg_dir.join("kubeconfigs")).unwrap();
                cfg.disable_default_kube_sync = true;
            }
            _ => {}
        }

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start sym folder sync");
        let init = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == ctx_v1))
        })
        .await;
        let cid = init
            .iter()
            .find_map(|e| match e {
                SyncEvent::Upsert(s) if s.context_name == ctx_v1 => Some(s.id.clone()),
                _ => None,
            })
            .expect("initial cluster");

        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o111)).unwrap();
        let rm = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid))
        })
        .await;
        assert!(
            rm.iter()
                .any(|e| matches!(e, SyncEvent::Remove(id) if *id == cid)),
            "[{kind}] chmod 0o111 must emit live Remove: {rm:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        // Direct write under 0o111 must NOT resurrect!
        fs::write(
            &child_file,
            minimal_kubeconfig("https://10.83.2.2:6443", &ctx_v2, "      token: t\n", ""),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(160)).await;
        let mut stray = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            stray.push(ev);
        }
        assert!(
            stray.is_empty(),
            "[{kind}] direct child write inside 0o111 folder must NOT resurrect: {stray:?}"
        );

        // chmod 0o755 -> live recovery with updated context (and is_internal preserved!)
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let rec = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == ctx_v2))
        })
        .await;
        let expect_internal = kind == "sym-int";
        assert!(
            rec.iter().any(|e| matches!(
                e,
                SyncEvent::Upsert(s) if s.context_name == ctx_v2 && s.is_internal == expect_internal
            )),
            "[{kind}] chmod 0o755 must recover live Upsert({ctx_v2}, is_internal={expect_internal}): {rec:?}"
        );
        svc.stop().await;
    }

    // 3. Explicit `UserFile` inside a `0o111` directory remains unaffected and updates live!
    {
        let cfg_dir = dir.path().join("cfg-ufile");
        let parent = dir.path().join("ufile-111-dir");
        fs::create_dir_all(&parent).unwrap();
        let _perm = DirPermRestoreGuard {
            path: parent.clone(),
            mode: 0o755,
        };
        let file = parent.join("direct.yaml");
        fs::write(
            &file,
            minimal_kubeconfig("https://10.83.3.1:6443", "uf-direct-v1", "      token: t\n", ""),
        )
        .unwrap();

        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;
        cfg.debounce_ms = 35;
        cfg.sync_entries = vec![KubeconfigSyncEntry::new(
            file.to_string_lossy().into_owned(),
        )];

        let (svc, mut rx) = KubeconfigSyncService::start(cfg).expect("start ufile sync");
        let _ = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-direct-v1"))
        })
        .await;

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o111)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while rx.try_recv().is_ok() {}

        fs::write(
            &file,
            minimal_kubeconfig("https://10.83.3.2:6443", "uf-direct-v2", "      token: t\n", ""),
        )
        .unwrap();
        let live = recv_events_until(&mut rx, 2000, |evs| {
            evs.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-direct-v2"))
        })
        .await;
        assert!(
            live.iter()
                .any(|e| matches!(e, SyncEvent::Upsert(s) if s.context_name == "uf-direct-v2")),
            "explicit UserFile inside 0o111 dir must remain readable and update live: {live:?}"
        );
        svc.stop().await;
    }
}

// =============================================================================
// Test 36 (Iter 8, Unix): GCP `auth-provider` `expiry`/`cmd-path` & Live HTTPS
// OIDC Refresh Parity Between `kube_client` and `http_request` (C2-I7-BUG1)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter8_gcp_cmd_path_expiry_and_live_https_oidc_refresh_parity_c2_i7_bug1() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestTempDir::new("iter8-gcp-oidc-parity");
    let seen_auth = Arc::new(parking_lot::Mutex::new(Vec::<Option<String>>::new()));
    let router = Router::new()
        .route(
            "/version",
            get(
                |State(seen): State<Arc<parking_lot::Mutex<Vec<Option<String>>>>>,
                 headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen.lock().push(auth);
                    Json(json!({
                        "major": "1",
                        "minor": "31",
                        "gitVersion": "v1.31.2",
                        "gitCommit": "abc",
                        "gitTreeState": "clean",
                        "buildDate": "2026-01-01T00:00:00Z",
                        "goVersion": "go1.23",
                        "compiler": "gc",
                        "platform": "linux/amd64"
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&seen_auth));
    let (server_url, _server_guard) = start_axum_server(router).await;

    let count_file = dir.path().join("gcloud-count.txt");
    let fake_gcloud = dir.path().join("fake-gcloud.py");
    fs::write(
        &fake_gcloud,
        format!(
            r#"#!/usr/bin/env python3
import json, pathlib, sys
cf = pathlib.Path({count_path:?})
n = int(cf.read_text().strip()) if cf.exists() else 0
cf.write_text(str(n + 1))
assert sys.argv[1:] == ["config", "config-helper", "--format=json"], f"unexpected args: {{sys.argv[1:]}}"
print(json.dumps({{
    "credential": {{
        "access_token": "fresh-gcp-cmd-token",
        "token_expiry": "2099-01-01T00:00:00Z"
    }}
}}))
"#,
            count_path = count_file.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_gcloud, fs::Permissions::from_mode(0o755)).unwrap();

    let kc_path = dir.path().join("kubeconfig.yaml");
    let opts = ClientBuildOptions {
        no_proxy_override: Some(String::new()),
        request_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    // Subtest A: GCP expired cached `access-token` + relative `./fake-gcloud.py` `cmd-path`
    {
        let _ = fs::remove_file(&count_file);
        let yaml = minimal_kubeconfig(
            &server_url,
            "gcp-expired",
            r#"      token: stale-sibling-token
      auth-provider:
        name: gcp
        config:
          access-token: stale-expired-gcp-token
          expiry: "2020-01-01T00:00:00Z"
          cmd-path: ./fake-gcloud.py
          cmd-args: config config-helper --format=json
          token-key: "{.credential.access_token}"
          expiry-key: "{.credential.token_expiry}"
"#,
            "",
        );
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .expect("build GCP expired-token cmd-path client");

        assert!(
            built.credential_expiration.is_some(),
            "GCP cmd-path with expiry-key must populate credential_expiration"
        );
        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built
            .http_request(reqwest::Method::GET, format!("{server_url}/version"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            &seen_auth.lock()[..],
            &[
                Some("Bearer fresh-gcp-cmd-token".to_owned()),
                Some("Bearer fresh-gcp-cmd-token".to_owned()),
            ],
            "GCP expired cached token + cmd-path must send fresh token on BOTH kube_client and http_request"
        );
        let calls: usize = fs::read_to_string(&count_file)
            .expect("count file")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            calls, 1,
            "cmd-path must be invoked exactly ONCE (no double-execution between resolve_auth_info and kube_client)"
        );
        seen_auth.lock().clear();
    }

    // Subtest B: GCP `cmd-path`-only (absent `access-token`, both with and without `expiry-key`)
    for (name, with_expiry_key) in [("gcp-cmd-only-exp", true), ("gcp-cmd-only-noexp", false)] {
        let _ = fs::remove_file(&count_file);
        let expiry_line = if with_expiry_key {
            "          expiry-key: \"{.credential.token_expiry}\"\n"
        } else {
            ""
        };
        let user_body = format!(
            "      auth-provider:\n        name: gcp\n        config:\n          cmd-path: {}\n          cmd-args: config config-helper --format=json\n          token-key: \"{{.credential.access_token}}\"\n{expiry_line}",
            fake_gcloud.display()
        );
        let yaml = minimal_kubeconfig(&server_url, name, &user_body, "");
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .expect("build GCP cmd-path-only client");

        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built
            .http_request(reqwest::Method::GET, format!("{server_url}/version"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            &seen_auth.lock()[..],
            &[
                Some("Bearer fresh-gcp-cmd-token".to_owned()),
                Some("Bearer fresh-gcp-cmd-token".to_owned()),
            ],
            "[{name}] GCP cmd-path-only must send identical Bearer token on BOTH kube_client and http_request"
        );
        let calls: usize = fs::read_to_string(&count_file)
            .expect("count file")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(calls, 1, "[{name}] cmd-path must execute exactly once");
        seen_auth.lock().clear();
    }

    // Subtest C: GCP fresh cached `access-token` + `cmd-path` MUST use cache without running `cmd-path`
    {
        let _ = fs::remove_file(&count_file);
        let user_body = format!(
            r#"      token: stale-sibling-token
      auth-provider:
        name: gcp
        config:
          id-token: ""
          access-token: cached-valid-gcp-token
          expiry: "2099-01-01T00:00:00Z"
          cmd-path: {}
          cmd-args: config config-helper --format=json
          token-key: "{{.credential.access_token}}"
          expiry-key: "{{.credential.token_expiry}}"
"#,
            fake_gcloud.display()
        );
        let yaml = minimal_kubeconfig(&server_url, "gcp-fresh-cache", &user_body, "");
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .expect("build GCP fresh cached client");

        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built
            .http_request(reqwest::Method::GET, format!("{server_url}/version"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            &seen_auth.lock()[..],
            &[
                Some("Bearer cached-valid-gcp-token".to_owned()),
                Some("Bearer cached-valid-gcp-token".to_owned()),
            ],
            "GCP fresh cached access-token must be sent on both clients"
        );
        assert!(
            !count_file.exists(),
            "cmd-path must NOT execute when cached GCP access-token is still fresh!"
        );
        seen_auth.lock().clear();
    }

    // Subtest D: Live HTTPS OIDC provider refresh (expired JWT -> `.well-known/openid-configuration` -> `/token`)
    {
        let (idp_ca_crt, _idp_ca_key, idp_srv_crt, idp_srv_key) =
            generate_ca_and_server_certs(dir.path(), "oidc-idp", "KubeHorizon-OIDC-Test-CA");

        let make_jwt = |sub: &str, exp: i64| -> String {
            let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
            let pay = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
            format!("{hdr}.{pay}.sig")
        };
        let expired_jwt = make_jwt("expired-user", 1_577_836_800); // 2020-01-01
        let refreshed_exp = jiff::Timestamp::now().as_second() + 3600;
        let refreshed_jwt = make_jwt("refreshed-user", refreshed_exp);

        let token_hits_file = dir.path().join("oidc-token-hits.txt");
        let oidc_script = r#"
import base64, http.server, json, pathlib, ssl, sys, urllib.parse

cert_file = sys.argv[1]
key_file = sys.argv[2]
fresh_jwt = sys.argv[3]
hits_file = pathlib.Path(sys.argv[4])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            port = self.server.server_address[1]
            body = json.dumps({
                "issuer": f"https://127.0.0.1:{port}",
                "token_endpoint": f"https://127.0.0.1:{port}/token"
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path != "/token":
            self.send_response(404)
            self.end_headers()
            return
        n = int(hits_file.read_text().strip()) if hits_file.exists() else 0
        hits_file.write_text(str(n + 1))
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        form = urllib.parse.parse_qs(raw)
        auth = self.headers.get("Authorization", "")
        expected_basic = "Basic " + base64.b64encode(b"my-oidc-client:my-oidc-secret").decode("ascii")
        if form.get("grant_type") != ["refresh_token"] or form.get("refresh_token") != ["initial-rt"]:
            self.send_response(400)
            self.end_headers()
            return
        if auth != expected_basic and (
            form.get("client_id") != ["my-oidc-client"] or form.get("client_secret") != ["my-oidc-secret"]
        ):
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({
            "id_token": fresh_jwt,
            "refresh_token": "rotated-rt-2"
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"PORT={httpd.server_address[1]}", flush=True)
httpd.serve_forever()
"#;

        let mut cmd = Command::new("python3");
        cmd.args([
            "-u",
            "-c",
            oidc_script,
            idp_srv_crt.to_str().unwrap(),
            idp_srv_key.to_str().unwrap(),
            &refreshed_jwt,
            token_hits_file.to_str().unwrap(),
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn local HTTPS OIDC server");
        let stdout = child.stdout.take().expect("oidc stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read oidc port");
        let oidc_port: u16 = line
            .trim()
            .strip_prefix("PORT=")
            .expect("PORT= header")
            .parse()
            .expect("parse oidc port");
        let _oidc_guard = ChildGuard { child };
        let issuer_url = format!("https://127.0.0.1:{oidc_port}");

        // Space- and newline-padded `idp-certificate-authority-data` exercises base64 normalization too!
        let idp_ca_b64 = BASE64_STANDARD.encode(fs::read(&idp_ca_crt).unwrap());
        let padded_idp_ca_b64 = format!("  {}  ", idp_ca_b64.replace('\n', " "));

        let user_body = format!(
            r#"      token: stale-sibling-token
      auth-provider:
        name: oidc
        config:
          id-token: {expired_jwt}
          idp-issuer-url: {issuer_url}
          client-id: my-oidc-client
          client-secret: my-oidc-secret
          refresh-token: initial-rt
          idp-certificate-authority-data: "{padded_idp_ca_b64}"
"#
        );
        let yaml = minimal_kubeconfig(&server_url, "oidc-live-refresh", &user_body, "");
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .expect("build live HTTPS OIDC refreshed client");

        assert_eq!(
            built.credential_expiration.map(|t| t.as_second()),
            Some(refreshed_exp),
            "credential_expiration must match refreshed OIDC JWT exp"
        );

        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built
            .http_request(reqwest::Method::GET, format!("{server_url}/version"))
            .send()
            .await
            .unwrap();

        let expected_hdr = Some(format!("Bearer {refreshed_jwt}"));
        assert_eq!(
            &seen_auth.lock()[..],
            &[expected_hdr.clone(), expected_hdr],
            "live HTTPS OIDC refresh MUST send identical refreshed JWT on BOTH kube_client and http_request!"
        );
        let hits: usize = fs::read_to_string(&token_hits_file)
            .expect("oidc token hits")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            hits, 1,
            "OIDC /token endpoint must be called exactly ONCE (safe for single-use rotating refresh tokens)"
        );
    }
}

// =============================================================================
// Test 37 (Iter 8): `write_temp_cli_kubeconfig` / `ClusterManager::connect`
// Full Normalization + Live Real `/usr/local/bin/kubectl` Verification (C2-I7-BUG2)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter8_temp_cli_kubeconfig_normalization_and_real_kubectl_c2_i7_bug2() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestTempDir::new("iter8-temp-cli-kubectl");
    let (ca_crt, ca_key, srv_crt, srv_key) =
        generate_ca_and_server_certs(dir.path(), "cli-norm", "KubeHorizon-CLI-Norm-CA");
    let (cli_crt, cli_key) = generate_client_cert(dir.path(), "cli-norm", &ca_crt, &ca_key);

    let ca_b64 = BASE64_STANDARD.encode(fs::read(&ca_crt).unwrap());
    let cli_crt_b64 = BASE64_STANDARD.encode(fs::read(&cli_crt).unwrap());
    let cli_key_b64 = BASE64_STANDARD.encode(fs::read(&cli_key).unwrap());

    // Helper: wrap base64 at 64 chars indented for YAML folded block `>` (introduces spaces!)
    let wrap_64 = |b64: &str| -> String {
        b64.as_bytes()
            .chunks(64)
            .map(|chunk| format!("        {}", std::str::from_utf8(chunk).unwrap()))
            .collect::<Vec<_>>()
            .join("\n")
    };

    // Spawn a Python HTTPS server that supports /version (plus optional mTLS) and logs
    // received Authorization + Impersonate-Group headers to a JSONL file.
    let spawn_recording_https = |require_mtls: bool, log_path: &Path| -> (String, ChildGuard) {
        let script = r#"
import http.server, json, pathlib, ssl, sys

cert_file = sys.argv[1]
key_file = sys.argv[2]
client_ca = sys.argv[3]
log_file = pathlib.Path(sys.argv[4])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        rec = {
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "impersonate_group": self.headers.get_all("Impersonate-Group") or [],
        }
        with log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        p = self.path.split("?")[0]
        if p == "/version":
            payload = {
                "major": "1",
                "minor": "31",
                "gitVersion": "v1.31.2+k3s1",
                "gitCommit": "abc",
                "gitTreeState": "clean",
                "buildDate": "2026-01-01T00:00:00Z",
                "goVersion": "go1.23",
                "compiler": "gc",
                "platform": "linux/amd64",
            }
        elif p == "/api":
            payload = {"kind": "APIVersions", "versions": ["v1"]}
        elif p == "/api/v1":
            payload = {
                "kind": "APIResourceList",
                "groupVersion": "v1",
                "resources": [
                    {"name": "pods", "singularName": "", "namespaced": True, "kind": "Pod", "verbs": ["list", "get"]},
                ],
            }
        elif p == "/apis":
            payload = {"kind": "APIGroupList", "apiVersion": "v1", "groups": []}
        elif p.startswith("/api/v1/namespaces"):
            payload = {
                "apiVersion": "v1",
                "kind": "NamespaceList",
                "items": [{"metadata": {"name": "default", "uid": "ns-default-uid"}}],
            }
        elif p.startswith("/api/v1/nodes"):
            payload = {"apiVersion": "v1", "kind": "NodeList", "items": []}
        else:
            payload = {}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8")) if raw else {}
        p = self.path.split("?")[0]
        if p.endswith("/selfsubjectaccessreviews"):
            payload = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectAccessReview",
                "spec": req.get("spec", {}),
                "status": {"allowed": True},
            }
        elif p.endswith("/selfsubjectrulesreviews"):
            payload = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectRulesReview",
                "spec": req.get("spec", {}),
                "status": {
                    "incomplete": False,
                    "resourceRules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}],
                    "nonResourceRules": [],
                },
            }
        else:
            payload = {}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
if client_ca:
    ctx.load_verify_locations(cafile=client_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"PORT={httpd.server_address[1]}", flush=True)
httpd.serve_forever()
"#;
        let mut cmd = Command::new("python3");
        cmd.args([
            "-u",
            "-c",
            script,
            srv_crt.to_str().unwrap(),
            srv_key.to_str().unwrap(),
            if require_mtls {
                ca_crt.to_str().unwrap()
            } else {
                ""
            },
            log_path.to_str().unwrap(),
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn recording https server");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read port");
        let port: u16 = line
            .trim()
            .strip_prefix("PORT=")
            .expect("PORT=")
            .parse()
            .expect("port");
        (format!("https://127.0.0.1:{port}"), ChildGuard { child })
    };

    let tls_log = dir.path().join("tls-reqs.jsonl");
    let mtls_log = dir.path().join("mtls-reqs.jsonl");
    let (tls_url, _tls_guard) = spawn_recording_https(false, &tls_log);
    let (mtls_url, _mtls_guard) = spawn_recording_https(true, &mtls_log);

    // Non-mTLS normalized kubeconfig cases (all previously failed real kubectl!)
    let tls_cases: Vec<(&str, String, String)> = vec![
        (
            "tls_sni_empty",
            format!("      certificate-authority-data: {ca_b64}\n      tls-server-name: \"\"\n"),
            "      token: \"  my-kubectl-tok  \"\n      as-groups:\n        - \"\"\n        - \"   \"\n".to_owned(),
        ),
        (
            "tls_sni_spaces",
            format!("      certificate-authority-data: {ca_b64}\n      tls-server-name: \"   \"\n"),
            "      token: ok-tok\n".to_owned(),
        ),
        (
            "tls_sni_tab_newline",
            format!("      certificate-authority-data: {ca_b64}\n      tls-server-name: \"\\t\\n \"\n"),
            "      token: ok-tok\n".to_owned(),
        ),
        (
            "tls_sni_padded_localhost",
            format!("      certificate-authority-data: {ca_b64}\n      tls-server-name: \"  localhost  \"\n"),
            "      token: ok-tok\n".to_owned(),
        ),
        (
            "ws_ca_data_file_fallback",
            format!(
                "      certificate-authority-data: \"   \"\n      certificate-authority: {}\n",
                ca_crt.display()
            ),
            "      token: ok-tok\n".to_owned(),
        ),
    ];

    // mTLS normalized kubeconfig cases (all previously failed real kubectl!)
    let mtls_cases: Vec<(&str, String, String)> = vec![
        (
            "mtls_space_padded_data",
            format!("      certificate-authority-data: \"  {ca_b64}  \"\n"),
            format!(
                "      client-certificate-data: \"  {cli_crt_b64}  \"\n      client-key-data: \"  {cli_key_b64}  \"\n"
            ),
        ),
        (
            "mtls_folded_block_data",
            format!("      certificate-authority-data: >\n{}\n", wrap_64(&ca_b64)),
            format!(
                "      client-certificate-data: >\n{}\n      client-key-data: >\n{}\n",
                wrap_64(&cli_crt_b64),
                wrap_64(&cli_key_b64),
            ),
        ),
        (
            "mtls_ws_data_file_fallback",
            format!("      certificate-authority-data: {ca_b64}\n"),
            format!(
                "      client-certificate-data: \"\"\n      client-key-data: \"   \"\n      client-certificate: {}\n      client-key: {}\n",
                cli_crt.display(),
                cli_key.display(),
            ),
        ),
    ];

    let temp_dir = dir.path().join("temp-cli");
    let kc_dir = dir.path().join("kcs");
    fs::create_dir_all(&kc_dir).unwrap();

    let manager = ClusterManager::new(ClusterManagerConfig {
        temp_dir: temp_dir.clone(),
        request_timeout: Duration::from_secs(5),
        health_poll_interval: Duration::from_secs(60),
        metadata_refresh_interval: Duration::from_secs(60),
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    });

    let all_cases = tls_cases
        .into_iter()
        .map(|(n, c, u)| (n, tls_url.as_str(), c, u))
        .chain(
            mtls_cases
                .into_iter()
                .map(|(n, c, u)| (n, mtls_url.as_str(), c, u)),
        );

    for (name, url, cluster_extra, user_body) in all_cases {
        let kc_path = kc_dir.join(format!("{name}.yaml"));
        let yaml = minimal_kubeconfig(url, name, &user_body, &cluster_extra);
        fs::write(&kc_path, &yaml).unwrap();

        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), name);
        let cid = model.id.clone();

        // Connect through ClusterManager so `write_temp_cli_kubeconfig` runs on the real connect path
        manager.register_cluster(model);
        let _updates = manager.connect(&cid).expect("start connect");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if manager
                .state(&cid)
                .is_some_and(|s| s.online && s.accessible && s.ready)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = manager.state(&cid).expect("cluster state");
        assert!(
            st.online && st.accessible && st.ready,
            "[{name}] ClusterManager::connect must reach online+accessible+ready: state={st:?}"
        );

        let temp_kc_path = manager
            .temp_kubeconfig_path(&cid)
            .expect("temp CLI kubeconfig path must be populated");
        assert!(
            temp_kc_path.exists(),
            "[{name}] temp CLI kubeconfig must exist at {}",
            temp_kc_path.display()
        );
        let mode = fs::metadata(&temp_kc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "[{name}] temp CLI kubeconfig must be 0o600");

        // Verify real `kubectl --kubeconfig <temp_path> version --output=json` succeeds!
        let output = Command::new("kubectl")
            .args([
                "--kubeconfig",
                temp_kc_path.to_str().unwrap(),
                "version",
                "--output=json",
            ])
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .output()
            .expect("spawn kubectl");
        assert!(
            output.status.success(),
            "[{name}] real kubectl failed on temp CLI kubeconfig!\nstdout={}\nstderr={}\nkubeconfig=\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(&temp_kc_path).unwrap_or_default(),
        );
        let ver_json: Value = serde_json::from_slice(&output.stdout)
            .expect("parse kubectl version --output=json stdout");
        assert_eq!(
            ver_json["serverVersion"]["gitVersion"], "v1.31.2+k3s1",
            "[{name}] kubectl must talk to local mock server and decode ServerVersion"
        );

        manager.disconnect(&cid).expect("disconnect");
    }

    // Verify padded token + empty as-groups case sent trimmed Bearer token and ZERO Impersonate-Group headers!
    let tls_log_text = fs::read_to_string(&tls_log).expect("read tls log");
    let saw_clean_kubectl_tok = tls_log_text.lines().any(|line| {
        serde_json::from_str::<Value>(line).ok().is_some_and(|v| {
            v["authorization"] == "Bearer my-kubectl-tok"
                && v["impersonate_group"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
        })
    });
    assert!(
        saw_clean_kubectl_tok,
        "kubectl must send trimmed 'Bearer my-kubectl-tok' with ZERO empty Impersonate-Group headers; log:\n{tls_log_text}"
    );
}

// =============================================================================
// Test 38 (Iter 9, Unix): GCP Short-Lived Expiry (`<= 60s`) + Omitted `cmd-args`
// Single-Exec Parity AND OIDC Trailing-Slash `kube_client` Subsequent Auto-Refresh
// (`R1-I8-BUG1`, `R1-I8-BUG2`, `C2-I8-BUG1`)
// =============================================================================

const ITER9_OIDC_AUTOREFRESH_ENV: &str = "KH_ITER9_OIDC_AUTOREFRESH_RUN";

#[cfg(unix)]
#[tokio::test]
async fn iter9_gcp_short_expiry_and_oidc_trailing_slash_autorefresh_c2_i8_bug1() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestTempDir::new("iter9-gcp-oidc-bug1");
    let seen_auth = Arc::new(parking_lot::Mutex::new(Vec::<Option<String>>::new()));
    let router = Router::new()
        .route(
            "/version",
            get(
                |State(seen): State<Arc<parking_lot::Mutex<Vec<Option<String>>>>>,
                 headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen.lock().push(auth);
                    Json(json!({
                        "major": "1",
                        "minor": "31",
                        "gitVersion": "v1.31.2",
                        "gitCommit": "abc",
                        "gitTreeState": "clean",
                        "buildDate": "2026-01-01T00:00:00Z",
                        "goVersion": "go1.23",
                        "compiler": "gc",
                        "platform": "linux/amd64"
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&seen_auth));
    let (server_url, _server_guard) = start_axum_server(router).await;

    // -------------------------------------------------------------------------
    // Subtest A: GCP `cmd-path` returning short-lived expiry (`now + 30s`) with
    // rotating token counter AND strict script rejecting any extra argv (both
    // omitted `cmd-args` and whitespace-only `cmd-args: "   "`).
    // -------------------------------------------------------------------------
    let count_file = dir.path().join("short-gcp-count.txt");
    let strict_gcloud = dir.path().join("strict-short-gcloud.py");
    fs::write(
        &strict_gcloud,
        format!(
            r#"#!/usr/bin/env python3
import datetime, json, pathlib, sys
if len(sys.argv) != 1:
    sys.stderr.write(f"unexpected extra args: {{sys.argv[1:]}}\n")
    sys.exit(2)
cf = pathlib.Path({count_path:?})
n = int(cf.read_text().strip()) if cf.exists() else 0
n += 1
cf.write_text(str(n))
exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
print(json.dumps({{
    "credential": {{
        "access_token": f"short-lived-gcp-{{n}}",
        "token_expiry": exp
    }}
}}))
"#,
            count_path = count_file.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&strict_gcloud, fs::Permissions::from_mode(0o755)).unwrap();

    let kc_path = dir.path().join("gcp-short.yaml");
    let opts = ClientBuildOptions {
        no_proxy_override: Some(String::new()),
        request_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    for (case_name, cmd_args_line) in [
        ("gcp-short-omitted-args", ""),
        ("gcp-short-ws-args", "          cmd-args: \"   \"\n"),
    ] {
        let _ = fs::remove_file(&count_file);
        seen_auth.lock().clear();

        let user_body = format!(
            "      auth-provider:\n        name: gcp\n        config:\n          cmd-path: {}\n{cmd_args_line}          token-key: \"{{.credential.access_token}}\"\n          expiry-key: \"{{.credential.token_expiry}}\"\n",
            strict_gcloud.display()
        );
        let yaml = minimal_kubeconfig(&server_url, case_name, &user_body, "");
        let split = split_kubeconfig(&kc_path, &yaml).unwrap();
        let built = build_cluster_clients(
            &kc_path,
            &split[0].kubeconfig,
            &ClusterPreferences::default(),
            &opts,
        )
        .await
        .unwrap_or_else(|e| panic!("[{case_name}] build_cluster_clients failed: {e}"));

        assert!(
            built.credential_expiration.is_some(),
            "[{case_name}] credential_expiration must still be populated for short-lived GCP expiry"
        );

        // Execute TWO kube_client calls + ONE http_request call: cmd-path MUST remain at count == 1
        // and every request must carry the exact same Bearer token.
        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built.kube_client.apiserver_version().await.unwrap();
        let _ = built
            .http_request(reqwest::Method::GET, format!("{server_url}/version"))
            .send()
            .await
            .unwrap();

        let calls: usize = fs::read_to_string(&count_file)
            .expect("read short gcp count")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            calls, 1,
            "[{case_name}] short-lived GCP cmd-path (<= 60s) must execute ONCE, not re-execute in kube_client"
        );
        let expected = Some("Bearer short-lived-gcp-1".to_owned());
        assert_eq!(
            &seen_auth.lock()[..],
            &[expected.clone(), expected.clone(), expected],
            "[{case_name}] kube_client and http_request must send the identical short-lived GCP token"
        );
    }

    // -------------------------------------------------------------------------
    // Subtest B: Live HTTPS OIDC with trailing-slash `idp-issuer-url`:
    // initial `build_cluster_clients` refreshes once -> short-lived JWT expires ->
    // `kube_client`'s OWN background auto-refresh hits single-slash
    // `/realms/k8s/.well-known/openid-configuration` (NOT `//`) and succeeds!
    // -------------------------------------------------------------------------
    seen_auth.lock().clear();
    let (idp_ca_crt, _idp_ca_key, idp_srv_crt, idp_srv_key) =
        generate_ca_and_server_certs(dir.path(), "oidc-slash", "KubeHorizon-OIDC-Slash-CA");

    let make_jwt = |sub: &str, exp: i64| -> String {
        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let pay = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
        format!("{hdr}.{pay}.sig")
    };
    let short_exp_1 = jiff::Timestamp::now().as_second() + 13;
    let short_jwt_1 = make_jwt("initial-refresh-user", short_exp_1);
    let long_exp_2 = jiff::Timestamp::now().as_second() + 3600;
    let long_jwt_2 = make_jwt("auto-refreshed-user", long_exp_2);

    let idp_log_file = dir.path().join("idp-requests.jsonl");
    let oidc_script = r#"
import base64, http.server, json, pathlib, ssl, sys, urllib.parse

cert_file = sys.argv[1]
key_file = sys.argv[2]
jwt_1 = sys.argv[3]
jwt_2 = sys.argv[4]
log_file = pathlib.Path(sys.argv[5])

class Handler(http.server.BaseHTTPRequestHandler):
    def _record(self, method):
        with log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"method": method, "path": self.path}) + "\n")

    def do_GET(self):
        self._record("GET")
        if self.path == "/realms/k8s/.well-known/openid-configuration":
            port = self.server.server_address[1]
            body = json.dumps({
                "issuer": f"https://127.0.0.1:{port}/realms/k8s/",
                "token_endpoint": f"https://127.0.0.1:{port}/realms/k8s/token"
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        self._record("POST")
        if self.path != "/realms/k8s/token":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        form = urllib.parse.parse_qs(raw)
        auth = self.headers.get("Authorization", "")
        expected_basic = "Basic " + base64.b64encode(b"slash-cid:slash-csec").decode("ascii")
        if form.get("grant_type") != ["refresh_token"]:
            self.send_response(400)
            self.end_headers()
            return
        if auth != expected_basic and (
            form.get("client_id") != ["slash-cid"] or form.get("client_secret") != ["slash-csec"]
        ):
            self.send_response(401)
            self.end_headers()
            return
        rt = (form.get("refresh_token") or [""])[0]
        if rt == "rt-initial":
            payload = {"id_token": jwt_1, "refresh_token": "rt-rotated-2"}
        elif rt == "rt-rotated-2":
            payload = {"id_token": jwt_2, "refresh_token": "rt-rotated-3"}
        else:
            self.send_response(400)
            self.end_headers()
            return
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"PORT={httpd.server_address[1]}", flush=True)
httpd.serve_forever()
"#;

    let mut idp_cmd = Command::new("python3");
    idp_cmd.args([
        "-u",
        "-c",
        oidc_script,
        idp_srv_crt.to_str().unwrap(),
        idp_srv_key.to_str().unwrap(),
        &short_jwt_1,
        &long_jwt_2,
        idp_log_file.to_str().unwrap(),
    ]);
    idp_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut idp_child = idp_cmd.spawn().expect("spawn OIDC trailing-slash server");
    let stdout = idp_child.stdout.take().expect("idp stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read idp port");
    let oidc_port: u16 = line
        .trim()
        .strip_prefix("PORT=")
        .expect("PORT=")
        .parse()
        .expect("parse oidc port");
    let _idp_guard = ChildGuard { child: idp_child };
    let trailing_slash_issuer = format!("https://127.0.0.1:{oidc_port}/realms/k8s/");

    // Run `kube_client` in an isolated child test binary with `SSL_CERT_FILE=<idp_ca_crt>`
    // so `kube-client 5.3.0`'s `hyper_rustls::with_native_roots()` trusts our local test CA
    // with ZERO `unsafe` and ZERO process-env races!
    let exe = std::env::current_exe().expect("locate current test binary");
    let mut child_cmd = Command::new(&exe);
    child_cmd
        .args([
            "--exact",
            "iter9_oidc_trailing_slash_autorefresh_child",
            "--nocapture",
        ])
        .env(ITER9_OIDC_AUTOREFRESH_ENV, "1")
        .env("SSL_CERT_FILE", &idp_ca_crt)
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("KH_ITER9_K8S_URL", &server_url)
        .env("KH_ITER9_ISSUER", &trailing_slash_issuer)
        .env("KH_ITER9_IDP_CA", &idp_ca_crt)
        .env("KH_ITER9_SHORT_EXP_1", short_exp_1.to_string());

    let out = tokio::task::spawn_blocking(move || child_cmd.output())
        .await
        .expect("join child output")
        .expect("run child test binary");
    let child_stdout = String::from_utf8_lossy(&out.stdout);
    let child_stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && child_stdout.contains("1 passed"),
        "OIDC trailing-slash auto-refresh child failed (status={}):\nstdout:\n{child_stdout}\nstderr:\n{child_stderr}",
        out.status
    );

    // Inspect IdP request log: ZERO double-slash paths (`//`), 2x discovery, 2x token!
    let idp_log = fs::read_to_string(&idp_log_file).expect("read idp log");
    let idp_recs: Vec<Value> = idp_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse idp log json"))
        .collect();
    assert!(
        idp_recs
            .iter()
            .all(|r| !r["path"].as_str().unwrap_or("").contains("//")),
        "OIDC IdP received a double-slash path! records={idp_recs:?}"
    );
    let discovery_hits = idp_recs
        .iter()
        .filter(|r| {
            r["method"] == "GET"
                && r["path"] == "/realms/k8s/.well-known/openid-configuration"
        })
        .count();
    let token_hits = idp_recs
        .iter()
        .filter(|r| r["method"] == "POST" && r["path"] == "/realms/k8s/token")
        .count();
    assert_eq!(
        discovery_hits, 2,
        "expected 2 clean single-slash discovery GETs (initial kh-kube + kube_client auto-refresh): {idp_recs:?}"
    );
    assert_eq!(
        token_hits, 2,
        "expected 2 /token POSTs (rt-initial -> rt-rotated-2): {idp_recs:?}"
    );

    // Verify wire Authorization headers across pre-expiry (both clients) and post-auto-refresh!
    let expected_1 = Some(format!("Bearer {short_jwt_1}"));
    let expected_2 = Some(format!("Bearer {long_jwt_2}"));
    assert_eq!(
        &seen_auth.lock()[..],
        &[expected_1.clone(), expected_1, expected_2],
        "expected [kube pre-expiry, http pre-expiry, kube post-autorefresh] Authorization headers"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn iter9_oidc_trailing_slash_autorefresh_child() {
    if std::env::var(ITER9_OIDC_AUTOREFRESH_ENV).is_err() {
        return;
    }

    let k8s_url = std::env::var("KH_ITER9_K8S_URL").expect("KH_ITER9_K8S_URL");
    let issuer = std::env::var("KH_ITER9_ISSUER").expect("KH_ITER9_ISSUER");
    let idp_ca = std::env::var("KH_ITER9_IDP_CA").expect("KH_ITER9_IDP_CA");
    let short_exp_1: i64 = std::env::var("KH_ITER9_SHORT_EXP_1")
        .expect("KH_ITER9_SHORT_EXP_1")
        .parse()
        .expect("parse short_exp_1");

    let dir = TestTempDir::new("iter9-oidc-child");
    let kc_path = dir.path().join("oidc-slash.yaml");

    let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let expired_pay = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"sub":"expired","exp":1577836800}"#);
    let expired_jwt = format!("{hdr}.{expired_pay}.sig");

    let user_body = format!(
        r#"      auth-provider:
        name: oidc
        config:
          id-token: {expired_jwt}
          idp-issuer-url: "{issuer}"
          client-id: slash-cid
          client-secret: slash-csec
          refresh-token: rt-initial
          idp-certificate-authority: "{idp_ca}"
"#
    );
    let yaml = minimal_kubeconfig(&k8s_url, "oidc-slash-ctx", &user_body, "");
    let split = split_kubeconfig(&kc_path, &yaml).unwrap();
    let built = build_cluster_clients(
        &kc_path,
        &split[0].kubeconfig,
        &ClusterPreferences::default(),
        &ClientBuildOptions {
            no_proxy_override: Some("*".to_owned()),
            request_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        },
    )
    .await
    .expect("initial OIDC refresh with trailing-slash issuer");

    // 1. Pre-expiry calls on both clients use `short_jwt_1` cleanly.
    let _ = built
        .kube_client
        .apiserver_version()
        .await
        .expect("kube_client pre-expiry /version");
    let _ = built
        .http_request(reqwest::Method::GET, format!("{k8s_url}/version"))
        .send()
        .await
        .expect("http_request pre-expiry /version");

    // 2. Wait until `Timestamp::now() + 10s >= short_exp_1` (triggers kube-client 5.3.0's
    //    `Oidc::token_valid() == false` -> `Refresher::token_endpoint()` background auto-refresh!).
    let target_ts = jiff::Timestamp::from_second(short_exp_1 - 10).expect("target ts")
        + jiff::SignedDuration::from_millis(250);
    while jiff::Timestamp::now() < target_ts {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 3. Subsequent `kube_client` request triggers background OIDC auto-refresh and MUST succeed!
    let _ = built
        .kube_client
        .apiserver_version()
        .await
        .expect("kube_client post-expiry background auto-refresh must succeed without 404 on //");
}

// =============================================================================
// Test 39 (Iter 9, Unix): `write_temp_cli_kubeconfig` Precedence, Dual CA/mTLS,
// & Orphan Password Stripping with Live `/usr/local/bin/kubectl` Header Parity
// (`C2-I8-BUG2` — All 8 Scenarios: 3B.2, 6.1, 3B.6, 3B.7, 3B.8, 6.2a, 6.2b, 6.2c)
// =============================================================================

#[cfg(unix)]
#[tokio::test]
async fn iter9_temp_cli_kubeconfig_precedence_and_real_kubectl_parity_c2_i8_bug2() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestTempDir::new("iter9-kubectl-precedence");
    let (ca_crt, ca_key, srv_crt, srv_key) =
        generate_ca_and_server_certs(dir.path(), "prec", "KubeHorizon-Prec-CA");
    let (cli_crt, cli_key) = generate_client_cert(dir.path(), "prec", &ca_crt, &ca_key);

    let ca_b64 = BASE64_STANDARD.encode(fs::read(&ca_crt).unwrap());
    let cli_crt_b64 = BASE64_STANDARD.encode(fs::read(&cli_crt).unwrap());
    let cli_key_b64 = BASE64_STANDARD.encode(fs::read(&cli_key).unwrap());

    // Exec helper script emitting `exec-wins-tok`
    let exec_helper = dir.path().join("exec-wins.py");
    fs::write(
        &exec_helper,
        r#"#!/usr/bin/env python3
import json
print(json.dumps({
    "apiVersion": "client.authentication.k8s.io/v1",
    "kind": "ExecCredential",
    "status": {"token": "exec-wins-tok"}
}))
"#,
    )
    .unwrap();
    fs::set_permissions(&exec_helper, fs::Permissions::from_mode(0o755)).unwrap();

    // Token file for `6.2c` (`token` must beat `tokenFile`)
    let tok_file = dir.path().join("token-file.txt");
    fs::write(&tok_file, "tokenfile-loser-tok\n").unwrap();

    let spawn_recording_server = |tls: bool, require_mtls: bool, log_path: &Path| -> (String, ChildGuard) {
        let script = r#"
import http.server, json, pathlib, ssl, sys

use_tls = sys.argv[1] == "1"
cert_file = sys.argv[2]
key_file = sys.argv[3]
client_ca = sys.argv[4]
log_file = pathlib.Path(sys.argv[5])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split("?")[0]
        rec = {
            "path": p,
            "authorization": self.headers.get("Authorization"),
        }
        with log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        if p == "/version":
            payload = {
                "major": "1",
                "minor": "31",
                "gitVersion": "v1.31.2+k3s1",
                "gitCommit": "abc",
                "gitTreeState": "clean",
                "buildDate": "2026-01-01T00:00:00Z",
                "goVersion": "go1.23",
                "compiler": "gc",
                "platform": "linux/amd64",
            }
        elif p == "/api":
            payload = {"kind": "APIVersions", "versions": ["v1"]}
        elif p == "/api/v1":
            payload = {
                "kind": "APIResourceList",
                "groupVersion": "v1",
                "resources": [
                    {"name": "pods", "singularName": "", "namespaced": True, "kind": "Pod", "verbs": ["list", "get"]},
                ],
            }
        elif p == "/apis":
            payload = {"kind": "APIGroupList", "apiVersion": "v1", "groups": []}
        elif p.startswith("/api/v1/namespaces"):
            payload = {
                "apiVersion": "v1",
                "kind": "NamespaceList",
                "items": [{"metadata": {"name": "default", "uid": "ns-default-uid"}}],
            }
        elif p.startswith("/api/v1/nodes"):
            payload = {"apiVersion": "v1", "kind": "NodeList", "items": []}
        else:
            payload = {}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8")) if raw else {}
        p = self.path.split("?")[0]
        if p.endswith("/selfsubjectaccessreviews"):
            payload = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectAccessReview",
                "spec": req.get("spec", {}),
                "status": {"allowed": True},
            }
        elif p.endswith("/selfsubjectrulesreviews"):
            payload = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectRulesReview",
                "spec": req.get("spec", {}),
                "status": {
                    "incomplete": False,
                    "resourceRules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}],
                    "nonResourceRules": [],
                },
            }
        else:
            payload = {}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
if use_tls:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if client_ca:
        ctx.load_verify_locations(cafile=client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"PORT={httpd.server_address[1]}", flush=True)
httpd.serve_forever()
"#;
        let mut cmd = Command::new("python3");
        cmd.args([
            "-u",
            "-c",
            script,
            if tls { "1" } else { "0" },
            srv_crt.to_str().unwrap(),
            srv_key.to_str().unwrap(),
            if require_mtls {
                ca_crt.to_str().unwrap()
            } else {
                ""
            },
            log_path.to_str().unwrap(),
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn recording mock k8s server");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read port");
        let port: u16 = line
            .trim()
            .strip_prefix("PORT=")
            .expect("PORT=")
            .parse()
            .expect("port");
        let scheme = if tls { "https" } else { "http" };
        (format!("{scheme}://127.0.0.1:{port}"), ChildGuard { child })
    };

    let http_log = dir.path().join("prec-http.jsonl");
    let tls_log = dir.path().join("prec-tls.jsonl");
    let mtls_log = dir.path().join("prec-mtls.jsonl");
    let (http_url, _http_guard) = spawn_recording_server(false, false, &http_log);
    let (tls_url, _tls_guard) = spawn_recording_server(true, false, &tls_log);
    let (mtls_url, _mtls_guard) = spawn_recording_server(true, true, &mtls_log);

    #[derive(Clone, Copy)]
    enum ServerKind {
        Http,
        Https,
        Mtls,
    }

    struct PrecedenceCase {
        name: &'static str,
        server: ServerKind,
        cluster_extra: String,
        user_body: String,
        expected_auth: Option<&'static str>,
        forbidden_on_disk: Option<&'static str>,
        /// Upstream `kubectl` (`client-go` `DirectClientConfig`) intentionally prompts
        /// `Please enter Username:` on ANY completely unauthenticated `https://` kubeconfig
        /// (`user: {}` with no cert/token/basic/exec/auth-provider). We still verify
        /// `ClusterManager::connect` reaches `ready = true` and the temp kubeconfig strips
        /// orphan `username`/`password` cleanly on disk, while testing live `kubectl` execution
        /// on both `http://` and `https://` + mTLS!
        run_kubectl: bool,
    }

    let cases = vec![
        // 3B.2 (HTTP anonymous): empty username + orphan password -> stripped, live kubectl OK!
        PrecedenceCase {
            name: "3b2_http_empty_username_orphan_password",
            server: ServerKind::Http,
            cluster_extra: String::new(),
            user_body: "      username: \"\"\n      password: OrphanSecret3B2Http\n".to_owned(),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret3B2Http"),
            run_kubectl: true,
        },
        // 3B.2 (HTTPS + mTLS): empty username + orphan password + mTLS -> stripped, live kubectl OK!
        PrecedenceCase {
            name: "3b2_mtls_empty_username_orphan_password",
            server: ServerKind::Mtls,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      client-certificate-data: {cli_crt_b64}\n      client-key-data: {cli_key_b64}\n      username: \"\"\n      password: OrphanSecret3B2Mtls\n"
            ),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret3B2Mtls"),
            run_kubectl: true,
        },
        // 3B.2 (HTTPS no-mTLS): verify connect ready + orphan password stripped to `user: {}` on disk
        PrecedenceCase {
            name: "3b2_https_no_mtls_orphan_password_stripped",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: "      username: \"\"\n      password: OrphanSecret3B2Https\n".to_owned(),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret3B2Https"),
            run_kubectl: false,
        },
        // 6.1 (HTTP anonymous): omitted username + orphan password -> stripped, live kubectl OK!
        PrecedenceCase {
            name: "6_1_http_omitted_username_orphan_password",
            server: ServerKind::Http,
            cluster_extra: String::new(),
            user_body: "      password: OrphanSecret61Http\n".to_owned(),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret61Http"),
            run_kubectl: true,
        },
        // 6.1 (HTTPS + mTLS): omitted username + orphan password + mTLS -> stripped, live kubectl OK!
        PrecedenceCase {
            name: "6_1_mtls_omitted_username_orphan_password",
            server: ServerKind::Mtls,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      client-certificate-data: {cli_crt_b64}\n      client-key-data: {cli_key_b64}\n      password: OrphanSecret61Mtls\n"
            ),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret61Mtls"),
            run_kubectl: true,
        },
        // 6.1 (HTTPS no-mTLS): verify connect ready + orphan password stripped to `user: {}` on disk
        PrecedenceCase {
            name: "6_1_https_no_mtls_orphan_password_stripped",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: "      password: OrphanSecret61Https\n".to_owned(),
            expected_auth: None,
            forbidden_on_disk: Some("OrphanSecret61Https"),
            run_kubectl: false,
        },
        // 3B.6: dual certificate-authority-data + certificate-authority
        PrecedenceCase {
            name: "3b6_dual_ca_data_and_file",
            server: ServerKind::Https,
            cluster_extra: format!(
                "      certificate-authority-data: {ca_b64}\n      certificate-authority: {}\n",
                ca_crt.display()
            ),
            user_body: "      token: dual-ca-tok\n".to_owned(),
            expected_auth: Some("Bearer dual-ca-tok"),
            forbidden_on_disk: None,
            run_kubectl: true,
        },
        // 3B.7: dual client-certificate-data/file + client-key-data/file (live mTLS!)
        PrecedenceCase {
            name: "3b7_dual_mtls_data_and_file",
            server: ServerKind::Mtls,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      client-certificate-data: {cli_crt_b64}\n      client-certificate: {}\n      client-key-data: {cli_key_b64}\n      client-key: {}\n      token: dual-mtls-tok\n",
                cli_crt.display(),
                cli_key.display()
            ),
            expected_auth: Some("Bearer dual-mtls-tok"),
            forbidden_on_disk: None,
            run_kubectl: true,
        },
        // 3B.8: token + basic auth
        PrecedenceCase {
            name: "3b8_token_plus_basic",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: "      token: tok-wins-over-basic\n      username: alice\n      password: ShadowedBasic3B8\n".to_owned(),
            expected_auth: Some("Bearer tok-wins-over-basic"),
            forbidden_on_disk: Some("ShadowedBasic3B8"),
            run_kubectl: true,
        },
        // 6.2a: exec (explicit interactiveMode: Never) + token
        PrecedenceCase {
            name: "6_2a_exec_plus_token",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        interactiveMode: Never\n        command: {}\n      token: stale-static-tok\n",
                exec_helper.display()
            ),
            expected_auth: Some("Bearer exec-wins-tok"),
            forbidden_on_disk: Some("stale-static-tok"),
            run_kubectl: true,
        },
        // 6.2b: exec + basic auth
        PrecedenceCase {
            name: "6_2b_exec_plus_basic",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      exec:\n        apiVersion: client.authentication.k8s.io/v1\n        command: {}\n      username: alice\n      password: ShadowedBasic62B\n",
                exec_helper.display()
            ),
            expected_auth: Some("Bearer exec-wins-tok"),
            forbidden_on_disk: Some("ShadowedBasic62B"),
            run_kubectl: true,
        },
        // 6.2c: inline token + tokenFile
        PrecedenceCase {
            name: "6_2c_token_plus_tokenfile",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      token: inline-wins-tok\n      tokenFile: {}\n",
                tok_file.display()
            ),
            expected_auth: Some("Bearer inline-wins-tok"),
            forbidden_on_disk: Some("token-file.txt"),
            run_kubectl: true,
        },
        // Bonus: tokenFile + basic auth (tokenFile must win and strip basic)
        PrecedenceCase {
            name: "bonus_tokenfile_plus_basic",
            server: ServerKind::Https,
            cluster_extra: format!("      certificate-authority-data: {ca_b64}\n"),
            user_body: format!(
                "      tokenFile: {}\n      username: alice\n      password: ShadowedBasicTf\n",
                tok_file.display()
            ),
            expected_auth: Some("Bearer tokenfile-loser-tok"),
            forbidden_on_disk: Some("ShadowedBasicTf"),
            run_kubectl: true,
        },
    ];

    let temp_dir = dir.path().join("temp-cli");
    let kc_dir = dir.path().join("kcs");
    fs::create_dir_all(&kc_dir).unwrap();

    let manager = ClusterManager::new(ClusterManagerConfig {
        temp_dir: temp_dir.clone(),
        request_timeout: Duration::from_secs(5),
        health_poll_interval: Duration::from_secs(60),
        metadata_refresh_interval: Duration::from_secs(60),
        no_proxy_override: Some("*".to_owned()),
        ..Default::default()
    });

    let last_version_auth = |log_path: &Path| -> Option<Option<String>> {
        let text = fs::read_to_string(log_path).ok()?;
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .rfind(|v| v["path"] == "/version")
            .map(|v| v["authorization"].as_str().map(str::to_owned))
    };

    for case in cases {
        let (url, log_path) = match case.server {
            ServerKind::Http => (http_url.as_str(), http_log.as_path()),
            ServerKind::Https => (tls_url.as_str(), tls_log.as_path()),
            ServerKind::Mtls => (mtls_url.as_str(), mtls_log.as_path()),
        };
        let _ = fs::remove_file(log_path);

        let kc_path = kc_dir.join(format!("{}.yaml", case.name));
        let yaml = minimal_kubeconfig(url, case.name, &case.user_body, &case.cluster_extra);
        fs::write(&kc_path, &yaml).unwrap();

        let model = ClusterModel::new(kc_path.to_string_lossy().into_owned(), case.name);
        let cid = model.id.clone();

        manager.register_cluster(model);
        let _updates = manager.connect(&cid).expect("start connect");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if manager
                .state(&cid)
                .is_some_and(|s| s.online && s.accessible && s.ready)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = manager.state(&cid).expect("cluster state");
        assert!(
            st.online && st.accessible && st.ready,
            "[{}] ClusterManager::connect must reach ready=true: state={st:?}",
            case.name
        );

        let kh_auth = last_version_auth(log_path).expect("kh-kube /version log entry");
        assert_eq!(
            kh_auth.as_deref(),
            case.expected_auth,
            "[{}] kh-kube Authorization header mismatch",
            case.name
        );

        let temp_kc_path = manager
            .temp_kubeconfig_path(&cid)
            .expect("temp kubeconfig path");
        let mode = fs::metadata(&temp_kc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "[{}] temp kubeconfig must be 0o600", case.name);

        let temp_yaml = fs::read_to_string(&temp_kc_path).expect("read temp kubeconfig");
        if let Some(forbidden) = case.forbidden_on_disk {
            assert!(
                !temp_yaml.contains(forbidden),
                "[{}] forbidden shadowed/orphan value '{forbidden}' leaked to temp kubeconfig:\n{temp_yaml}",
                case.name
            );
        }

        if case.run_kubectl {
            // Clear log before running real `/usr/local/bin/kubectl` so we capture kubectl's exact header!
            let _ = fs::remove_file(log_path);
            let kc_arg = temp_kc_path.to_string_lossy().into_owned();
            let output = tokio::task::spawn_blocking(move || {
                Command::new("kubectl")
                    .args(["--kubeconfig", &kc_arg, "version", "--output=json"])
                    .stdin(Stdio::null())
                    .env("NO_PROXY", "*")
                    .env("no_proxy", "*")
                    .output()
            })
            .await
            .expect("join kubectl")
            .expect("spawn kubectl");
            assert!(
                output.status.success(),
                "[{}] real kubectl FAILED on temp CLI kubeconfig!\nstdout={}\nstderr={}\nkubeconfig=\n{}",
                case.name,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
                temp_yaml,
            );
            let ver_json: Value = serde_json::from_slice(&output.stdout)
                .expect("parse kubectl version --output=json stdout");
            assert_eq!(
                ver_json["serverVersion"]["gitVersion"], "v1.31.2+k3s1",
                "[{}] kubectl must decode ServerVersion",
                case.name
            );

            let kubectl_auth = last_version_auth(log_path).expect("kubectl /version log entry");
            assert_eq!(
                kubectl_auth, kh_auth,
                "[{}] AUTH DIVERGENCE between kh-kube ({kh_auth:?}) and real kubectl ({kubectl_auth:?})!",
                case.name
            );
        } else {
            // Verify the temp CLI kubeconfig genuinely stripped `username` and `password` to empty `user: {}`.
            let reparsed = split_kubeconfig(&temp_kc_path, &temp_yaml).expect("reparse temp kc");
            let auth_val = serde_json::to_value(
                reparsed[0].kubeconfig.auth_infos[0]
                    .auth_info
                    .as_ref()
                    .expect("auth info"),
            )
            .unwrap();
            assert!(
                auth_val.get("username").is_none() && auth_val.get("password").is_none(),
                "[{}] temp kubeconfig must strip both username and orphan password: {auth_val}",
                case.name
            );
        }

        manager.disconnect(&cid).expect("disconnect");
    }
}



