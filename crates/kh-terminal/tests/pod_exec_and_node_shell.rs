//! Integration and unit tests for F18.1 NodeShell pod spec & lifecycle controller and
//! F18.2 Pod exec & attach command builders and live PTY spawning.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use kh_core::ClusterPreferences;
use kh_terminal::{
    BoxFuture, DEFAULT_NODE_SHELL_IMAGE, DEFAULT_NODE_SHELL_TIMEOUT, DEFAULT_SHELL_FALLBACK_COMMAND,
    KubectlNodeShellBackend, NODE_SHELL_NAMESPACE, NodeOs, NodeShellConfig, NodeShellPodBackend,
    NodeShellPodPhase, NodeShellPodSpec, NodeShellSession, PodAttachConfig, PodExecConfig,
    TempInitDir, TerminalError, TerminalEvent, TerminalSession, build_node_shell_exec_command,
    build_pod_attach_command, build_pod_attach_command_with_tty, build_pod_exec_command,
};
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::mpsc;

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).expect("write shim script");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

async fn collect_until_exit(
    rx: &mut mpsc::Receiver<TerminalEvent>,
    timeout: Duration,
) -> (String, Option<i32>) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut output = String::new();
    loop {
        let now = tokio::time::Instant::now();
        assert!(
            now < deadline,
            "timed out waiting for exit; output so far:\n{output}"
        );
        match tokio::time::timeout(deadline.saturating_duration_since(now), rx.recv()).await {
            Ok(Some(TerminalEvent::Output(bytes))) => {
                output.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Some(TerminalEvent::Exited { code, .. })) => return (output, code),
            Ok(Some(TerminalEvent::Error(err))) => panic!("unexpected PTY error: {err}"),
            Ok(None) => panic!("channel closed before Exited; output:\n{output}"),
            Err(_) => panic!("timed out waiting for exit; output:\n{output}"),
        }
    }
}

#[test]
fn pod_exec_and_attach_command_builders_and_injection_guards() {
    // Exec without container or shell override -> default bash/ash/sh fallback.
    let exec_default = build_pod_exec_command("default", "web-0", None, None).unwrap();
    assert_eq!(
        exec_default,
        vec![
            "exec",
            "-i",
            "-t",
            "-n",
            "default",
            "web-0",
            "--",
            "sh",
            "-c",
            DEFAULT_SHELL_FALLBACK_COMMAND,
        ]
    );

    // Exec with container and explicit shell override.
    let exec_custom =
        build_pod_exec_command("prod", "api-1", Some("sidecar"), Some("/bin/zsh")).unwrap();
    assert_eq!(
        exec_custom,
        vec![
            "exec",
            "-i",
            "-t",
            "-n",
            "prod",
            "-c",
            "sidecar",
            "api-1",
            "--",
            "/bin/zsh",
        ]
    );

    // Attach with and without container and tty flag.
    assert_eq!(
        build_pod_attach_command("default", "worker-1", None).unwrap(),
        vec!["attach", "-i", "-t", "-n", "default", "worker-1"]
    );
    assert_eq!(
        build_pod_attach_command("default", "worker-1", Some("main")).unwrap(),
        vec!["attach", "-i", "-t", "-n", "default", "-c", "main", "worker-1"]
    );
    assert_eq!(
        build_pod_attach_command_with_tty("default", "worker-1", None, false).unwrap(),
        vec!["attach", "-i", "-n", "default", "worker-1"]
    );

    // Strict flag/path/whitespace/control injection rejection.
    let bad_ids = [
        "",
        "-n",
        "--kubeconfig=/tmp/evil",
        "bad pod",
        "bad\npod",
        "bad\0pod",
        "bad\tpod",
        "../secret",
        "ns/pod",
        "ns\\pod",
        ".",
    ];
    for bad in bad_ids {
        assert!(
            matches!(
                build_pod_exec_command(bad, "pod-a", None, None),
                Err(TerminalError::InvalidArgument { field: "namespace", .. })
            ),
            "namespace `{bad:?}` should be rejected"
        );
        assert!(
            matches!(
                build_pod_exec_command("default", bad, None, None),
                Err(TerminalError::InvalidArgument { field: "pod", .. })
            ),
            "pod `{bad:?}` should be rejected"
        );
        assert!(
            matches!(
                build_pod_exec_command("default", "pod-a", Some(bad), None),
                Err(TerminalError::InvalidArgument { field: "container", .. })
            ),
            "container `{bad:?}` should be rejected"
        );
        assert!(
            matches!(
                build_pod_attach_command("default", bad, None),
                Err(TerminalError::InvalidArgument { field: "pod", .. })
            ),
            "attach pod `{bad:?}` should be rejected"
        );
    }

    // Shell override with control characters is rejected.
    assert!(matches!(
        build_pod_exec_command("default", "pod-a", None, Some("/bin/sh\nid")),
        Err(TerminalError::InvalidArgument {
            field: "shell_override",
            ..
        })
    ));
}

#[tokio::test]
async fn live_spawn_pod_exec_and_attach_pass_exact_argv_and_sanitized_env() {
    let temp = TempInitDir::new("pod-exec-shim").expect("temp dir");
    let shim = temp.path().join("fake-kubectl");
    write_executable_script(
        &shim,
        "#!/bin/sh\n\
         echo \"KUBECONFIG=$KUBECONFIG\"\n\
         echo \"EXTRA_COUNT=$(env | grep -ci '^kubeconfig')\"\n\
         printf 'ARGV:'\n\
         for a in \"$@\"; do printf '[%s]' \"$a\"; done\n\
         printf '\\n'\n\
         exit 0\n",
    );

    let hostile_env = BTreeMap::from([
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("KUBECONFIG".to_string(), "/host/leak".to_string()),
        ("KUBECONFIG_OLD".to_string(), "/host/leak2".to_string()),
    ]);

    // 1. spawn_pod_exec
    let mut exec_cfg = PodExecConfig::new(&shim, "apps", "web-0");
    exec_cfg.container = Some("nginx".to_string());
    exec_cfg.kubeconfig_path = Some(PathBuf::from("/tmp/cluster-exec-kc.yaml"));
    exec_cfg.base_env = Some(hostile_env.clone());

    let (session, mut rx) = TerminalSession::spawn_pod_exec(exec_cfg).expect("spawn pod exec");
    let (out, code) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(code, Some(0));
    assert!(out.contains("KUBECONFIG=/tmp/cluster-exec-kc.yaml"));
    assert!(out.contains("EXTRA_COUNT=1"));
    assert!(out.contains(
        "ARGV:[exec][-i][-t][-n][apps][-c][nginx][web-0][--][sh][-c][((clear && bash) || (clear && ash) || (clear && sh))]"
    ));
    session.close();

    // 2. spawn_pod_attach
    let mut attach_cfg = PodAttachConfig::new(&shim, "apps", "worker-1");
    attach_cfg.container = Some("runner".to_string());
    attach_cfg.kubeconfig_path = Some(PathBuf::from("/tmp/cluster-attach-kc.yaml"));
    attach_cfg.base_env = Some(hostile_env);

    let (attach_session, mut attach_rx) =
        TerminalSession::spawn_pod_attach(attach_cfg).expect("spawn pod attach");
    let (attach_out, attach_code) = collect_until_exit(&mut attach_rx, Duration::from_secs(5)).await;
    assert_eq!(attach_code, Some(0));
    assert!(attach_out.contains("KUBECONFIG=/tmp/cluster-attach-kc.yaml"));
    assert!(attach_out.contains("EXTRA_COUNT=1"));
    assert!(attach_out.contains("ARGV:[attach][-i][-t][-n][apps][-c][runner][worker-1]"));
    attach_session.close();
}

#[test]
fn node_shell_pod_spec_matches_exact_upstream_manifest_json() {
    assert_eq!(DEFAULT_NODE_SHELL_IMAGE, "docker.io/alpine:3.13");
    assert_eq!(NODE_SHELL_NAMESPACE, "kube-system");
    assert_eq!(DEFAULT_NODE_SHELL_TIMEOUT, Duration::from_secs(120));

    // Without imagePullSecret and with blank image -> defaults to docker.io/alpine:3.13 and omits imagePullSecrets.
    let spec = NodeShellPodSpec::new("worker-node-1.internal", Some("  "), None).unwrap();
    assert!(spec.pod_name().starts_with("node-shell-"));
    assert_eq!(spec.namespace(), "kube-system");

    let val = spec.to_json_value().unwrap();
    assert_eq!(val["apiVersion"], "v1");
    assert_eq!(val["kind"], "Pod");
    assert_eq!(val["metadata"]["namespace"], "kube-system");
    assert_eq!(val["spec"]["nodeName"], "worker-node-1.internal");
    assert_eq!(val["spec"]["restartPolicy"], "Never");
    assert_eq!(val["spec"]["terminationGracePeriodSeconds"], 0);
    assert_eq!(val["spec"]["hostPID"], true);
    assert_eq!(val["spec"]["hostIPC"], true);
    assert_eq!(val["spec"]["hostNetwork"], true);
    assert_eq!(val["spec"]["tolerations"], json!([{ "operator": "Exists" }]));
    assert_eq!(val["spec"]["priorityClassName"], "system-node-critical");
    assert_eq!(
        val["spec"]["containers"],
        json!([{
            "name": "shell",
            "image": "docker.io/alpine:3.13",
            "securityContext": { "privileged": true },
            "command": ["nsenter"],
            "args": ["-t", "1", "-m", "-u", "-i", "-n", "sleep", "14000"]
        }])
    );
    assert!(
        val["spec"].get("imagePullSecrets").is_none(),
        "imagePullSecrets must be omitted when None/blank"
    );

    // With custom image and imagePullSecret.
    let custom = NodeShellPodSpec::with_pod_name(
        "node-shell-fixed",
        "node-2",
        Some("registry.corp/alpine:3.20"),
        Some("regcred-secret"),
    )
    .unwrap();
    let custom_val = custom.to_json_value().unwrap();
    assert_eq!(
        custom_val["spec"]["containers"][0]["image"],
        "registry.corp/alpine:3.20"
    );
    assert_eq!(
        custom_val["spec"]["imagePullSecrets"],
        json!([{ "name": "regcred-secret" }])
    );

    // Rejects flag-injection node names and secrets.
    assert!(matches!(
        NodeShellPodSpec::new("--evil-node", None, None),
        Err(TerminalError::InvalidArgument {
            field: "node_name",
            ..
        })
    ));
    assert!(matches!(
        NodeShellPodSpec::new("node-1", None, Some("--evil-secret")),
        Err(TerminalError::InvalidArgument {
            field: "image_pull_secret",
            ..
        })
    ));
}

#[test]
fn node_os_detection_precedence_and_exec_commands() {
    // 1. kubernetes.io/os wins over beta label and status.
    let node_k8s_label = json!({
        "metadata": {
            "labels": {
                "kubernetes.io/os": "windows",
                "beta.kubernetes.io/os": "linux"
            }
        },
        "status": { "nodeInfo": { "operatingSystem": "linux" } }
    });
    assert_eq!(NodeOs::from_node_json(&node_k8s_label), NodeOs::Windows);

    // 2. beta.kubernetes.io/os wins over status.
    let node_beta = json!({
        "metadata": { "labels": { "beta.kubernetes.io/os": "Windows" } },
        "status": { "nodeInfo": { "operatingSystem": "linux" } }
    });
    assert_eq!(NodeOs::from_node_json(&node_beta), NodeOs::Windows);

    // 3. status.nodeInfo.operatingSystem fallback.
    let node_status = json!({
        "metadata": { "labels": {} },
        "status": { "nodeInfo": { "operatingSystem": "windows" } }
    });
    assert_eq!(NodeOs::from_node_json(&node_status), NodeOs::Windows);

    // 4. Unrecognized or missing defaults to Linux.
    let node_empty = json!({});
    assert_eq!(NodeOs::from_node_json(&node_empty), NodeOs::Linux);

    assert_eq!(
        build_node_shell_exec_command("node-shell-abc", NodeOs::Linux).unwrap(),
        vec![
            "exec",
            "-i",
            "-t",
            "-n",
            "kube-system",
            "node-shell-abc",
            "--",
            "sh",
            "-c",
            DEFAULT_SHELL_FALLBACK_COMMAND,
        ]
    );
    assert_eq!(
        build_node_shell_exec_command("node-shell-abc", NodeOs::Windows).unwrap(),
        vec![
            "exec",
            "-i",
            "-t",
            "-n",
            "kube-system",
            "node-shell-abc",
            "--",
            "powershell",
        ]
    );
}

struct MockNodeShellBackend {
    phases: Mutex<VecDeque<Result<NodeShellPodPhase, TerminalError>>>,
    node_os: Mutex<Result<NodeOs, String>>,
    created_specs: Mutex<Vec<NodeShellPodSpec>>,
    deleted_pods: Mutex<Vec<(String, String)>>,
    delete_count: AtomicUsize,
    use_blocking_drop_hook: bool,
}

impl MockNodeShellBackend {
    fn new(
        phases: Vec<Result<NodeShellPodPhase, TerminalError>>,
        node_os: Result<NodeOs, String>,
        use_blocking_drop_hook: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            phases: Mutex::new(phases.into()),
            node_os: Mutex::new(node_os),
            created_specs: Mutex::new(Vec::new()),
            deleted_pods: Mutex::new(Vec::new()),
            delete_count: AtomicUsize::new(0),
            use_blocking_drop_hook,
        })
    }

    fn delete_count(&self) -> usize {
        self.delete_count.load(Ordering::Acquire)
    }
}

impl NodeShellPodBackend for MockNodeShellBackend {
    fn create_pod<'a>(&'a self, spec: &'a NodeShellPodSpec) -> BoxFuture<'a, Result<(), TerminalError>> {
        self.created_specs.lock().push(spec.clone());
        Box::pin(async { Ok(()) })
    }

    fn get_pod_phase<'a>(
        &'a self,
        _namespace: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<NodeShellPodPhase, TerminalError>> {
        let next = self
            .phases
            .lock()
            .pop_front()
            .unwrap_or(Ok(NodeShellPodPhase::Pending));
        Box::pin(async move { next })
    }

    fn get_node_os<'a>(&'a self, _node_name: &'a str) -> BoxFuture<'a, Result<NodeOs, TerminalError>> {
        let res = match &*self.node_os.lock() {
            Ok(os) => Ok(*os),
            Err(msg) => Err(TerminalError::Backend(msg.clone())),
        };
        Box::pin(async move { res })
    }

    fn delete_pod<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), TerminalError>> {
        let ns = namespace.to_string();
        let pod = name.to_string();
        self.delete_count.fetch_add(1, Ordering::AcqRel);
        self.deleted_pods.lock().push((ns, pod));
        Box::pin(async { Ok(()) })
    }

    fn delete_pod_blocking(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<Result<(), TerminalError>> {
        if self.use_blocking_drop_hook {
            self.delete_count.fetch_add(1, Ordering::AcqRel);
            self.deleted_pods
                .lock()
                .push((namespace.to_string(), name.to_string()));
            Some(Ok(()))
        } else {
            None
        }
    }
}

#[tokio::test]
async fn node_shell_lifecycle_happy_path_windows_and_idempotent_close() {
    let temp = TempInitDir::new("ns-happy").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(
        &shim,
        "#!/bin/sh\n\
         printf 'NODE_EXEC_ARGV:'\n\
         for a in \"$@\"; do printf '[%s]' \"$a\"; done\n\
         printf '\\n'\n\
         exit 0\n",
    );

    // 1. Linux happy path: Pending -> Pending -> Running -> exec -> close (twice) + Drop => delete_pod == 1.
    let backend = MockNodeShellBackend::new(
        vec![
            Ok(NodeShellPodPhase::Pending),
            Ok(NodeShellPodPhase::Pending),
            Ok(NodeShellPodPhase::Running),
        ],
        Ok(NodeOs::Linux),
        true,
    );

    let cluster_prefs = ClusterPreferences {
        image_pull_secret: Some("private-reg".to_string()),
        ..ClusterPreferences::default()
    };
    let mut cfg = NodeShellConfig::from_cluster_preferences(
        "worker-linux-1",
        &shim,
        Some(PathBuf::from("/tmp/cluster-ns.yaml")),
        &cluster_prefs,
    );
    cfg.poll_interval = Duration::from_millis(10);
    cfg.timeout = Duration::from_secs(5);

    let (session, mut rx) =
        TerminalSession::spawn_node_shell_with_backend(cfg, backend.clone())
            .await
            .expect("node shell start");
    assert_eq!(session.node_os(), NodeOs::Linux);
    assert_eq!(session.namespace(), "kube-system");
    let pod_name = session.pod_name().to_string();

    let (out, code) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(code, Some(0));
    assert!(out.contains(&format!(
        "NODE_EXEC_ARGV:[exec][-i][-t][-n][kube-system][{pod_name}][--][sh][-c][{DEFAULT_SHELL_FALLBACK_COMMAND}]"
    )));

    // Calling close() twice plus Drop MUST invoke delete_pod EXACTLY ONCE.
    session.close().await.expect("first close");
    session.close().await.expect("second close idempotent");
    drop(session);
    assert_eq!(backend.delete_count(), 1);
    assert_eq!(
        backend.deleted_pods.lock().as_slice(),
        &[("kube-system".to_string(), pod_name)]
    );

    // 2. Windows node OS -> exact `powershell` argv.
    let win_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Ok(NodeOs::Windows),
        true,
    );
    let mut win_cfg = NodeShellConfig::new("worker-win-1", &shim);
    win_cfg.poll_interval = Duration::from_millis(10);
    let (win_session, mut win_rx) =
        NodeShellSession::start(win_cfg, win_backend.clone())
            .await
            .expect("windows node shell start");
    assert_eq!(win_session.node_os(), NodeOs::Windows);
    let win_pod = win_session.pod_name().to_string();
    let (win_out, win_code) = collect_until_exit(&mut win_rx, Duration::from_secs(5)).await;
    assert_eq!(win_code, Some(0));
    assert!(win_out.contains(&format!(
        "NODE_EXEC_ARGV:[exec][-i][-t][-n][kube-system][{win_pod}][--][powershell]"
    )));
    win_session.close().await.expect("close windows session");
    assert_eq!(win_backend.delete_count(), 1);
}

#[tokio::test]
async fn node_shell_failure_timeout_spawn_error_and_drop_all_cleanup_exactly_once() {
    let temp = TempInitDir::new("ns-errors").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\necho OK\nsleep 10\n");

    // 1. Failed phase -> aborts immediately with "Failed to be created: ..." & deletes pod ONCE.
    let failed_backend = MockNodeShellBackend::new(
        vec![
            Ok(NodeShellPodPhase::Pending),
            Ok(NodeShellPodPhase::Failed {
                message: Some("ImagePullBackOff".to_string()),
            }),
        ],
        Ok(NodeOs::Linux),
        true,
    );
    let mut cfg = NodeShellConfig::new("node-fail", &shim);
    cfg.poll_interval = Duration::from_millis(10);
    let err = NodeShellSession::start(cfg, failed_backend.clone())
        .await
        .expect_err("Failed pod must return error");
    assert_eq!(err.to_string(), "Failed to be created: ImagePullBackOff");
    assert_eq!(failed_backend.delete_count(), 1);

    // 2. Succeeded early phase -> aborts & deletes pod ONCE.
    let succeeded_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Succeeded)],
        Ok(NodeOs::Linux),
        true,
    );
    let mut cfg = NodeShellConfig::new("node-succ", &shim);
    cfg.poll_interval = Duration::from_millis(10);
    let err = NodeShellSession::start(cfg, succeeded_backend.clone())
        .await
        .expect_err("Succeeded pod must return error");
    assert!(matches!(err, TerminalError::NodeShellFailed(_)));
    assert_eq!(succeeded_backend.delete_count(), 1);

    // 3. Timeout (150ms) -> returns "Pod creation timed out" & deletes pod ONCE.
    let timeout_backend = MockNodeShellBackend::new(vec![], Ok(NodeOs::Linux), true);
    let mut cfg = NodeShellConfig::new("node-timeout", &shim);
    cfg.timeout = Duration::from_millis(150);
    cfg.poll_interval = Duration::from_millis(25);
    let err = NodeShellSession::start(cfg, timeout_backend.clone())
        .await
        .expect_err("timeout must return NodeShellTimeout");
    assert!(matches!(err, TerminalError::NodeShellTimeout));
    assert_eq!(err.to_string(), "Pod creation timed out");
    assert_eq!(timeout_backend.delete_count(), 1);

    // 4. get_node_os error after Running -> cleans up pod ONCE!
    let os_err_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Err("RBAC forbidden get node".to_string()),
        true,
    );
    let mut cfg = NodeShellConfig::new("node-os-err", &shim);
    cfg.poll_interval = Duration::from_millis(10);
    let err = NodeShellSession::start(cfg, os_err_backend.clone())
        .await
        .expect_err("get_node_os error must fail");
    assert!(matches!(err, TerminalError::Backend(_)));
    assert_eq!(os_err_backend.delete_count(), 1);

    // 5. PTY spawn failure after Running -> cleans up pod ONCE!
    let spawn_err_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Ok(NodeOs::Linux),
        true,
    );
    let mut cfg = NodeShellConfig::new("node-spawn-err", "/nonexistent/kubectl/binary");
    cfg.poll_interval = Duration::from_millis(10);
    let err = NodeShellSession::start(cfg, spawn_err_backend.clone())
        .await
        .expect_err("missing kubectl binary must fail PTY spawn");
    assert!(matches!(err, TerminalError::Pty(_)));
    assert_eq!(spawn_err_backend.delete_count(), 1);

    // 6. Drop WITHOUT close() using async-only backend (delete_pod_blocking -> None) deletes pod ONCE.
    let async_drop_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Ok(NodeOs::Linux),
        false,
    );
    let mut cfg = NodeShellConfig::new("node-async-drop", &shim);
    cfg.poll_interval = Duration::from_millis(10);
    let (session, _rx) = NodeShellSession::start(cfg, async_drop_backend.clone())
        .await
        .expect("start for drop test");
    drop(session);
    // Allow spawned Tokio cleanup task to run.
    for _ in 0..20 {
        if async_drop_backend.delete_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(async_drop_backend.delete_count(), 1);

    // 7. Drop WITHOUT close() inside Tokio dispatches non-blocking async cleanup (never stalling
    //    Tokio worker threads) and deletes pod ONCE even when backend also provides blocking hook.
    let sync_drop_backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Ok(NodeOs::Linux),
        true,
    );
    let mut cfg = NodeShellConfig::new("node-sync-drop", &shim);
    cfg.poll_interval = Duration::from_millis(10);
    let (session, _rx) = NodeShellSession::start(cfg, sync_drop_backend.clone())
        .await
        .expect("start for tokio drop test");
    drop(session);
    for _ in 0..20 {
        if sync_drop_backend.delete_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sync_drop_backend.delete_count(), 1);
}

#[tokio::test]
async fn kubectl_node_shell_backend_end_to_end_with_fake_kubectl_cli() {
    let temp = TempInitDir::new("ns-kubectl-e2e").expect("temp dir");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let fake_kubectl = temp.path().join("kubectl");

    let script = format!(
        "#!/bin/sh\n\
         STATE_DIR=\"{state_dir}\"\n\
         case \"$1\" in\n\
           create)\n\
             cat > \"$STATE_DIR/created_pod.json\"\n\
             echo \"pod/created\"\n\
             exit 0\n\
             ;;\n\
           get)\n\
             if [ \"$2\" = \"pod\" ]; then\n\
               echo '{{\"status\":{{\"phase\":\"Running\"}}}}'\n\
               exit 0\n\
             elif [ \"$2\" = \"node\" ]; then\n\
               echo '{{\"metadata\":{{\"labels\":{{\"kubernetes.io/os\":\"linux\"}}}}}}'\n\
               exit 0\n\
             fi\n\
             ;;\n\
           exec)\n\
             echo \"E2E_NODE_SHELL_EXEC_OK KC=$KUBECONFIG\"\n\
             exit 0\n\
             ;;\n\
           delete)\n\
             echo \"$*\" >> \"$STATE_DIR/deleted.log\"\n\
             exit 0\n\
             ;;\n\
         esac\n\
         exit 1\n",
        state_dir = state_dir.display()
    );
    write_executable_script(&fake_kubectl, &script);

    let mut cfg = NodeShellConfig::new("e2e-worker-1", &fake_kubectl);
    cfg.kubeconfig_path = Some(PathBuf::from("/tmp/e2e-cluster.kubeconfig"));
    cfg.poll_interval = Duration::from_millis(10);
    cfg.timeout = Duration::from_secs(5);

    let (session, mut rx) = TerminalSession::spawn_node_shell(cfg)
        .await
        .expect("e2e KubectlNodeShellBackend start");
    let pod_name = session.pod_name().to_string();
    let (out, code) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(code, Some(0));
    assert!(out.contains("E2E_NODE_SHELL_EXEC_OK KC=/tmp/e2e-cluster.kubeconfig"));

    // Verify created pod JSON piped via stdin to `kubectl create -f -`.
    let created_raw =
        fs::read_to_string(state_dir.join("created_pod.json")).expect("read created_pod.json");
    let created: serde_json::Value = serde_json::from_str(&created_raw).expect("valid pod json");
    assert_eq!(created["metadata"]["name"], pod_name);
    assert_eq!(created["metadata"]["namespace"], "kube-system");
    assert_eq!(created["spec"]["nodeName"], "e2e-worker-1");
    assert_eq!(created["spec"]["containers"][0]["securityContext"]["privileged"], true);

    // Close triggers real `kubectl delete pod <pod> -n kube-system --ignore-not-found --wait=false`.
    session.close().await.expect("close e2e node shell");
    let deleted_log = fs::read_to_string(state_dir.join("deleted.log")).expect("read deleted.log");
    let delete_lines: Vec<&str> = deleted_log.lines().collect();
    assert_eq!(delete_lines.len(), 1);
    assert!(delete_lines[0].contains(&format!(
        "delete pod {pod_name} -n kube-system --ignore-not-found --wait=false"
    )));
}

#[tokio::test]
async fn node_shell_start_cancellation_cleans_up_privileged_pod_once() {
    let temp = TempInitDir::new("ns-cancel").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\necho OK\nsleep 10\n");

    // Backend stays Pending forever so `start()` suspends in the readiness loop.
    let backend = MockNodeShellBackend::new(vec![], Ok(NodeOs::Linux), false);
    let backend_for_task = backend.clone();
    let mut cfg = NodeShellConfig::new("node-cancel", &shim);
    cfg.timeout = Duration::from_secs(60);
    cfg.poll_interval = Duration::from_millis(50);

    let handle = tokio::spawn(async move {
        let _ = NodeShellSession::start(cfg, backend_for_task).await;
    });

    // Wait until `create_pod` has run, then abort the startup task mid-poll.
    for _ in 0..50 {
        if !backend.created_specs.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(backend.created_specs.lock().len(), 1);

    handle.abort();
    let _ = handle.await;

    for _ in 0..50 {
        if backend.delete_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        backend.delete_count(),
        1,
        "cancelling NodeShellSession::start() after create_pod must delete the privileged pod once"
    );
}

#[tokio::test]
async fn node_shell_drop_outside_tokio_cleans_up_async_only_backend_once() {
    let temp = TempInitDir::new("ns-std-thread-drop").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\necho OK\nsleep 10\n");

    // Async-only backend (`delete_pod_blocking` returns `None`).
    let backend = MockNodeShellBackend::new(
        vec![Ok(NodeShellPodPhase::Running)],
        Ok(NodeOs::Linux),
        false,
    );
    let mut cfg = NodeShellConfig::new("node-non-tokio-drop", &shim);
    cfg.poll_interval = Duration::from_millis(10);

    let (session, _rx) = NodeShellSession::start(cfg, backend.clone())
        .await
        .expect("start async-only session");

    // Simulate GPUI main UI thread dropping `NodeShellSession` outside any Tokio context.
    std::thread::spawn(move || {
        assert!(tokio::runtime::Handle::try_current().is_err());
        drop(session);
    })
    .join()
    .expect("non-tokio drop thread join");

    for _ in 0..50 {
        if backend.delete_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        backend.delete_count(),
        1,
        "dropping NodeShellSession on a non-Tokio OS thread must clean up async-only backend via captured runtime handle"
    );
}

#[tokio::test]
async fn kubectl_node_shell_backend_delete_pod_blocking_enforces_timeout_and_reaps() {
    use std::time::Instant;

    let temp = TempInitDir::new("ns-blocking-timeout").expect("temp dir");
    let pid_file = temp.path().join("hang.pid");
    let hang_shim = temp.path().join("kubectl-hang");
    write_executable_script(
        &hang_shim,
        &format!("#!/bin/sh\necho $$ > \"{}\"\nexec sleep 30\n", pid_file.display()),
    );

    let backend = KubectlNodeShellBackend::new(&hang_shim, None)
        .with_command_timeout(Duration::from_millis(150));

    let started = Instant::now();
    let res = backend.delete_pod_blocking("kube-system", "node-shell-hang");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "delete_pod_blocking must enforce command_timeout, took {elapsed:?}"
    );
    match res {
        Some(Err(TerminalError::Backend(msg))) => {
            assert!(
                msg.contains("timed out"),
                "expected timeout message, got: {msg}"
            );
        }
        other => panic!("expected Some(Err(Backend(timed out))), got: {other:?}"),
    }

    #[cfg(target_os = "linux")]
    if let Ok(raw_pid) = fs::read_to_string(&pid_file)
        && let Ok(pid) = raw_pid.trim().parse::<u32>()
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let deadline = Instant::now() + Duration::from_millis(500);
        while proc_dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !proc_dir.exists(),
            "timed-out kubectl child pid {pid} must be killed and reaped"
        );
    }

    // Fast-failing `kubectl create -f -` that exits immediately without reading stdin should
    // surface stderr cleanly instead of failing with Io(BrokenPipe).
    let fail_shim = temp.path().join("kubectl-fast-fail");
    write_executable_script(
        &fail_shim,
        "#!/bin/sh\necho 'forbidden: cannot create pods in kube-system' >&2\nexit 1\n",
    );
    let fail_backend = KubectlNodeShellBackend::new(&fail_shim, None)
        .with_command_timeout(Duration::from_secs(2));
    let spec = NodeShellPodSpec::with_pod_name("node-shell-fail", "node-1", None, None).unwrap();
    let err = fail_backend
        .create_pod(&spec)
        .await
        .expect_err("fast-failing kubectl create should return Backend error");
    assert!(
        matches!(&err, TerminalError::Backend(msg) if msg.contains("forbidden: cannot create pods")),
        "expected kubectl stderr surfaced, got: {err:?}"
    );
}

#[test]
fn node_shell_pod_phase_empty_and_null_message_fall_back_to_reason() {
    let empty_msg = json!({"status": {"phase": "Failed", "message": "", "reason": "Evicted"}});
    assert_eq!(
        NodeShellPodPhase::from_pod_json(&empty_msg),
        NodeShellPodPhase::Failed {
            message: Some("Evicted".to_string()),
        }
    );

    let whitespace_msg =
        json!({"status": {"phase": "Failed", "message": "   \t ", "reason": "NodeLost"}});
    assert_eq!(
        NodeShellPodPhase::from_pod_json(&whitespace_msg),
        NodeShellPodPhase::Failed {
            message: Some("NodeLost".to_string()),
        }
    );

    let null_msg = json!({"status": {"phase": "Failed", "message": null, "reason": "OOMKilled"}});
    assert_eq!(
        NodeShellPodPhase::from_pod_json(&null_msg),
        NodeShellPodPhase::Failed {
            message: Some("OOMKilled".to_string()),
        }
    );

    let both_present = json!({
        "status": {
            "phase": "Failed",
            "message": "ImagePullBackOff",
            "reason": "ErrImagePull"
        }
    });
    assert_eq!(
        NodeShellPodPhase::from_pod_json(&both_present),
        NodeShellPodPhase::Failed {
            message: Some("ImagePullBackOff".to_string()),
        }
    );

    let both_empty = json!({"status": {"phase": "Failed", "message": "", "reason": "  "}});
    assert_eq!(
        NodeShellPodPhase::from_pod_json(&both_empty),
        NodeShellPodPhase::Failed { message: None }
    );
}

struct TrackingCleanupBackend {
    phases: Mutex<VecDeque<Result<NodeShellPodPhase, TerminalError>>>,
    created: AtomicUsize,
    async_started: AtomicUsize,
    async_completed: AtomicUsize,
    blocking_deletes: AtomicUsize,
    delete_delay: Duration,
    panic_on_blocking: bool,
}

impl TrackingCleanupBackend {
    fn running_with_blocking() -> Arc<Self> {
        Arc::new(Self {
            phases: Mutex::new(VecDeque::from([Ok(NodeShellPodPhase::Running)])),
            created: AtomicUsize::new(0),
            async_started: AtomicUsize::new(0),
            async_completed: AtomicUsize::new(0),
            blocking_deletes: AtomicUsize::new(0),
            delete_delay: Duration::ZERO,
            panic_on_blocking: false,
        })
    }

    fn pending_forever() -> Arc<Self> {
        Arc::new(Self {
            phases: Mutex::new(VecDeque::new()),
            created: AtomicUsize::new(0),
            async_started: AtomicUsize::new(0),
            async_completed: AtomicUsize::new(0),
            blocking_deletes: AtomicUsize::new(0),
            delete_delay: Duration::ZERO,
            panic_on_blocking: false,
        })
    }

    fn running_panicking_blocking() -> Arc<Self> {
        Arc::new(Self {
            phases: Mutex::new(VecDeque::from([Ok(NodeShellPodPhase::Running)])),
            created: AtomicUsize::new(0),
            async_started: AtomicUsize::new(0),
            async_completed: AtomicUsize::new(0),
            blocking_deletes: AtomicUsize::new(0),
            delete_delay: Duration::ZERO,
            panic_on_blocking: true,
        })
    }

    fn failed_with_slow_delete(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            phases: Mutex::new(VecDeque::from([Ok(NodeShellPodPhase::Failed {
                message: Some("OOMKilled".to_string()),
            })])),
            created: AtomicUsize::new(0),
            async_started: AtomicUsize::new(0),
            async_completed: AtomicUsize::new(0),
            blocking_deletes: AtomicUsize::new(0),
            delete_delay: delay,
            panic_on_blocking: false,
        })
    }

    fn created(&self) -> usize {
        self.created.load(Ordering::Acquire)
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.async_completed.load(Ordering::Acquire),
            self.blocking_deletes.load(Ordering::Acquire),
        )
    }

    fn async_progress(&self) -> (usize, usize) {
        (
            self.async_started.load(Ordering::Acquire),
            self.async_completed.load(Ordering::Acquire),
        )
    }
}

impl NodeShellPodBackend for TrackingCleanupBackend {
    fn create_pod<'a>(&'a self, _spec: &'a NodeShellPodSpec) -> BoxFuture<'a, Result<(), TerminalError>> {
        self.created.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }

    fn get_pod_phase<'a>(
        &'a self,
        _namespace: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<NodeShellPodPhase, TerminalError>> {
        let next = self
            .phases
            .lock()
            .pop_front()
            .unwrap_or(Ok(NodeShellPodPhase::Pending));
        Box::pin(async move { next })
    }

    fn get_node_os<'a>(&'a self, _node_name: &'a str) -> BoxFuture<'a, Result<NodeOs, TerminalError>> {
        Box::pin(async { Ok(NodeOs::Linux) })
    }

    fn delete_pod<'a>(
        &'a self,
        _namespace: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), TerminalError>> {
        let delay = self.delete_delay;
        Box::pin(async move {
            self.async_started.fetch_add(1, Ordering::AcqRel);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.async_completed.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    fn delete_pod_blocking(
        &self,
        _namespace: &str,
        _name: &str,
    ) -> Option<Result<(), TerminalError>> {
        assert!(
            !self.panic_on_blocking,
            "delete_pod_blocking must NOT be called when live Tokio runtime can drive async cleanup"
        );
        self.blocking_deletes.fetch_add(1, Ordering::AcqRel);
        Some(Ok(()))
    }
}

#[test]
fn node_shell_drop_after_runtime_shutdown_and_current_thread_runs_blocking_fallback() {
    use std::time::Instant;

    let temp = TempInitDir::new("ns-shutdown-fallback").expect("temp dir");
    let shim = temp.path().join("kubectl-exit");
    write_executable_script(&shim, "#!/bin/sh\nexit 0\n");

    // Sub-case 1 (`probe_03a`): Multi-threaded runtime + live KubectlNodeShellBackend ->
    // `shutdown_timeout` -> `drop(session)` runs `kubectl delete pod` exactly once.
    {
        let log_file = temp.path().join("mt_shutdown_delete.log");
        let fake_kubectl = temp.path().join("kubectl-mt-shutdown");
        write_executable_script(
            &fake_kubectl,
            &format!(
                "#!/bin/sh\n\
                 case \"$1\" in\n\
                   create) cat >/dev/null; echo pod/ok; exit 0 ;;\n\
                   get)\n\
                     if [ \"$2\" = \"pod\" ]; then echo '{{\"status\":{{\"phase\":\"Running\"}}}}'; exit 0; fi\n\
                     if [ \"$2\" = \"node\" ]; then echo '{{\"metadata\":{{\"labels\":{{\"kubernetes.io/os\":\"linux\"}}}}}}'; exit 0; fi\n\
                     ;;\n\
                   exec) exit 0 ;;\n\
                   delete) echo \"$*\" >> \"{}\"; exit 0 ;;\n\
                 esac\n\
                 exit 1\n",
                log_file.display()
            ),
        );

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build MT runtime");
        let mut cfg = NodeShellConfig::new("worker-mt-shutdown", &fake_kubectl);
        cfg.poll_interval = Duration::from_millis(10);
        let backend = Arc::new(
            KubectlNodeShellBackend::new(&fake_kubectl, None)
                .with_command_timeout(Duration::from_secs(2)),
        );
        let (session, _rx) = rt
            .block_on(NodeShellSession::start(cfg, backend))
            .expect("start MT kubectl session");
        let pod_name = session.pod_name().to_string();

        rt.shutdown_timeout(Duration::from_millis(100));
        drop(session);

        let log = fs::read_to_string(&log_file).expect("read mt_shutdown_delete.log");
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 1, "expected exactly 1 delete call, got: {lines:?}");
        assert!(lines[0].contains(&format!(
            "delete pod {pod_name} -n kube-system --ignore-not-found --wait=false"
        )));
    }

    // Sub-case 2 (`probe_03b`): MT runtime `drop(rt); drop(session);` -> (0 async, 1 blocking).
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build MT runtime");
        let backend = TrackingCleanupBackend::running_with_blocking();
        let cfg = NodeShellConfig::new("worker-mt-drop", &shim);
        let (session, _rx) = rt
            .block_on(NodeShellSession::start(cfg, backend.clone()))
            .expect("start MT mock session");
        drop(rt);
        drop(session);
        assert_eq!(backend.counts(), (0, 1));
    }

    // Sub-case 3 (`probe_03c`): `current_thread` `drop(rt); drop(session);` -> (0, 1).
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build CT runtime");
        let backend = TrackingCleanupBackend::running_with_blocking();
        let cfg = NodeShellConfig::new("worker-ct-rt-first", &shim);
        let (session, _rx) = rt
            .block_on(NodeShellSession::start(cfg, backend.clone()))
            .expect("start CT session");
        drop(rt);
        drop(session);
        assert_eq!(backend.counts(), (0, 1));
    }

    // Sub-case 4 (`probe_03d`): `current_thread` `drop(session)` outside `block_on` BEFORE `drop(rt)`
    // runs blocking cleanup immediately without waiting for `drop(rt)` -> (0, 1) immediately & after.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build CT runtime");
        let backend = TrackingCleanupBackend::running_with_blocking();
        let cfg = NodeShellConfig::new("worker-ct-session-first", &shim);
        let (session, _rx) = rt
            .block_on(NodeShellSession::start(cfg, backend.clone()))
            .expect("start CT session");
        drop(session);
        assert_eq!(
            backend.counts(),
            (0, 1),
            "CT drop outside block_on must clean up immediately before drop(rt)"
        );
        drop(rt);
        assert_eq!(backend.counts(), (0, 1));
    }

    // Sub-case 5: Queued unpolled CT cleanup task spawned inside `block_on`, then `drop(rt)`.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build CT runtime");
        let backend = TrackingCleanupBackend::running_with_blocking();
        let cfg = NodeShellConfig::new("worker-ct-unpolled", &shim);
        rt.block_on(async {
            let (session, _rx) = NodeShellSession::start(cfg, backend.clone())
                .await
                .expect("start CT session");
            drop(session);
            // Return from `block_on` immediately without yielding so spawned task stays unpolled.
        });
        drop(rt);
        assert_eq!(backend.counts(), (0, 1));
    }

    // Sub-case 6 (`probe_15`): Both task-owned `StartupCleanupGuard` drained inside `drop(rt)`
    // (where `Handle::try_current()` is `Ok`!) AND pinned `Box::pin(start(...))` dropped after `drop(rt)`.
    {
        let rt_task = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build CT runtime for task guard");
        let backend_task = TrackingCleanupBackend::pending_forever();
        let mut cfg_task = NodeShellConfig::new("worker-guard-task", &shim);
        cfg_task.timeout = Duration::from_secs(60);
        cfg_task.poll_interval = Duration::from_secs(5);
        let b_clone = backend_task.clone();
        rt_task.block_on(async {
            tokio::spawn(async move {
                let _ = NodeShellSession::start(cfg_task, b_clone).await;
            });
            while backend_task.created() == 0 {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        });
        drop(rt_task);
        assert_eq!(backend_task.counts(), (0, 1));

        let rt_pin = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build CT runtime for pinned guard");
        let backend_pin = TrackingCleanupBackend::pending_forever();
        let mut cfg_pin = NodeShellConfig::new("worker-guard-pin", &shim);
        cfg_pin.timeout = Duration::from_secs(60);
        cfg_pin.poll_interval = Duration::from_secs(5);
        let mut fut = Box::pin(NodeShellSession::start(cfg_pin, backend_pin.clone()));
        rt_pin.block_on(async {
            tokio::select! {
                _ = &mut fut => panic!("pending start future must not finish"),
                _ = async {
                    while backend_pin.created() == 0 {
                        tokio::task::yield_now().await;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                } => {}
            }
        });
        drop(rt_pin);
        drop(fut);
        assert_eq!(backend_pin.counts(), (0, 1));
    }

    // Sub-case 7: Non-blocking Drop inside live MT and CT Tokio runtimes with panicking `delete_pod_blocking`.
    for multi_thread in [true, false] {
        let rt = if multi_thread {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("build live MT runtime")
        } else {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build live CT runtime")
        };
        let backend = TrackingCleanupBackend::running_panicking_blocking();
        let cfg = NodeShellConfig::new("worker-live-nonblock", &shim);
        rt.block_on(async {
            let (session, _rx) = NodeShellSession::start(cfg, backend.clone())
                .await
                .expect("start live session");
            let wait_exit = Instant::now() + Duration::from_secs(2);
            while !session.terminal().has_exited() && Instant::now() < wait_exit {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let drop_start = Instant::now();
            drop(session);
            assert!(
                drop_start.elapsed() < Duration::from_millis(50),
                "drop inside live Tokio must be non-blocking, took {:?}",
                drop_start.elapsed()
            );
            for _ in 0..50 {
                if backend.counts() == (1, 0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(backend.counts(), (1, 0));
        });
    }
}

#[tokio::test]
async fn node_shell_mid_cleanup_cancellation_completes_detached_delete() {
    let temp = TempInitDir::new("ns-cancel-cleanup").expect("temp dir");

    // Sub-case 1 (`probe_16`): Live `KubectlNodeShellBackend` `close()` aborted mid-delete ->
    // detached `kubectl delete pod` still runs to completion (START == 1, FINISH == 1).
    {
        let start_log = temp.path().join("delete_start_1.log");
        let finish_log = temp.path().join("delete_finish_1.log");
        let fake_kubectl = temp.path().join("kubectl-slow-delete-1");
        write_executable_script(
            &fake_kubectl,
            &format!(
                "#!/bin/sh\n\
                 case \"$1\" in\n\
                   create) cat >/dev/null; echo pod/ok; exit 0 ;;\n\
                   get)\n\
                     if [ \"$2\" = \"pod\" ]; then echo '{{\"status\":{{\"phase\":\"Running\"}}}}'; exit 0; fi\n\
                     if [ \"$2\" = \"node\" ]; then echo '{{\"metadata\":{{\"labels\":{{\"kubernetes.io/os\":\"linux\"}}}}}}'; exit 0; fi\n\
                     ;;\n\
                   exec) exit 0 ;;\n\
                   delete)\n\
                     echo START >> \"{}\"\n\
                     sleep 0.25\n\
                     echo FINISH >> \"{}\"\n\
                     exit 0\n\
                     ;;\n\
                 esac\n\
                 exit 1\n",
                start_log.display(),
                finish_log.display()
            ),
        );

        let mut cfg = NodeShellConfig::new("worker-cancel-close", &fake_kubectl);
        cfg.poll_interval = Duration::from_millis(10);
        let backend = Arc::new(
            KubectlNodeShellBackend::new(&fake_kubectl, None)
                .with_command_timeout(Duration::from_secs(5)),
        );
        let (session, _rx) = NodeShellSession::start(cfg, backend)
            .await
            .expect("start slow-delete session");
        let session = Arc::new(session);
        let s2 = Arc::clone(&session);

        let close_task = tokio::spawn(async move {
            let _ = s2.close().await;
        });

        let wait_start = tokio::time::Instant::now() + Duration::from_secs(2);
        while !start_log.exists() {
            assert!(
                tokio::time::Instant::now() < wait_start,
                "timed out waiting for kubectl delete START"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Abort `close()` while `kubectl delete pod` is in-flight, then drop `session`.
        close_task.abort();
        let _ = close_task.await;
        drop(session);

        let wait_finish = tokio::time::Instant::now() + Duration::from_secs(2);
        while !finish_log.exists() {
            assert!(
                tokio::time::Instant::now() < wait_finish,
                "detached kubectl delete did not finish after close() cancellation"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let starts = fs::read_to_string(&start_log).unwrap().lines().count();
        let finishes = fs::read_to_string(&finish_log).unwrap().lines().count();
        assert_eq!(starts, 1);
        assert_eq!(finishes, 1);
    }

    // Sub-case 2 (`probe_06e`): Aborting `start()` during error-branch cleanup (`PodPhase::Failed`)
    // detaches cleanup so `delete_pod` completes once (`started == 1, completed == 1`).
    {
        let shim = temp.path().join("kubectl-unused");
        write_executable_script(&shim, "#!/bin/sh\nexit 0\n");

        let backend = TrackingCleanupBackend::failed_with_slow_delete(Duration::from_millis(200));
        let backend_task = backend.clone();
        let mut cfg = NodeShellConfig::new("worker-cancel-err-cleanup", &shim);
        cfg.poll_interval = Duration::from_millis(10);

        let start_task = tokio::spawn(async move {
            let _ = NodeShellSession::start(cfg, backend_task).await;
        });

        let wait_started = tokio::time::Instant::now() + Duration::from_secs(2);
        while backend.async_progress().0 == 0 {
            assert!(
                tokio::time::Instant::now() < wait_started,
                "timed out waiting for error-branch delete_pod to start"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        start_task.abort();
        let _ = start_task.await;

        let wait_done = tokio::time::Instant::now() + Duration::from_secs(2);
        while backend.async_progress().1 == 0 {
            assert!(
                tokio::time::Instant::now() < wait_done,
                "detached error-branch delete_pod did not finish"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(backend.async_progress(), (1, 1));
        assert_eq!(backend.counts(), (1, 0));
    }

    // Sub-case 3: Aborting first `close()` after START, then awaiting a second `session.close().await`
    // waits for the detached deletion to finish and returns Ok(()) with FINISH == 1 immediately.
    {
        let start_log = temp.path().join("delete_start_3.log");
        let finish_log = temp.path().join("delete_finish_3.log");
        let fake_kubectl = temp.path().join("kubectl-slow-delete-3");
        write_executable_script(
            &fake_kubectl,
            &format!(
                "#!/bin/sh\n\
                 case \"$1\" in\n\
                   create) cat >/dev/null; echo pod/ok; exit 0 ;;\n\
                   get)\n\
                     if [ \"$2\" = \"pod\" ]; then echo '{{\"status\":{{\"phase\":\"Running\"}}}}'; exit 0; fi\n\
                     if [ \"$2\" = \"node\" ]; then echo '{{\"metadata\":{{\"labels\":{{\"kubernetes.io/os\":\"linux\"}}}}}}'; exit 0; fi\n\
                     ;;\n\
                   exec) exit 0 ;;\n\
                   delete)\n\
                     echo START >> \"{}\"\n\
                     sleep 0.25\n\
                     echo FINISH >> \"{}\"\n\
                     exit 0\n\
                     ;;\n\
                 esac\n\
                 exit 1\n",
                start_log.display(),
                finish_log.display()
            ),
        );

        let mut cfg = NodeShellConfig::new("worker-cancel-then-close", &fake_kubectl);
        cfg.poll_interval = Duration::from_millis(10);
        let backend = Arc::new(
            KubectlNodeShellBackend::new(&fake_kubectl, None)
                .with_command_timeout(Duration::from_secs(5)),
        );
        let (session, _rx) = NodeShellSession::start(cfg, backend)
            .await
            .expect("start second-close session");
        let session = Arc::new(session);
        let s1 = Arc::clone(&session);

        let first_close = tokio::spawn(async move {
            let _ = s1.close().await;
        });

        let wait_start = tokio::time::Instant::now() + Duration::from_secs(2);
        while !start_log.exists() {
            assert!(
                tokio::time::Instant::now() < wait_start,
                "timed out waiting for first close START"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        first_close.abort();
        let _ = first_close.await;

        // Second close awaits detached completion and observes FINISH == 1 immediately upon return!
        session
            .close()
            .await
            .expect("second close must await detached completion cleanly");
        let starts = fs::read_to_string(&start_log).unwrap().lines().count();
        let finishes = fs::read_to_string(&finish_log)
            .expect("finish_log must exist immediately when second close() returns")
            .lines()
            .count();
        assert_eq!(starts, 1);
        assert_eq!(finishes, 1);
    }
}

#[tokio::test]
async fn node_shell_and_kubectl_backend_handle_duration_max_without_panicking() {
    let temp = TempInitDir::new("node-shell-duration-max").expect("temp dir");
    let args_log = temp.path().join("delete_args.log");
    let ok_shim = temp.path().join("kubectl-duration-max");
    write_executable_script(
        &ok_shim,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               create) cat >/dev/null; echo pod/ok; exit 0 ;;\n\
               get)\n\
                 if [ \"$2\" = \"pod\" ]; then echo '{{\"status\":{{\"phase\":\"Running\"}}}}'; exit 0; fi\n\
                 if [ \"$2\" = \"node\" ]; then echo '{{\"metadata\":{{\"labels\":{{\"kubernetes.io/os\":\"linux\"}}}}}}'; exit 0; fi\n\
                 ;;\n\
               exec) exit 0 ;;\n\
               delete)\n\
                 echo \"$*\" >> \"{}\"\n\
                 exit 0\n\
                 ;;\n\
             esac\n\
             exit 1\n",
            args_log.display()
        ),
    );

    let backend = KubectlNodeShellBackend::new(&ok_shim, None).with_command_timeout(Duration::MAX);

    // 1. `delete_pod_blocking` with `Duration::MAX` must not panic and must omit unparseable
    //    `--request-timeout` values.
    let blocking_res = backend.delete_pod_blocking("kube-system", "node-shell-max");
    assert!(
        matches!(blocking_res, Some(Ok(()))),
        "expected Some(Ok(())) from delete_pod_blocking(Duration::MAX), got {blocking_res:?}"
    );
    let logged_args = fs::read_to_string(&args_log).expect("read delete_args.log");
    assert!(
        !logged_args.contains("--request-timeout="),
        "Duration::MAX must omit --request-timeout instead of passing unparseable Go duration: {logged_args}"
    );

    // 2. Async `delete_pod` with `Duration::MAX` must complete cleanly without panicking.
    backend
        .delete_pod("kube-system", "node-shell-max")
        .await
        .expect("async delete_pod(Duration::MAX) must succeed");

    // 3. `NodeShellSession::start` with `config.timeout = Duration::MAX` must complete cleanly
    //    without panicking on `tokio::time::Instant::now() + config.timeout`.
    let mut cfg = NodeShellConfig::new("worker-duration-max", &ok_shim);
    cfg.timeout = Duration::MAX;
    cfg.poll_interval = Duration::from_millis(10);
    let (session, _rx) = NodeShellSession::start(cfg, Arc::new(backend))
        .await
        .expect("NodeShellSession::start with Duration::MAX must succeed");
    session
        .close()
        .await
        .expect("close after Duration::MAX start must succeed");
}

struct SyncPollingBackend {
    ready: Arc<AtomicBool>,
    created: AtomicUsize,
    polls: AtomicUsize,
    deletes: AtomicUsize,
}

impl SyncPollingBackend {
    fn new(ready: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            ready,
            created: AtomicUsize::new(0),
            polls: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        })
    }

    fn created(&self) -> usize {
        self.created.load(Ordering::Acquire)
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::Acquire)
    }

    fn deletes(&self) -> usize {
        self.deletes.load(Ordering::Acquire)
    }
}

impl NodeShellPodBackend for SyncPollingBackend {
    fn create_pod<'a>(&'a self, _spec: &'a NodeShellPodSpec) -> BoxFuture<'a, Result<(), TerminalError>> {
        self.created.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }

    fn get_pod_phase<'a>(
        &'a self,
        _namespace: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<NodeShellPodPhase, TerminalError>> {
        self.polls.fetch_add(1, Ordering::AcqRel);
        let phase = if self.ready.load(Ordering::Acquire) {
            NodeShellPodPhase::Running
        } else {
            NodeShellPodPhase::Pending
        };
        Box::pin(async move { Ok(phase) })
    }

    fn get_node_os<'a>(&'a self, _node_name: &'a str) -> BoxFuture<'a, Result<NodeOs, TerminalError>> {
        Box::pin(async { Ok(NodeOs::Linux) })
    }

    fn delete_pod<'a>(
        &'a self,
        _namespace: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), TerminalError>> {
        Box::pin(async move {
            self.deletes.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    fn delete_pod_blocking(
        &self,
        _namespace: &str,
        _name: &str,
    ) -> Option<Result<(), TerminalError>> {
        self.deletes.fetch_add(1, Ordering::AcqRel);
        Some(Ok(()))
    }
}

#[tokio::test]
async fn node_shell_zero_poll_interval_cancels_promptly_under_finite_timeout() {
    use std::time::Instant;

    let temp = TempInitDir::new("ns-zero-poll-finite").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\nexit 0\n");

    let ready = Arc::new(AtomicBool::new(false));
    let backend = SyncPollingBackend::new(ready);

    let mut cfg = NodeShellConfig::new("node-zero-poll-finite", &shim);
    cfg.timeout = Duration::from_secs(2);
    cfg.poll_interval = Duration::ZERO;

    let started = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_millis(50),
        NodeShellSession::start(cfg, backend.clone()),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(
        res.is_err(),
        "outer 50ms timeout must cancel start() cleanly, got: {res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "50ms cancellation must not be starved by 2s config.timeout, took {elapsed:?} ({} polls)",
        backend.polls()
    );
    assert_eq!(backend.created(), 1);
    assert!(backend.polls() > 0, "expected at least one pod phase poll");

    for _ in 0..50 {
        if backend.deletes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        backend.deletes(),
        1,
        "cancelled finite-timeout start() must trigger pod cleanup exactly once"
    );
}

#[tokio::test]
async fn node_shell_zero_poll_interval_cancels_promptly_under_duration_max() {
    use std::time::Instant;

    let temp = TempInitDir::new("ns-zero-poll-max").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\nexit 0\n");

    let ready = Arc::new(AtomicBool::new(false));
    let backend = SyncPollingBackend::new(ready);

    let mut cfg = NodeShellConfig::new("node-zero-poll-max", &shim);
    cfg.timeout = Duration::MAX;
    cfg.poll_interval = Duration::ZERO;

    let started = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_millis(50),
        NodeShellSession::start(cfg, backend.clone()),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(
        res.is_err(),
        "outer 50ms timeout must cancel start() under Duration::MAX, got: {res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "Duration::MAX + poll_interval=0 must cancel promptly without hanging, took {elapsed:?} ({} polls)",
        backend.polls()
    );
    assert_eq!(backend.created(), 1);
    assert!(backend.polls() > 0, "expected at least one pod phase poll");

    for _ in 0..50 {
        if backend.deletes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        backend.deletes(),
        1,
        "cancelled Duration::MAX start() must trigger pod cleanup exactly once"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn node_shell_zero_poll_interval_yields_to_sibling_watcher_on_current_thread() {
    let temp = TempInitDir::new("ns-zero-poll-watcher").expect("temp dir");
    let shim = temp.path().join("kubectl-shim");
    write_executable_script(&shim, "#!/bin/sh\necho WATCHER_READY\nexit 0\n");

    let ready = Arc::new(AtomicBool::new(false));
    let backend = SyncPollingBackend::new(Arc::clone(&ready));

    let ready_for_watcher = Arc::clone(&ready);
    let watcher = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        ready_for_watcher.store(true, Ordering::Release);
    });

    let mut cfg = NodeShellConfig::new("node-zero-poll-watcher", &shim);
    cfg.timeout = Duration::from_millis(500);
    cfg.poll_interval = Duration::ZERO;

    let (session, mut rx) = NodeShellSession::start(cfg, backend.clone())
        .await
        .expect("start() with poll_interval=0 must yield to sibling watcher and reach Running");
    watcher.await.expect("sibling watcher task must finish cleanly");
    assert!(
        ready.load(Ordering::Acquire),
        "sibling watcher must have flipped pod phase to Running"
    );
    assert!(
        backend.polls() >= 2,
        "expected Pending polls followed by Running poll, got {}",
        backend.polls()
    );

    let (out, code) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(code, Some(0));
    assert!(out.contains("WATCHER_READY"));

    session
        .close()
        .await
        .expect("close after zero-poll watcher start must succeed");
    assert_eq!(
        backend.deletes(),
        1,
        "close() must clean up pod exactly once"
    );
}
