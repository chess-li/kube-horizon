//! Privileged `node-shell-<uuid>` Pod manifest builder, readiness controller, and guaranteed
//! idempotent cleanup lifecycle (Feature F18.1).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kh_core::ClusterPreferences;
pub use kh_core::DEFAULT_NODE_SHELL_IMAGE;
use kh_core::theme::AnsiPalette;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::env::{TerminalEnvConfig, build_terminal_env};
use crate::error::{TerminalError, validate_k8s_identifier};
use crate::grid::{DEFAULT_SCROLLBACK_LEN, TerminalGridSnapshot};
use crate::pod_exec::DEFAULT_SHELL_FALLBACK_COMMAND;
use crate::session::{
    DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS, TerminalEvent, TerminalSession,
    TerminalSpawnConfig,
};

/// Namespace where NodeShell pods are created (`kube-system`).
pub const NODE_SHELL_NAMESPACE: &str = "kube-system";

/// Name of the privileged container inside a NodeShell pod (`shell`).
pub const NODE_SHELL_CONTAINER_NAME: &str = "shell";

/// Priority class applied to NodeShell pods (`system-node-critical`).
pub const NODE_SHELL_PRIORITY_CLASS: &str = "system-node-critical";

/// Default timeout waiting for the NodeShell pod to enter `Running` phase (`120` seconds).
pub const DEFAULT_NODE_SHELL_TIMEOUT: Duration = Duration::from_secs(120);

/// Default polling interval while waiting for the NodeShell pod to reach `Running` phase.
pub const DEFAULT_NODE_SHELL_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Default timeout for individual `kubectl` control-plane commands in [`KubectlNodeShellBackend`].
pub const DEFAULT_BACKEND_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Boxed `Send` future alias used by the object-safe [`NodeShellPodBackend`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Operating system of the target Kubernetes Node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeOs {
    /// Linux node (`sh -c "((clear && bash) || (clear && ash) || (clear && sh))"`).
    #[default]
    Linux,
    /// Windows node (`powershell`).
    Windows,
}

impl NodeOs {
    /// Parses a node OS label/field leniently, warning and defaulting to [`Self::Linux`] on
    /// unrecognized values (matching upstream `node-shell-session.ts`).
    #[must_use]
    pub fn from_str_lenient(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows" => Self::Windows,
            "linux" | "" => Self::Linux,
            other => {
                tracing::warn!(node_os = %other, "unrecognized node OS; falling back to Linux");
                Self::Linux
            }
        }
    }

    /// Detects node OS from a Kubernetes `Node` JSON object following upstream precedence:
    /// 1. `metadata.labels["kubernetes.io/os"]`
    /// 2. `metadata.labels["beta.kubernetes.io/os"]`
    /// 3. `status.nodeInfo.operatingSystem`
    /// 4. Fallback: [`Self::Linux`]
    #[must_use]
    pub fn from_node_json(node: &Value) -> Self {
        let labels = node.get("metadata").and_then(|m| m.get("labels"));
        if let Some(os) = labels
            .and_then(|l| l.get("kubernetes.io/os"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Self::from_str_lenient(os);
        }
        if let Some(os) = labels
            .and_then(|l| l.get("beta.kubernetes.io/os"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Self::from_str_lenient(os);
        }
        if let Some(os) = node
            .get("status")
            .and_then(|s| s.get("nodeInfo"))
            .and_then(|info| info.get("operatingSystem"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Self::from_str_lenient(os);
        }
        Self::Linux
    }
}

/// Lifecycle phase of a `node-shell-<uuid>` Pod observed during startup readiness polling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeShellPodPhase {
    /// Pod accepted by Kubernetes and still scheduling / pulling image / starting container.
    Pending,
    /// Pod container is running and ready for `kubectl exec`.
    Running,
    /// Pod terminated with `Succeeded` (unexpected early exit of `sleep 14000`).
    Succeeded,
    /// Pod entered `Failed` phase with an optional Kubernetes status message.
    Failed {
        /// Optional failure reason/message from `status.message` or `status.reason`.
        message: Option<String>,
    },
    /// Pod phase was absent or unrecognized.
    Unknown,
}

impl NodeShellPodPhase {
    /// Parses a Kubernetes `Pod` JSON object into [`NodeShellPodPhase`].
    #[must_use]
    pub fn from_pod_json(pod: &Value) -> Self {
        let status = pod.get("status");
        let phase = status
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        match phase {
            "Pending" => Self::Pending,
            "Running" => Self::Running,
            "Succeeded" => Self::Succeeded,
            "Failed" => {
                let non_empty = |key: &str| {
                    status
                        .and_then(|s| s.get(key))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                };
                let message = non_empty("message").or_else(|| non_empty("reason"));
                Self::Failed { message }
            }
            _ => Self::Unknown,
        }
    }
}

/// Pod metadata section of [`NodeShellPodSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellPodMetadata {
    /// Pod name (`node-shell-<uuid>`).
    pub name: String,
    /// Pod namespace (`kube-system`).
    pub namespace: String,
}

/// Toleration entry (`{ "operator": "Exists" }`) matching every node taint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellToleration {
    /// Toleration operator (`"Exists"`).
    pub operator: String,
}

/// Container security context (`{ "privileged": true }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellSecurityContext {
    /// Privileged execution flag (`true`).
    pub privileged: bool,
}

/// Privileged container definition inside [`NodeShellPodSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellContainerSpec {
    /// Container name (`"shell"`).
    pub name: String,
    /// Container image (defaults to `"docker.io/alpine:3.13"`).
    pub image: String,
    /// Security context (`privileged: true`).
    #[serde(rename = "securityContext")]
    pub security_context: NodeShellSecurityContext,
    /// Entrypoint command (`["nsenter"]`).
    pub command: Vec<String>,
    /// Entrypoint arguments (`["-t", "1", "-m", "-u", "-i", "-n", "sleep", "14000"]`).
    pub args: Vec<String>,
}

/// Image pull secret reference (`{ "name": "<secret>" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellImagePullSecret {
    /// Secret name in `kube-system`.
    pub name: String,
}

/// Pod `spec` section of [`NodeShellPodSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellPodBody {
    /// Target node name (`spec.nodeName`).
    #[serde(rename = "nodeName")]
    pub node_name: String,
    /// Restart policy (`"Never"`).
    #[serde(rename = "restartPolicy")]
    pub restart_policy: String,
    /// Termination grace period (`0`).
    #[serde(rename = "terminationGracePeriodSeconds")]
    pub termination_grace_period_seconds: u64,
    /// Host PID namespace sharing (`true`).
    #[serde(rename = "hostPID")]
    pub host_pid: bool,
    /// Host IPC namespace sharing (`true`).
    #[serde(rename = "hostIPC")]
    pub host_ipc: bool,
    /// Host network namespace sharing (`true`).
    #[serde(rename = "hostNetwork")]
    pub host_network: bool,
    /// Wildcard toleration (`[{ "operator": "Exists" }]`).
    pub tolerations: Vec<NodeShellToleration>,
    /// Priority class (`"system-node-critical"`).
    #[serde(rename = "priorityClassName")]
    pub priority_class_name: String,
    /// Container list containing the single privileged `"shell"` container.
    pub containers: Vec<NodeShellContainerSpec>,
    /// Optional image pull secrets (omitted completely from JSON when `None`).
    #[serde(rename = "imagePullSecrets", skip_serializing_if = "Option::is_none")]
    pub image_pull_secrets: Option<Vec<NodeShellImagePullSecret>>,
}

/// Exact upstream OpenLens `node-shell-<uuid>` Kubernetes Pod manifest in `kube-system`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeShellPodSpec {
    /// `"v1"`.
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// `"Pod"`.
    pub kind: String,
    /// Pod metadata (`name: "node-shell-<uuid>"`, `namespace: "kube-system"`).
    pub metadata: NodeShellPodMetadata,
    /// Pod specification body.
    pub spec: NodeShellPodBody,
}

impl NodeShellPodSpec {
    /// Builds a new [`NodeShellPodSpec`] with a freshly generated `node-shell-<uuid-v4>` name.
    pub fn new(
        node_name: &str,
        node_shell_image: Option<&str>,
        image_pull_secret: Option<&str>,
    ) -> Result<Self, TerminalError> {
        let pod_name = format!("node-shell-{}", Uuid::new_v4());
        Self::with_pod_name(&pod_name, node_name, node_shell_image, image_pull_secret)
    }

    /// Builds a [`NodeShellPodSpec`] with an explicit pod name (useful for deterministic testing).
    pub fn with_pod_name(
        pod_name: &str,
        node_name: &str,
        node_shell_image: Option<&str>,
        image_pull_secret: Option<&str>,
    ) -> Result<Self, TerminalError> {
        validate_k8s_identifier("pod_name", pod_name)?;
        validate_k8s_identifier("node_name", node_name)?;

        let image = node_shell_image
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_NODE_SHELL_IMAGE)
            .to_string();

        let image_pull_secrets = match image_pull_secret.map(str::trim).filter(|s| !s.is_empty()) {
            Some(secret_name) => {
                validate_k8s_identifier("image_pull_secret", secret_name)?;
                Some(vec![NodeShellImagePullSecret {
                    name: secret_name.to_string(),
                }])
            }
            None => None,
        };

        Ok(Self {
            api_version: "v1".to_string(),
            kind: "Pod".to_string(),
            metadata: NodeShellPodMetadata {
                name: pod_name.to_string(),
                namespace: NODE_SHELL_NAMESPACE.to_string(),
            },
            spec: NodeShellPodBody {
                node_name: node_name.to_string(),
                restart_policy: "Never".to_string(),
                termination_grace_period_seconds: 0,
                host_pid: true,
                host_ipc: true,
                host_network: true,
                tolerations: vec![NodeShellToleration {
                    operator: "Exists".to_string(),
                }],
                priority_class_name: NODE_SHELL_PRIORITY_CLASS.to_string(),
                containers: vec![NodeShellContainerSpec {
                    name: NODE_SHELL_CONTAINER_NAME.to_string(),
                    image,
                    security_context: NodeShellSecurityContext { privileged: true },
                    command: vec!["nsenter".to_string()],
                    args: vec![
                        "-t".to_string(),
                        "1".to_string(),
                        "-m".to_string(),
                        "-u".to_string(),
                        "-i".to_string(),
                        "-n".to_string(),
                        "sleep".to_string(),
                        "14000".to_string(),
                    ],
                }],
                image_pull_secrets,
            },
        })
    }

    /// Returns the generated Pod name (`node-shell-<uuid>`).
    #[must_use]
    pub fn pod_name(&self) -> &str {
        &self.metadata.name
    }

    /// Returns the target namespace (`kube-system`).
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.metadata.namespace
    }

    /// Serializes this Pod manifest into a [`serde_json::Value`].
    pub fn to_json_value(&self) -> Result<Value, TerminalError> {
        Ok(serde_json::to_value(self)?)
    }
}

/// Builds the exact `kubectl exec` argument vector for a NodeShell pod based on [`NodeOs`].
pub fn build_node_shell_exec_command(
    pod_name: &str,
    node_os: NodeOs,
) -> Result<Vec<String>, TerminalError> {
    validate_k8s_identifier("pod_name", pod_name)?;
    let mut args = vec![
        "exec".to_string(),
        "-i".to_string(),
        "-t".to_string(),
        "-n".to_string(),
        NODE_SHELL_NAMESPACE.to_string(),
        pod_name.to_string(),
        "--".to_string(),
    ];
    match node_os {
        NodeOs::Linux => {
            args.push("sh".to_string());
            args.push("-c".to_string());
            args.push(DEFAULT_SHELL_FALLBACK_COMMAND.to_string());
        }
        NodeOs::Windows => {
            args.push("powershell".to_string());
        }
    }
    Ok(args)
}

/// Object-safe Kubernetes control-plane backend trait used by [`NodeShellSession`] to create,
/// observe, inspect, and clean up `node-shell-<uuid>` Pods.
pub trait NodeShellPodBackend: Send + Sync {
    /// Creates the NodeShell Pod in `kube-system`.
    fn create_pod<'a>(&'a self, spec: &'a NodeShellPodSpec) -> BoxFuture<'a, Result<(), TerminalError>>;

    /// Queries the current phase of the NodeShell Pod.
    fn get_pod_phase<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<NodeShellPodPhase, TerminalError>>;

    /// Resolves the target Node's operating system ([`NodeOs::Linux`] or [`NodeOs::Windows`]).
    fn get_node_os<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<NodeOs, TerminalError>>;

    /// Deletes the NodeShell Pod (should be idempotent / ignore NotFound).
    fn delete_pod<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), TerminalError>>;

    /// Optional synchronous deletion fallback invoked from [`NodeShellSession::drop`] (or startup
    /// cancellation) when no Tokio runtime handle is available to spawn async [`Self::delete_pod`].
    ///
    /// Returns `Some(result)` when synchronous deletion was executed directly, or `None` if this
    /// backend only supports asynchronous cleanup.
    fn delete_pod_blocking(
        &self,
        _namespace: &str,
        _name: &str,
    ) -> Option<Result<(), TerminalError>> {
        None
    }
}

/// Concrete [`NodeShellPodBackend`] executing `kubectl` subprocesses with isolated,
/// `KUBECONFIG*`-stripped environments and bounded timeouts.
#[derive(Debug, Clone)]
pub struct KubectlNodeShellBackend {
    kubectl_path: PathBuf,
    kubeconfig_path: Option<PathBuf>,
    https_proxy: Option<String>,
    extra_env: BTreeMap<String, String>,
    base_env: Option<BTreeMap<String, String>>,
    command_timeout: Duration,
}

impl KubectlNodeShellBackend {
    /// Creates a new [`KubectlNodeShellBackend`] for the given `kubectl` binary and optional kubeconfig.
    #[must_use]
    pub fn new(kubectl_path: impl Into<PathBuf>, kubeconfig_path: Option<PathBuf>) -> Self {
        Self {
            kubectl_path: kubectl_path.into(),
            kubeconfig_path,
            https_proxy: None,
            extra_env: BTreeMap::new(),
            base_env: None,
            command_timeout: DEFAULT_BACKEND_COMMAND_TIMEOUT,
        }
    }

    /// Creates a [`KubectlNodeShellBackend`] directly from a [`NodeShellConfig`].
    #[must_use]
    pub fn from_config(config: &NodeShellConfig) -> Self {
        Self {
            kubectl_path: config.kubectl_path.clone(),
            kubeconfig_path: config.kubeconfig_path.clone(),
            https_proxy: config.https_proxy.clone(),
            extra_env: config.extra_env.clone(),
            base_env: config.base_env.clone(),
            command_timeout: DEFAULT_BACKEND_COMMAND_TIMEOUT,
        }
    }

    /// Overrides the per-command subprocess timeout (defaults to `30s`).
    #[must_use]
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    fn sanitized_env(&self) -> BTreeMap<String, String> {
        build_terminal_env(&TerminalEnvConfig {
            base_env: self.base_env.clone(),
            kubeconfig_path: self.kubeconfig_path.clone(),
            https_proxy: self.https_proxy.clone(),
            extra_env: self.extra_env.clone(),
            ..TerminalEnvConfig::default()
        })
    }

    async fn run_kubectl(
        &self,
        args: &[&str],
        stdin_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>, TerminalError> {
        let env = self.sanitized_env();
        let mut cmd = Command::new(&self.kubectl_path);
        cmd.args(args)
            .stdin(if stdin_payload.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_clear()
            .envs(&env);

        let mut child = cmd.spawn().map_err(|err| {
            TerminalError::Backend(format!(
                "failed to spawn `{}`: {err}",
                self.kubectl_path.display()
            ))
        })?;

        let stdin_handle = child.stdin.take();
        let io_fut = async move {
            if let Some(payload) = stdin_payload
                && let Some(mut stdin) = stdin_handle
            {
                if let Err(err) = stdin.write_all(payload).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                if let Err(err) = stdin.shutdown().await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
            }
            child.wait_with_output().await
        };

        let output = if tokio::time::Instant::now()
            .checked_add(self.command_timeout)
            .is_some()
        {
            tokio::time::timeout(self.command_timeout, io_fut)
                .await
                .map_err(|_| {
                    TerminalError::Backend(format!(
                        "kubectl command timed out after {}ms",
                        self.command_timeout.as_millis()
                    ))
                })??
        } else {
            io_fut.await?
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(TerminalError::Backend(format!(
                "kubectl `{}` failed ({}): {}",
                args.join(" "),
                output.status,
                stderr.trim()
            )));
        }

        Ok(output.stdout)
    }
}

impl NodeShellPodBackend for KubectlNodeShellBackend {
    fn create_pod<'a>(&'a self, spec: &'a NodeShellPodSpec) -> BoxFuture<'a, Result<(), TerminalError>> {
        Box::pin(async move {
            let payload = serde_json::to_vec(spec)?;
            let _ = self.run_kubectl(&["create", "-f", "-"], Some(&payload)).await?;
            Ok(())
        })
    }

    fn get_pod_phase<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<NodeShellPodPhase, TerminalError>> {
        Box::pin(async move {
            validate_k8s_identifier("namespace", namespace)?;
            validate_k8s_identifier("pod_name", name)?;
            let stdout = self
                .run_kubectl(&["get", "pod", name, "-n", namespace, "-o", "json"], None)
                .await?;
            let value: Value = serde_json::from_slice(&stdout)?;
            Ok(NodeShellPodPhase::from_pod_json(&value))
        })
    }

    fn get_node_os<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<NodeOs, TerminalError>> {
        Box::pin(async move {
            validate_k8s_identifier("node_name", node_name)?;
            let stdout = self
                .run_kubectl(&["get", "node", node_name, "-o", "json"], None)
                .await?;
            let value: Value = serde_json::from_slice(&stdout)?;
            Ok(NodeOs::from_node_json(&value))
        })
    }

    fn delete_pod<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), TerminalError>> {
        Box::pin(async move {
            validate_k8s_identifier("namespace", namespace)?;
            validate_k8s_identifier("pod_name", name)?;
            let _ = self
                .run_kubectl(
                    &[
                        "delete",
                        "pod",
                        name,
                        "-n",
                        namespace,
                        "--ignore-not-found",
                        "--wait=false",
                    ],
                    None,
                )
                .await?;
            Ok(())
        })
    }

    fn delete_pod_blocking(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<Result<(), TerminalError>> {
        if let Err(err) = validate_k8s_identifier("namespace", namespace) {
            return Some(Err(err));
        }
        if let Err(err) = validate_k8s_identifier("pod_name", name) {
            return Some(Err(err));
        }

        let env = self.sanitized_env();
        let mut cmd = std::process::Command::new(&self.kubectl_path);
        cmd.args([
            "delete",
            "pod",
            name,
            "-n",
            namespace,
            "--ignore-not-found",
            "--wait=false",
        ]);
        // Go `kubectl`'s `time.ParseDuration` uses signed int64 nanoseconds (~292y max); omit
        // `--request-timeout` for unbounded durations (e.g., `Duration::MAX`) rather than passing
        // an unparseable value.
        const MAX_KUBECTL_REQUEST_TIMEOUT: Duration = Duration::from_secs(86_400 * 365);
        if self.command_timeout >= Duration::from_secs(1)
            && self.command_timeout <= MAX_KUBECTL_REQUEST_TIMEOUT
        {
            cmd.arg(format!(
                "--request-timeout={}s",
                self.command_timeout.as_secs()
            ));
        }

        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .envs(&env)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => return Some(Err(TerminalError::Io(err))),
        };

        let deadline = std::time::Instant::now().checked_add(self.command_timeout);
        loop {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    return Some(if exit.success() {
                        Ok(())
                    } else {
                        Err(TerminalError::Backend(format!(
                            "kubectl delete pod `{name}` exited with {exit}"
                        )))
                    });
                }
                Ok(None) => {
                    let sleep_for = if let Some(deadline) = deadline {
                        let now = std::time::Instant::now();
                        if now >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Some(Err(TerminalError::Backend(format!(
                                "kubectl delete pod `{name}` timed out after {}ms",
                                self.command_timeout.as_millis()
                            ))));
                        }
                        deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(10))
                    } else {
                        Duration::from_millis(10)
                    };
                    std::thread::sleep(sleep_for);
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Some(Err(TerminalError::Io(err)));
                }
            }
        }
    }
}

/// Configuration for starting a [`NodeShellSession`].
#[derive(Debug, Clone)]
pub struct NodeShellConfig {
    /// Target Kubernetes Node name (`spec.nodeName`).
    pub node_name: String,
    /// Path to the resolved `kubectl` binary.
    pub kubectl_path: PathBuf,
    /// Path to the isolated cluster temporary `KUBECONFIG` file.
    pub kubeconfig_path: Option<PathBuf>,
    /// Container image override (defaults to [`DEFAULT_NODE_SHELL_IMAGE`] = `"docker.io/alpine:3.13"`).
    pub node_shell_image: Option<String>,
    /// Optional image pull secret name in `kube-system`.
    pub image_pull_secret: Option<String>,
    /// Maximum time to wait for the pod to reach `Running` (defaults to `120s`).
    pub timeout: Duration,
    /// Interval between pod readiness polls (defaults to `500ms`).
    pub poll_interval: Duration,
    /// Initial PTY columns (defaults to `80`).
    pub cols: u16,
    /// Initial PTY rows (defaults to `30`).
    pub rows: u16,
    /// Scrollback cap (clamped to `5,000`).
    pub scrollback_len: usize,
    /// Optional HTTPS proxy URL (`HTTPS_PROXY`).
    pub https_proxy: Option<String>,
    /// Additional environment overrides for `kubectl`.
    pub extra_env: BTreeMap<String, String>,
    /// Optional injected base environment map (defaults to host `std::env::vars()`).
    pub base_env: Option<BTreeMap<String, String>>,
}

impl NodeShellConfig {
    /// Creates a [`NodeShellConfig`] with standard defaults (`120s` timeout, `500ms` poll, `80x30`).
    #[must_use]
    pub fn new(node_name: impl Into<String>, kubectl_path: impl Into<PathBuf>) -> Self {
        Self {
            node_name: node_name.into(),
            kubectl_path: kubectl_path.into(),
            kubeconfig_path: None,
            node_shell_image: None,
            image_pull_secret: None,
            timeout: DEFAULT_NODE_SHELL_TIMEOUT,
            poll_interval: DEFAULT_NODE_SHELL_POLL_INTERVAL,
            cols: DEFAULT_TERMINAL_COLS,
            rows: DEFAULT_TERMINAL_ROWS,
            scrollback_len: DEFAULT_SCROLLBACK_LEN,
            https_proxy: None,
            extra_env: BTreeMap::new(),
            base_env: None,
        }
    }

    /// Populates node shell image, image pull secret, and HTTPS proxy directly from
    /// [`kh_core::ClusterPreferences`].
    #[must_use]
    pub fn from_cluster_preferences(
        node_name: impl Into<String>,
        kubectl_path: impl Into<PathBuf>,
        kubeconfig_path: Option<PathBuf>,
        prefs: &ClusterPreferences,
    ) -> Self {
        let mut cfg = Self::new(node_name, kubectl_path);
        cfg.kubeconfig_path = kubeconfig_path;
        let image = prefs.node_shell_image.trim();
        if !image.is_empty() {
            cfg.node_shell_image = Some(image.to_string());
        }
        cfg.image_pull_secret = prefs
            .image_pull_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        cfg.https_proxy = prefs
            .https_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        cfg
    }
}

type FallbackResultSlot = Arc<parking_lot::Mutex<Option<Result<(), TerminalError>>>>;

struct CleanupState {
    backend: Arc<dyn NodeShellPodBackend>,
    cleanup_triggered: AtomicBool,
    runtime_handle: Option<tokio::runtime::Handle>,
    cleanup_done_tx: tokio::sync::watch::Sender<bool>,
    namespace: String,
    pod_name: String,
}

/// Drop guard ensuring `cleanup_done_tx` always flips to `true` after cleanup completes
/// (including on `Err`, panic unwind, or unpolled fallback drop).
struct CleanupDoneSignal {
    state: Arc<CleanupState>,
}

impl Drop for CleanupDoneSignal {
    fn drop(&mut self) {
        let _ = self.state.cleanup_done_tx.send_replace(true);
    }
}

/// Guard moved by value into every spawned async cleanup future.
///
/// - On the task's FIRST poll, `disarm()` consumes `self.state` BEFORE `backend.delete_pod`
///   is invoked, guaranteeing strict at-most-once invocation across `delete_pod` and
///   `delete_pod_blocking`.
/// - If the spawned future is dropped UNPOLLED (e.g., `Handle::spawn` on an already-closed
///   runtime or `Runtime::drop` draining queued tasks), `Drop` runs `delete_pod_blocking`
///   synchronously ONCE before signaling `CleanupDoneSignal`.
struct UnpolledCleanupFallbackGuard {
    state: Option<Arc<CleanupState>>,
    allow_blocking_fallback: bool,
    result_sink: Option<FallbackResultSlot>,
}

impl UnpolledCleanupFallbackGuard {
    fn armed(
        state: Arc<CleanupState>,
        allow_blocking_fallback: bool,
        result_sink: Option<FallbackResultSlot>,
    ) -> Self {
        Self {
            state: Some(state),
            allow_blocking_fallback,
            result_sink,
        }
    }

    fn disarm(&mut self) -> Option<(Arc<CleanupState>, CleanupDoneSignal)> {
        let state = self.state.take()?;
        let done_signal = CleanupDoneSignal {
            state: Arc::clone(&state),
        };
        Some((state, done_signal))
    }
}

impl Drop for UnpolledCleanupFallbackGuard {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            // `_done_signal` drops at end of scope, AFTER `delete_pod_blocking` completes.
            let _done_signal = CleanupDoneSignal {
                state: Arc::clone(&state),
            };
            if self.allow_blocking_fallback {
                match state
                    .backend
                    .delete_pod_blocking(&state.namespace, &state.pod_name)
                {
                    Some(res) => {
                        if let Some(sink) = &self.result_sink {
                            *sink.lock() = Some(res);
                        } else if let Err(err) = res {
                            tracing::warn!(
                                namespace = %state.namespace,
                                pod_name = %state.pod_name,
                                error = %err,
                                "blocking NodeShell pod cleanup fallback failed"
                            );
                        }
                    }
                    None => {
                        tracing::warn!(
                            namespace = %state.namespace,
                            pod_name = %state.pod_name,
                            "NodeShell cleanup task dropped unpolled and backend has no blocking cleanup hook"
                        );
                    }
                }
            } else {
                tracing::warn!(
                    namespace = %state.namespace,
                    pod_name = %state.pod_name,
                    "async-only NodeShell cleanup task dropped unpolled by shut-down runtime"
                );
            }
        }
    }
}

impl CleanupState {
    fn new(
        backend: Arc<dyn NodeShellPodBackend>,
        runtime_handle: Option<tokio::runtime::Handle>,
        namespace: String,
        pod_name: String,
    ) -> Arc<Self> {
        let (cleanup_done_tx, _rx) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            backend,
            cleanup_triggered: AtomicBool::new(false),
            runtime_handle,
            cleanup_done_tx,
            namespace,
            pod_name,
        })
    }

    fn spawn_task(
        self: &Arc<Self>,
        handle: &tokio::runtime::Handle,
        allow_blocking_fallback: bool,
        result_sink: Option<FallbackResultSlot>,
    ) -> tokio::task::JoinHandle<Result<(), TerminalError>> {
        let mut fallback = UnpolledCleanupFallbackGuard::armed(
            Arc::clone(self),
            allow_blocking_fallback,
            result_sink,
        );
        handle.spawn(async move {
            // Disarmed on first poll BEFORE calling `delete_pod` -> strict at-most-once.
            let Some((state, _done_signal)) = fallback.disarm() else {
                return Ok(());
            };
            let res = state
                .backend
                .delete_pod(&state.namespace, &state.pod_name)
                .await;
            if let Err(err) = &res {
                tracing::warn!(
                    namespace = %state.namespace,
                    pod_name = %state.pod_name,
                    error = %err,
                    "async NodeShell pod cleanup failed"
                );
            }
            res
        })
    }

    /// Cancellation-safe async cleanup for [`NodeShellSession::close`] and
    /// [`NodeShellSession::start`] error branches.
    async fn run_async(self: &Arc<Self>) -> Result<(), TerminalError> {
        if self.cleanup_triggered.swap(true, Ordering::AcqRel) {
            // Already triggered (completed or running in a detached task from an earlier or
            // concurrent `close()`): await completion (immediately Ready if already done).
            let mut rx = self.cleanup_done_tx.subscribe();
            let _ = rx.wait_for(|done| *done).await;
            return Ok(());
        }

        // Choose a Tokio handle that can actually drive a spawned detached task.
        // Outside Tokio, only spawn onto a captured MultiThread handle; spawning onto an
        // un-driven captured CurrentThread handle and awaiting its JoinHandle would hang.
        let spawn_handle = match tokio::runtime::Handle::try_current() {
            Ok(current) => Some(current),
            Err(_) => self.runtime_handle.as_ref().and_then(|captured| {
                if matches!(
                    captured.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::CurrentThread
                ) {
                    None
                } else {
                    Some(captured.clone())
                }
            }),
        };

        if let Some(handle) = spawn_handle {
            let fallback_result: FallbackResultSlot = Arc::new(parking_lot::Mutex::new(None));
            // Spawning BEFORE the first `.await` guarantees `swap(true)` + `spawn_task` run
            // atomically in one poll; dropping this future while awaiting `join_handle` only
            // detaches the spawned task so `kubectl delete pod` runs to completion.
            let join_handle = self.spawn_task(&handle, true, Some(Arc::clone(&fallback_result)));
            match join_handle.await {
                Ok(res) => res,
                Err(join_err) => {
                    if let Some(res) = fallback_result.lock().take() {
                        res
                    } else {
                        Err(TerminalError::Backend(format!(
                            "NodeShell pod cleanup task did not complete normally: {join_err}"
                        )))
                    }
                }
            }
        } else {
            // Non-Tokio executor fallback (no active Tokio context and no MultiThread handle).
            let _done_signal = CleanupDoneSignal {
                state: Arc::clone(self),
            };
            if let Some(res) = self
                .backend
                .delete_pod_blocking(&self.namespace, &self.pod_name)
            {
                res
            } else {
                self.backend
                    .delete_pod(&self.namespace, &self.pod_name)
                    .await
            }
        }
    }

    /// Drop cleanup for [`StartupCleanupGuard::drop`] and [`NodeShellSession::drop`].
    fn dispatch_drop(self: &Arc<Self>) {
        if self.cleanup_triggered.swap(true, Ordering::AcqRel) {
            return;
        }

        // Scenario 1: Inside Tokio (`Handle::try_current().is_ok()`, MT or CT).
        // Never block the worker thread. Armed with `UnpolledCleanupFallbackGuard`, so even if
        // called from inside `Runtime::drop` (`try_set_current` active while `owned.closed == true`)
        // or if the runtime shuts down before the first poll, `delete_pod_blocking` runs once.
        if let Ok(current_handle) = tokio::runtime::Handle::try_current() {
            drop(self.spawn_task(&current_handle, true, None));
            return;
        }

        // Scenarios 2, 3, 4: Outside Tokio (`Handle::try_current().is_err()`) with captured handle.
        if let Some(captured) = &self.runtime_handle {
            if matches!(
                captured.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::CurrentThread
            ) {
                // CurrentThread outside `block_on`: try synchronous `delete_pod_blocking` FIRST so
                // `drop(session); drop(rt);` AND `drop(rt); drop(session);` both clean up
                // immediately without waiting for a future `block_on`.
                if let Some(res) = self
                    .backend
                    .delete_pod_blocking(&self.namespace, &self.pod_name)
                {
                    let _ = self.cleanup_done_tx.send_replace(true);
                    if let Err(err) = res {
                        tracing::warn!(
                            namespace = %self.namespace,
                            pod_name = %self.pod_name,
                            error = %err,
                            "blocking NodeShell pod cleanup on Drop failed"
                        );
                    }
                    return;
                }
                // Async-only backend (`delete_pod_blocking` returned `None`, e.g., `#[tokio::test]`
                // dropping session on `std::thread::spawn`): spawn onto captured CurrentThread
                // handle with `allow_blocking_fallback = false` (no duplicate blocking probe).
                drop(self.spawn_task(captured, false, None));
                return;
            }

            // MultiThread outside Tokio:
            // - Live MT runtime: non-blocking spawn onto worker pool (supports async-only & UI thread).
            // - Shut-down MT runtime (`rt.shutdown_timeout` / `drop(rt)`): Tokio sees `closed == true`
            //   and drops the unpolled future synchronously inside `spawn()`, running
            //   `UnpolledCleanupFallbackGuard::drop` -> `delete_pod_blocking` before `drop()` returns.
            drop(self.spawn_task(captured, true, None));
            return;
        }

        // Scenario 5: No runtime handle at all -> direct synchronous fallback.
        let _done_signal = CleanupDoneSignal {
            state: Arc::clone(self),
        };
        match self
            .backend
            .delete_pod_blocking(&self.namespace, &self.pod_name)
        {
            Some(Ok(())) => {}
            Some(Err(err)) => {
                tracing::warn!(
                    namespace = %self.namespace,
                    pod_name = %self.pod_name,
                    error = %err,
                    "blocking NodeShell pod cleanup on Drop failed"
                );
            }
            None => {
                tracing::warn!(
                    namespace = %self.namespace,
                    pod_name = %self.pod_name,
                    "NodeShellSession dropped without async runtime handle or blocking cleanup hook"
                );
            }
        }
    }
}

/// RAII drop guard armed immediately after `backend.create_pod(&spec).await?` inside
/// [`NodeShellSession::start`] so future cancellation/drop never leaks a privileged pod.
struct StartupCleanupGuard {
    cleanup: Arc<CleanupState>,
    active: bool,
}

impl StartupCleanupGuard {
    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for StartupCleanupGuard {
    fn drop(&mut self) {
        if self.active {
            self.cleanup.dispatch_drop();
        }
    }
}

/// Active NodeShell lifecycle controller pairing a privileged `node-shell-<uuid>` Pod with a
/// live PTY [`TerminalSession`] and guaranteed idempotent pod cleanup on error, [`Self::close`],
/// or [`Drop`].
pub struct NodeShellSession {
    node_name: String,
    node_os: NodeOs,
    terminal: TerminalSession,
    cleanup: Arc<CleanupState>,
}

impl std::fmt::Debug for NodeShellSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeShellSession")
            .field("pod_name", &self.cleanup.pod_name)
            .field("namespace", &self.cleanup.namespace)
            .field("node_name", &self.node_name)
            .field("node_os", &self.node_os)
            .field(
                "cleanup_triggered",
                &self.cleanup.cleanup_triggered.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl NodeShellSession {
    /// Starts a NodeShell session using the concrete [`KubectlNodeShellBackend`].
    pub async fn start_with_kubectl(
        config: NodeShellConfig,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let backend: Arc<dyn NodeShellPodBackend> =
            Arc::new(KubectlNodeShellBackend::from_config(&config));
        Self::start(config, backend).await
    }

    /// Executes the full NodeShell startup workflow:
    /// 1. Validates `node_name` and builds the exact [`NodeShellPodSpec`].
    /// 2. Creates the pod via `backend.create_pod`.
    /// 3. Polls `backend.get_pod_phase` until `Running`, aborting immediately on `Failed`,
    ///    `Succeeded`, or `config.timeout` (`"Pod creation timed out"`).
    /// 4. Queries `backend.get_node_os`.
    /// 5. Spawns the interactive `kubectl exec` PTY [`TerminalSession`].
    ///
    /// On ANY error or future cancellation after step 2, guarantees idempotent `backend.delete_pod`
    /// cleanup.
    pub async fn start(
        config: NodeShellConfig,
        backend: Arc<dyn NodeShellPodBackend>,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let spec = NodeShellPodSpec::new(
            &config.node_name,
            config.node_shell_image.as_deref(),
            config.image_pull_secret.as_deref(),
        )?;
        let pod_name = spec.pod_name().to_string();
        let namespace = spec.namespace().to_string();
        let runtime_handle = tokio::runtime::Handle::try_current().ok();

        backend.create_pod(&spec).await?;

        let cleanup = CleanupState::new(
            Arc::clone(&backend),
            runtime_handle,
            namespace.clone(),
            pod_name.clone(),
        );
        let mut startup_guard = StartupCleanupGuard {
            cleanup: Arc::clone(&cleanup),
            active: true,
        };
        let deadline = tokio::time::Instant::now().checked_add(config.timeout);

        // Wait until the pod reaches `Running` phase or fails / times out.
        loop {
            let phase_result = if let Some(deadline) = deadline {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    let _ = cleanup.run_async().await;
                    return Err(TerminalError::NodeShellTimeout);
                }
                let remaining = deadline.saturating_duration_since(now);
                tokio::time::timeout(remaining, backend.get_pod_phase(&namespace, &pod_name))
                    .await
                    .map_err(|_| TerminalError::NodeShellTimeout)
            } else {
                Ok(backend.get_pod_phase(&namespace, &pod_name).await)
            };
            let phase = match phase_result {
                Err(timeout_err) => {
                    let _ = cleanup.run_async().await;
                    return Err(timeout_err);
                }
                Ok(Err(err)) => {
                    let _ = cleanup.run_async().await;
                    return Err(err);
                }
                Ok(Ok(phase)) => phase,
            };

            match phase {
                NodeShellPodPhase::Running => break,
                NodeShellPodPhase::Failed { message } => {
                    let _ = cleanup.run_async().await;
                    return Err(TerminalError::NodeShellFailed(
                        message.unwrap_or_else(|| "unknown error".to_string()),
                    ));
                }
                NodeShellPodPhase::Succeeded => {
                    let _ = cleanup.run_async().await;
                    return Err(TerminalError::NodeShellFailed(
                        "node shell pod exited prematurely with phase Succeeded".to_string(),
                    ));
                }
                NodeShellPodPhase::Pending | NodeShellPodPhase::Unknown => {
                    let sleep_for = if let Some(deadline) = deadline {
                        let after_poll = tokio::time::Instant::now();
                        if after_poll >= deadline {
                            let _ = cleanup.run_async().await;
                            return Err(TerminalError::NodeShellTimeout);
                        }
                        config
                            .poll_interval
                            .min(deadline.saturating_duration_since(after_poll))
                    } else {
                        config.poll_interval
                    };
                    if !sleep_for.is_zero() {
                        tokio::time::sleep(sleep_for).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }

        // Resolve target Node OS.
        let node_os = match backend.get_node_os(&config.node_name).await {
            Ok(os) => os,
            Err(err) => {
                let _ = cleanup.run_async().await;
                return Err(err);
            }
        };

        // Build OS-specific `kubectl exec` command.
        let exec_args = match build_node_shell_exec_command(&pod_name, node_os) {
            Ok(args) => args,
            Err(err) => {
                let _ = cleanup.run_async().await;
                return Err(err);
            }
        };

        let spawn_config = TerminalSpawnConfig {
            cols: config.cols,
            rows: config.rows,
            scrollback_len: config.scrollback_len,
            kubeconfig_path: config.kubeconfig_path,
            https_proxy: config.https_proxy,
            extra_env: config.extra_env,
            base_env: config.base_env,
            custom_program: Some(config.kubectl_path),
            custom_args: exec_args,
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };

        let (terminal, rx) = match TerminalSession::spawn_local(spawn_config) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = cleanup.run_async().await;
                return Err(err);
            }
        };

        startup_guard.defuse();
        Ok((
            Self {
                node_name: config.node_name,
                node_os,
                terminal,
                cleanup,
            },
            rx,
        ))
    }

    /// Returns the created `node-shell-<uuid>` Pod name.
    #[must_use]
    pub fn pod_name(&self) -> &str {
        &self.cleanup.pod_name
    }

    /// Returns the Pod namespace (`kube-system`).
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.cleanup.namespace
    }

    /// Returns the target Kubernetes Node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Returns the detected [`NodeOs`].
    #[must_use]
    pub const fn node_os(&self) -> NodeOs {
        self.node_os
    }

    /// Returns a reference to the underlying PTY [`TerminalSession`].
    #[must_use]
    pub fn terminal(&self) -> &TerminalSession {
        &self.terminal
    }

    /// Returns a mutable reference to the underlying PTY [`TerminalSession`].
    #[must_use]
    pub fn terminal_mut(&mut self) -> &mut TerminalSession {
        &mut self.terminal
    }

    /// Forwards raw input bytes to the PTY session.
    pub fn write_input(&self, data: &[u8]) -> Result<(), TerminalError> {
        self.terminal.write_input(data)
    }

    /// Sends a command followed by carriage return (`\r`) to the NodeShell PTY.
    pub fn send_command(&self, command: &str) -> Result<(), TerminalError> {
        self.terminal.send_command(command)
    }

    /// Sends a command string to the NodeShell PTY with configurable trailing carriage return.
    pub fn send_command_with_enter(&self, command: &str, enter: bool) -> Result<(), TerminalError> {
        self.terminal.send_command_with_enter(command, enter)
    }

    /// Resizes the NodeShell PTY and bounded `vt100` grid.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), TerminalError> {
        self.terminal.resize(cols, rows)
    }

    /// Clears scrollback history in the NodeShell terminal.
    pub fn clear_scrollback(&self) {
        self.terminal.clear_scrollback();
    }

    /// Sets scrollback viewport offset (`0` = live bottom).
    pub fn set_scrollback(&self, offset: usize) {
        self.terminal.set_scrollback(offset);
    }

    /// Adjusts scrollback viewport offset by `delta` rows.
    pub fn scroll_by(&self, delta: isize) {
        self.terminal.scroll_by(delta);
    }

    /// Snaps scrollback viewport back to the live bottom.
    pub fn scroll_to_bottom(&self) {
        self.terminal.scroll_to_bottom();
    }

    /// Captures a render-ready [`TerminalGridSnapshot`] through `palette`.
    #[must_use]
    pub fn snapshot(&self, palette: &AnsiPalette) -> TerminalGridSnapshot {
        self.terminal.snapshot(palette)
    }

    /// Closes the PTY session and executes cancellation-safe idempotent pod deletion in
    /// `kube-system`.
    pub async fn close(&self) -> Result<(), TerminalError> {
        self.terminal.close();
        self.cleanup.run_async().await
    }
}

impl Drop for NodeShellSession {
    fn drop(&mut self) {
        self.terminal.close();
        self.cleanup.dispatch_drop();
    }
}
