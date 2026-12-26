//! Pod `kubectl exec` and `kubectl attach` command builders and configs (Feature F18.2).

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::error::{TerminalError, validate_k8s_identifier};
use crate::grid::DEFAULT_SCROLLBACK_LEN;
use crate::session::{DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS};

/// Default shell fallback script executed inside target containers when no explicit shell override
/// is provided (matches upstream OpenLens `node-shell-session.ts` & Pod exec behavior).
pub const DEFAULT_SHELL_FALLBACK_COMMAND: &str =
    "((clear && bash) || (clear && ash) || (clear && sh))";

/// Configuration for spawning an interactive `kubectl exec` PTY session into a Pod container.
#[derive(Debug, Clone)]
pub struct PodExecConfig {
    /// Path to the resolved `kubectl` binary.
    pub kubectl_path: PathBuf,
    /// Path to the isolated cluster temporary `KUBECONFIG` file.
    pub kubeconfig_path: Option<PathBuf>,
    /// Target Pod namespace.
    pub namespace: String,
    /// Target Pod name.
    pub pod: String,
    /// Optional container name (`-c <container>`).
    pub container: Option<String>,
    /// Optional explicit shell executable inside the container (falls back to `bash`/`ash`/`sh`).
    pub shell_override: Option<String>,
    /// Initial PTY columns (defaults to `80`).
    pub cols: u16,
    /// Initial PTY rows (defaults to `30`).
    pub rows: u16,
    /// Scrollback cap (clamped to `MAX_SCROLLBACK_LEN = 5_000`).
    pub scrollback_len: usize,
    /// Optional HTTPS proxy URL (`HTTPS_PROXY`).
    pub https_proxy: Option<String>,
    /// Additional environment overrides for the `kubectl` subprocess.
    pub extra_env: BTreeMap<String, String>,
    /// Optional base environment map (defaults to host `std::env::vars()`).
    pub base_env: Option<BTreeMap<String, String>>,
}

impl PodExecConfig {
    /// Creates a [`PodExecConfig`] with standard `80x30` dimensions and `5,000`-line scrollback.
    #[must_use]
    pub fn new(
        kubectl_path: impl Into<PathBuf>,
        namespace: impl Into<String>,
        pod: impl Into<String>,
    ) -> Self {
        Self {
            kubectl_path: kubectl_path.into(),
            kubeconfig_path: None,
            namespace: namespace.into(),
            pod: pod.into(),
            container: None,
            shell_override: None,
            cols: DEFAULT_TERMINAL_COLS,
            rows: DEFAULT_TERMINAL_ROWS,
            scrollback_len: DEFAULT_SCROLLBACK_LEN,
            https_proxy: None,
            extra_env: BTreeMap::new(),
            base_env: None,
        }
    }
}

/// Configuration for spawning an interactive `kubectl attach` PTY session to a Pod container.
#[derive(Debug, Clone)]
pub struct PodAttachConfig {
    /// Path to the resolved `kubectl` binary.
    pub kubectl_path: PathBuf,
    /// Path to the isolated cluster temporary `KUBECONFIG` file.
    pub kubeconfig_path: Option<PathBuf>,
    /// Target Pod namespace.
    pub namespace: String,
    /// Target Pod name.
    pub pod: String,
    /// Optional container name (`-c <container>`).
    pub container: Option<String>,
    /// Whether to pass `-t` (TTY allocation; defaults to `true`).
    pub tty: bool,
    /// Initial PTY columns (defaults to `80`).
    pub cols: u16,
    /// Initial PTY rows (defaults to `30`).
    pub rows: u16,
    /// Scrollback cap (clamped to `MAX_SCROLLBACK_LEN = 5_000`).
    pub scrollback_len: usize,
    /// Optional HTTPS proxy URL (`HTTPS_PROXY`).
    pub https_proxy: Option<String>,
    /// Additional environment overrides for the `kubectl` subprocess.
    pub extra_env: BTreeMap<String, String>,
    /// Optional base environment map (defaults to host `std::env::vars()`).
    pub base_env: Option<BTreeMap<String, String>>,
}

impl PodAttachConfig {
    /// Creates a [`PodAttachConfig`] with `tty = true`, `80x30` dimensions, and `5,000`-line scrollback.
    #[must_use]
    pub fn new(
        kubectl_path: impl Into<PathBuf>,
        namespace: impl Into<String>,
        pod: impl Into<String>,
    ) -> Self {
        Self {
            kubectl_path: kubectl_path.into(),
            kubeconfig_path: None,
            namespace: namespace.into(),
            pod: pod.into(),
            container: None,
            tty: true,
            cols: DEFAULT_TERMINAL_COLS,
            rows: DEFAULT_TERMINAL_ROWS,
            scrollback_len: DEFAULT_SCROLLBACK_LEN,
            https_proxy: None,
            extra_env: BTreeMap::new(),
            base_env: None,
        }
    }
}

/// Builds validated `kubectl exec` arguments without any local shell interpolation.
///
/// Validates `namespace`, `pod`, and optional `container` against flag injection, whitespace,
/// path separators, and control characters, and rejects control characters in `shell_override`.
pub fn build_pod_exec_command(
    namespace: &str,
    pod: &str,
    container: Option<&str>,
    shell_override: Option<&str>,
) -> Result<Vec<String>, TerminalError> {
    validate_k8s_identifier("namespace", namespace)?;
    validate_k8s_identifier("pod", pod)?;
    if let Some(container_name) = container {
        validate_k8s_identifier("container", container_name)?;
    }

    let mut args = vec![
        "exec".to_string(),
        "-i".to_string(),
        "-t".to_string(),
        "-n".to_string(),
        namespace.to_string(),
    ];

    if let Some(container_name) = container {
        args.push("-c".to_string());
        args.push(container_name.to_string());
    }

    args.push(pod.to_string());
    args.push("--".to_string());

    if let Some(raw_shell) = shell_override {
        if raw_shell.chars().any(|ch| ch.is_ascii_control()) {
            return Err(TerminalError::InvalidArgument {
                field: "shell_override",
                reason: "must not contain control characters".to_string(),
            });
        }
        let trimmed = raw_shell.trim();
        if !trimmed.is_empty() {
            args.push(trimmed.to_string());
            return Ok(args);
        }
    }

    args.push("sh".to_string());
    args.push("-c".to_string());
    args.push(DEFAULT_SHELL_FALLBACK_COMMAND.to_string());
    Ok(args)
}

/// Builds validated `kubectl attach` arguments (`-i -t`) without local shell interpolation.
pub fn build_pod_attach_command(
    namespace: &str,
    pod: &str,
    container: Option<&str>,
) -> Result<Vec<String>, TerminalError> {
    build_pod_attach_command_with_tty(namespace, pod, container, true)
}

/// Builds validated `kubectl attach` arguments with configurable `-t` (TTY) flag.
pub fn build_pod_attach_command_with_tty(
    namespace: &str,
    pod: &str,
    container: Option<&str>,
    tty: bool,
) -> Result<Vec<String>, TerminalError> {
    validate_k8s_identifier("namespace", namespace)?;
    validate_k8s_identifier("pod", pod)?;
    if let Some(container_name) = container {
        validate_k8s_identifier("container", container_name)?;
    }

    let mut args = vec!["attach".to_string(), "-i".to_string()];
    if tty {
        args.push("-t".to_string());
    }
    args.push("-n".to_string());
    args.push(namespace.to_string());

    if let Some(container_name) = container {
        args.push("-c".to_string());
        args.push(container_name.to_string());
    }

    args.push(pod.to_string());
    Ok(args)
}
