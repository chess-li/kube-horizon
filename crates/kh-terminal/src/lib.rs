//! Local/cluster PTY terminal, bounded `vt100` grid, version-matched `kubectl` manager,
//! NodeShell pod lifecycle controller, and Pod exec/attach backend for Kube Horizon
//! (Features F17 & F18).
//!
//! # Examples
//!
//! ```
//! use kh_core::theme::AnsiPalette;
//! use kh_terminal::{
//!     MAX_SCROLLBACK_LEN, TerminalGrid, build_pod_exec_command, find_urls_in_row,
//!     map_cluster_version_to_kubectl,
//! };
//!
//! let mut grid = TerminalGrid::new(80, 30, 50_000);
//! assert_eq!(grid.scrollback_capacity(), MAX_SCROLLBACK_LEN);
//! grid.process(b"Docs: https://kubernetes.io/docs/home/\r\n");
//! let snap = grid.snapshot(&AnsiPalette::dark());
//! assert_eq!(snap.lines[0].urls.len(), 1);
//! assert_eq!(
//!     find_urls_in_row("See https://en.wikipedia.org/wiki/Rust_(lang).")[0].url,
//!     "https://en.wikipedia.org/wiki/Rust_(lang)"
//! );
//! assert_eq!(map_cluster_version_to_kubectl("v1.31.2+k3s1", None), "1.31.2");
//! let argv = build_pod_exec_command("default", "nginx-0", Some("nginx"), None).unwrap();
//! assert_eq!(argv[0], "exec");
//! ```

pub mod env;
pub mod error;
pub mod grid;
pub mod kubectl;
pub mod node_shell;
pub mod pod_exec;
pub mod session;

/// Crate package version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crate::env::{
    DEFAULT_TERM, DEFAULT_TERM_PROGRAM, LENS_INITSCRIPT_HEADER, PreparedShellInit, ShellKind,
    TempInitDir, TerminalEnvConfig, build_terminal_env, clear_kubeconfig_env_vars, expand_tilde,
    expand_tilde_with_home, is_executable_file, merge_no_proxy, posix_single_quote,
    prepare_shell_init, render_bash_init_script, render_fish_init_command,
    render_powershell_init_command, render_zsh_init_script, resolve_shell,
    resolve_shell_for_prefs, resolve_shell_with_env, resolve_terminal_cwd,
    resolve_terminal_cwd_with_env,
};
pub use crate::error::{TerminalError, validate_k8s_identifier};
pub use crate::grid::{
    CellPos, DEFAULT_SCROLLBACK_LEN, MAX_SCROLLBACK_LEN, TerminalCell, TerminalCursor,
    TerminalCursorStyle, TerminalGrid, TerminalGridSnapshot, TerminalInputState, TerminalKey,
    TerminalKeyAction, TerminalKeyModifiers, TerminalRow, TerminalSelection, UrlSpan,
    encode_paste, find_urls_in_cells, find_urls_in_row, handle_terminal_key, resolve_ansi_color,
};
pub use crate::kubectl::{
    DEFAULT_BUNDLED_KUBECTL_VERSION, DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_VERIFY_TIMEOUT,
    KUBECTL_MIRROR_CHINA_URL, KUBECTL_MIRROR_DEFAULT_URL, KubectlConfig, KubectlDownloadMirror,
    KubectlManager, KubectlVersionInfo, available_mirrors_for_platform, kubectl_binary_name,
    map_cluster_version_to_kubectl, normalize_k8s_arch, normalize_k8s_os, verify_kubectl_binary,
    verify_kubectl_binary_with_timeout,
};
pub use crate::node_shell::{
    BoxFuture, DEFAULT_BACKEND_COMMAND_TIMEOUT, DEFAULT_NODE_SHELL_IMAGE,
    DEFAULT_NODE_SHELL_POLL_INTERVAL, DEFAULT_NODE_SHELL_TIMEOUT, KubectlNodeShellBackend,
    NODE_SHELL_CONTAINER_NAME, NODE_SHELL_NAMESPACE, NODE_SHELL_PRIORITY_CLASS, NodeOs,
    NodeShellConfig, NodeShellContainerSpec, NodeShellImagePullSecret, NodeShellPodBackend,
    NodeShellPodBody, NodeShellPodMetadata, NodeShellPodPhase, NodeShellPodSpec,
    NodeShellSecurityContext, NodeShellSession, NodeShellToleration,
    build_node_shell_exec_command,
};
pub use crate::pod_exec::{
    DEFAULT_SHELL_FALLBACK_COMMAND, PodAttachConfig, PodExecConfig, build_pod_attach_command,
    build_pod_attach_command_with_tty, build_pod_exec_command,
};
pub use crate::session::{
    AUTO_CLOSE_MESSAGE, AUTO_CLOSE_NONZERO_SECS, DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS,
    TERMINAL_EVENT_CHANNEL_CAPACITY, TerminalEvent, TerminalSession, TerminalSpawnConfig,
};
