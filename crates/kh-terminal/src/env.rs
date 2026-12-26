//! Terminal environment hygiene, login shell resolution, CWD fallback, and shell init wrappers
//! (Feature F17.1).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use directories::BaseDirs;
use kh_core::UserPreferences;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::CRATE_VERSION;
use crate::error::TerminalError;

/// Default value injected into `TERM` for all PTY sessions.
pub const DEFAULT_TERM: &str = "xterm-256color";

/// Default value injected into `TERM_PROGRAM` for all PTY sessions.
pub const DEFAULT_TERM_PROGRAM: &str = "KubeHorizon";

/// Header marker written into generated bash/zsh init scripts (matches upstream OpenLens v6.5.0).
pub const LENS_INITSCRIPT_HEADER: &str = "# lens-initscript v3";

/// Supported login shell families for environment-preserving initialization wrappers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellKind {
    /// GNU Bash (`--init-file <temp>/.bash_set_path`).
    Bash,
    /// Zsh (`--login` with private `ZDOTDIR/.zlogin`).
    Zsh,
    /// Fish (`--login --init-command ...`).
    Fish,
    /// Windows PowerShell / PowerShell Core (`-NoExit -command ...`).
    PowerShell,
    /// POSIX `sh` (`dash`, `ash`, `sh`) or unrecognized shell (no extra wrapper flags).
    PosixSh,
}

impl ShellKind {
    /// Infers [`ShellKind`] from a shell executable path or name.
    #[must_use]
    pub fn from_path(shell_path: &str) -> Self {
        let trimmed = shell_path.trim();
        let basename = trimmed
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        let stem = basename.strip_suffix(".exe").unwrap_or(&basename);
        match stem {
            "bash" => Self::Bash,
            "zsh" => Self::Zsh,
            "fish" => Self::Fish,
            "powershell" | "pwsh" => Self::PowerShell,
            _ => Self::PosixSh,
        }
    }
}

/// Configuration for building a sanitized terminal process environment via [`build_terminal_env`].
#[derive(Debug, Clone, Default)]
pub struct TerminalEnvConfig {
    /// Optional explicit base environment map. When `None`, inherits `std::env::vars()`.
    pub base_env: Option<BTreeMap<String, String>>,
    /// Cluster temporary kubeconfig file path to inject into `KUBECONFIG`.
    pub kubeconfig_path: Option<PathBuf>,
    /// Directory containing the resolved `kubectl` binary (prepended first to `PATH`).
    pub kubectl_dir: Option<PathBuf>,
    /// Optional directory containing the `helm` binary (prepended after `kubectl_dir`).
    pub helm_dir: Option<PathBuf>,
    /// Additional directories to prepend to `PATH` (in order, after `kubectl_dir` & `helm_dir`).
    pub extra_path_dirs: Vec<PathBuf>,
    /// Optional HTTPS proxy URL injected into `HTTPS_PROXY`.
    pub https_proxy: Option<String>,
    /// Resolved shell executable path (written to `PTYSHELL` and `SHELL`).
    pub shell_path: Option<String>,
    /// Private temporary `ZDOTDIR` containing `.zlogin` when spawning `zsh`.
    pub zsh_init_dir: Option<PathBuf>,
    /// Optional override for `TERM_PROGRAM` (defaults to `"KubeHorizon"`).
    pub term_program: Option<String>,
    /// Optional override for `TERM_PROGRAM_VERSION` (defaults to [`CRATE_VERSION`]).
    pub term_program_version: Option<String>,
    /// Extra environment variable overrides applied after defaults.
    pub extra_env: BTreeMap<String, String>,
    /// Override Windows-specific env handling (`LENS_SESSION`, `WSLENV`); defaults to `cfg!(windows)`.
    pub windows_env: Option<bool>,
}

/// Removes all host `KUBECONFIG*` environment variables (case-insensitive prefix match).
///
/// Strips exact `KUBECONFIG`, mixed-case variants (`kubeconfig`, `kUbeconfig`), and any
/// `KUBECONFIG_*` host entries while leaving all unrelated variables untouched.
pub fn clear_kubeconfig_env_vars(env: &mut BTreeMap<String, String>) {
    env.retain(|key, _| !key.to_ascii_lowercase().starts_with("kubeconfig"));
}

/// Ensures `"localhost"` and `"127.0.0.1"` appear deduplicated at the front of `NO_PROXY`,
/// preserving any remaining user-configured entries in original order.
#[must_use]
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" {
                continue;
            }
            if !entries.iter().any(|existing_entry| existing_entry == trimmed) {
                entries.push(trimmed.to_string());
            }
        }
    }
    entries.join(",")
}

/// Collects all case-variants of `NO_PROXY` (`NO_PROXY`, `no_proxy`, `No_Proxy`, ...) from
/// `base_env` (or host `std::env::vars()` when `None`) and merges them via [`merge_no_proxy`].
pub(crate) fn merge_no_proxy_from_env(base_env: Option<&BTreeMap<String, String>>) -> String {
    let mut parts = Vec::new();
    match base_env {
        Some(base) => {
            if let Some(upper) = base.get("NO_PROXY") {
                parts.push(upper.clone());
            }
            if let Some(lower) = base.get("no_proxy") {
                parts.push(lower.clone());
            }
            for (key, value) in base {
                if key != "NO_PROXY" && key != "no_proxy" && key.eq_ignore_ascii_case("NO_PROXY") {
                    parts.push(value.clone());
                }
            }
        }
        None => {
            let mut upper = None;
            let mut lower = None;
            let mut others = Vec::new();
            for (key, value) in std::env::vars() {
                if key == "NO_PROXY" {
                    upper = Some(value);
                } else if key == "no_proxy" {
                    lower = Some(value);
                } else if key.eq_ignore_ascii_case("NO_PROXY") {
                    others.push((key, value));
                }
            }
            others.sort_by(|a, b| a.0.cmp(&b.0));
            if let Some(val) = upper {
                parts.push(val);
            }
            if let Some(val) = lower {
                parts.push(val);
            }
            for (_, val) in others {
                parts.push(val);
            }
        }
    }
    let combined = (!parts.is_empty()).then(|| parts.join(","));
    merge_no_proxy(combined.as_deref())
}

/// Collects deduplicated, non-empty directories to prepend to `PATH`.
pub(crate) fn collect_prepend_path_dirs(
    kubectl_dir: Option<&Path>,
    helm_dir: Option<&Path>,
    extra_path_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |candidate: &Path| {
        if !candidate.as_os_str().is_empty() && !dirs.iter().any(|d| d == candidate) {
            dirs.push(candidate.to_path_buf());
        }
    };

    if let Some(dir) = kubectl_dir {
        push_unique(dir);
    }
    if let Some(dir) = helm_dir {
        push_unique(dir);
    }
    for dir in extra_path_dirs {
        push_unique(dir);
    }
    dirs
}

/// Builds a sanitized environment map for a local/cluster PTY terminal or `kubectl` subprocess.
///
/// Guarantees:
/// - All host `KUBECONFIG*` variables (any case) are stripped via [`clear_kubeconfig_env_vars`].
/// - `DEBUG` is removed so host debug flags do not leak into interactive shells.
/// - `KUBECONFIG` is set when `config.kubeconfig_path` is provided and non-empty.
/// - Non-empty `kubectl_dir`, `helm_dir`, and `extra_path_dirs` are prepended to `PATH` via
///   `std::env::join_paths` without producing empty `::` segments.
/// - `NO_PROXY` always starts with deduplicated `localhost,127.0.0.1`.
/// - `HTTPS_PROXY` is set when non-empty.
/// - `TERM=xterm-256color`, `TERM_PROGRAM`, `TERM_PROGRAM_VERSION`, `PTYPID`, and `PTYSHELL`
///   are populated cleanly.
#[must_use]
pub fn build_terminal_env(config: &TerminalEnvConfig) -> BTreeMap<String, String> {
    let mut env = match &config.base_env {
        Some(base) => base.clone(),
        None => std::env::vars().collect(),
    };

    clear_kubeconfig_env_vars(&mut env);
    env.remove("DEBUG");

    // Set isolated cluster kubeconfig if provided.
    if let Some(kc_path) = &config.kubeconfig_path {
        let kc_str = kc_path.to_string_lossy();
        if !kc_str.trim().is_empty() {
            env.insert("KUBECONFIG".to_string(), kc_str.into_owned());
        }
    }

    // Prepend non-empty tool directories to PATH without emitting empty segments (`::`),
    // collapsing any duplicate case-variants (e.g. `Path` alongside `PATH`).
    let prepend_dirs = collect_prepend_path_dirs(
        config.kubectl_dir.as_deref(),
        config.helm_dir.as_deref(),
        &config.extra_path_dirs,
    );
    let mut existing_path_value = env.remove("PATH").unwrap_or_default();
    let other_path_keys: Vec<String> = env
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("PATH"))
        .cloned()
        .collect();
    for key in other_path_keys {
        if let Some(val) = env.remove(&key)
            && existing_path_value.is_empty()
        {
            existing_path_value = val;
        }
    }

    let mut path_entries = prepend_dirs;
    for existing in std::env::split_paths(&existing_path_value) {
        if !existing.as_os_str().is_empty() {
            path_entries.push(existing);
        }
    }
    if !path_entries.is_empty() {
        if let Ok(joined) = std::env::join_paths(&path_entries) {
            env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
        } else {
            let fallback_sep = if cfg!(windows) { ";" } else { ":" };
            let fallback = path_entries
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(fallback_sep);
            env.insert("PATH".to_string(), fallback);
        }
    }

    // Merge and deduplicate ALL case-variants of `NO_PROXY` (`NO_PROXY`, `no_proxy`, `No_Proxy`,
    // ...), collapse mixed-case variants, set canonical `NO_PROXY`, and sync lowercase `no_proxy`
    // if present.
    let has_lower_no_proxy = env.contains_key("no_proxy");
    let mut no_proxy_parts = Vec::new();
    if let Some(upper) = env.remove("NO_PROXY") {
        no_proxy_parts.push(upper);
    }
    if let Some(lower) = env.remove("no_proxy") {
        no_proxy_parts.push(lower);
    }
    let other_no_proxy_keys: Vec<String> = env
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("NO_PROXY"))
        .cloned()
        .collect();
    for key in other_no_proxy_keys {
        if let Some(val) = env.remove(&key) {
            no_proxy_parts.push(val);
        }
    }
    let combined_no_proxy = (!no_proxy_parts.is_empty()).then(|| no_proxy_parts.join(","));
    let merged_no_proxy = merge_no_proxy(combined_no_proxy.as_deref());
    env.insert("NO_PROXY".to_string(), merged_no_proxy.clone());
    if has_lower_no_proxy {
        env.insert("no_proxy".to_string(), merged_no_proxy);
    }

    // Optional HTTPS_PROXY: remove all case-variants (`Https_Proxy`, stale `https_proxy`, etc.),
    // set canonical `HTTPS_PROXY`, and sync lowercase `https_proxy` if host env had it (preventing
    // Go `net/http` / `curl` from routing to a stale lowercase `https_proxy`).
    if let Some(proxy) = &config.https_proxy {
        let trimmed = proxy.trim();
        if !trimmed.is_empty() {
            let has_lower_https_proxy = env.contains_key("https_proxy");
            let https_proxy_keys: Vec<String> = env
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("HTTPS_PROXY"))
                .cloned()
                .collect();
            for key in https_proxy_keys {
                env.remove(&key);
            }
            env.insert("HTTPS_PROXY".to_string(), trimmed.to_string());
            if has_lower_https_proxy {
                env.insert("https_proxy".to_string(), trimmed.to_string());
            }
        }
    }

    // Terminal identity variables.
    env.insert("TERM".to_string(), DEFAULT_TERM.to_string());
    env.insert(
        "TERM_PROGRAM".to_string(),
        config
            .term_program
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_TERM_PROGRAM)
            .to_string(),
    );
    env.insert(
        "TERM_PROGRAM_VERSION".to_string(),
        config
            .term_program_version
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(CRATE_VERSION)
            .to_string(),
    );
    env.insert("PTYPID".to_string(), std::process::id().to_string());

    if let Some(shell) = &config.shell_path {
        let trimmed = shell.trim();
        if !trimmed.is_empty() {
            env.insert("PTYSHELL".to_string(), trimmed.to_string());
            env.insert("SHELL".to_string(), trimmed.to_string());
        }
    }

    // Zsh init wrapper variables (`ZDOTDIR`, `OLD_ZDOTDIR`, `DISABLE_AUTO_UPDATE`).
    if let Some(zdotdir) = &config.zsh_init_dir
        && !zdotdir.as_os_str().is_empty()
    {
        let old_zdotdir = env
            .get("ZDOTDIR")
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .or_else(|| env.get("HOME").filter(|s| !s.trim().is_empty()).cloned());
        if let Some(old) = old_zdotdir {
            env.insert("OLD_ZDOTDIR".to_string(), old);
        }
        env.insert(
            "ZDOTDIR".to_string(),
            zdotdir.to_string_lossy().into_owned(),
        );
        env.insert("DISABLE_AUTO_UPDATE".to_string(), "true".to_string());
    }

    // Windows / WSL session forwarding variables.
    if config.windows_env.unwrap_or(cfg!(windows)) {
        env.insert("LENS_SESSION".to_string(), "true".to_string());
        let wsl_addition = "KUBECONFIG/up:LENS_SESSION/u";
        let updated_wslenv = match env.get("WSLENV").map(|s| s.trim()) {
            Some(existing) if !existing.is_empty() => {
                if existing.contains(wsl_addition) {
                    existing.to_string()
                } else {
                    format!("{existing}:{wsl_addition}")
                }
            }
            _ => wsl_addition.to_string(),
        };
        env.insert("WSLENV".to_string(), updated_wslenv);
    }

    // Caller / extension overrides applied last.
    for (key, value) in &config.extra_env {
        env.insert(key.clone(), value.clone());
    }

    env
}

/// Checks whether a filesystem path exists, is a regular file, and is executable.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (metadata.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolves the login shell path and [`ShellKind`] using an injectable environment lookup closure
/// (avoiding `unsafe` global environment mutation in Rust 2024 tests).
///
/// Priority order:
/// 1. `explicit_override` (non-empty)
/// 2. `user_prefs_shell` (`UserPreferences.shell`, non-empty)
/// 3. `$SHELL` environment variable (non-empty)
/// 4. Platform fallback: `/bin/bash` (if executable) -> `/bin/sh` on Unix; `%COMSPEC%` -> `powershell.exe` on Windows.
pub fn resolve_shell_with_env<F>(
    explicit_override: Option<&str>,
    user_prefs_shell: Option<&str>,
    env_lookup: F,
) -> (String, ShellKind)
where
    F: Fn(&str) -> Option<String>,
{
    let explicit = explicit_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(shell) = explicit {
        let kind = ShellKind::from_path(&shell);
        return (shell, kind);
    }

    let prefs_shell = user_prefs_shell
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(shell) = prefs_shell {
        let kind = ShellKind::from_path(&shell);
        return (shell, kind);
    }

    if let Some(env_shell) = env_lookup("SHELL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let kind = ShellKind::from_path(&env_shell);
        return (env_shell, kind);
    }

    #[cfg(windows)]
    {
        if let Some(comspec) = env_lookup("COMSPEC")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            let kind = ShellKind::from_path(&comspec);
            return (comspec, kind);
        }
        let fallback = "powershell.exe".to_string();
        let kind = ShellKind::from_path(&fallback);
        (fallback, kind)
    }

    #[cfg(not(windows))]
    {
        if is_executable_file(Path::new("/bin/bash")) {
            ("/bin/bash".to_string(), ShellKind::Bash)
        } else {
            ("/bin/sh".to_string(), ShellKind::PosixSh)
        }
    }
}

/// Resolves the login shell path and [`ShellKind`] from overrides, `UserPreferences.shell`, and host env.
#[must_use]
pub fn resolve_shell(
    explicit_override: Option<&str>,
    user_prefs_shell: Option<&str>,
) -> (String, ShellKind) {
    resolve_shell_with_env(explicit_override, user_prefs_shell, |key| {
        std::env::var(key).ok()
    })
}

/// Convenience helper resolving the login shell from an optional explicit override and [`UserPreferences`].
#[must_use]
pub fn resolve_shell_for_prefs(
    explicit_override: Option<&str>,
    prefs: &UserPreferences,
) -> (String, ShellKind) {
    resolve_shell(explicit_override, prefs.shell.as_deref())
}

/// Expands leading `"~"` or `"~/..."` (and `"~\\..."`) using an explicit home directory,
/// leaving `"~otheruser"` paths untouched.
#[must_use]
pub fn expand_tilde_with_home(input: &str, home: Option<&Path>) -> PathBuf {
    let trimmed = input.trim();
    if trimmed == "~" {
        return home
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(trimmed));
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home_dir) = home
    {
        let clean_rest = rest.trim_start_matches(['/', '\\']);
        return if clean_rest.is_empty() {
            home_dir.to_path_buf()
        } else {
            home_dir.join(clean_rest)
        };
    }
    PathBuf::from(trimmed)
}

/// Expands `"~"` / `"~/..."` using the current user's `$HOME` (`%USERPROFILE%` on Windows)
/// or [`BaseDirs::home_dir`].
#[must_use]
pub fn expand_tilde(input: &str) -> PathBuf {
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from)
        .or_else(|| BaseDirs::new().map(|b| b.home_dir().to_path_buf()));
    expand_tilde_with_home(input, home.as_deref())
}

fn is_existing_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Resolves the terminal working directory using an injectable environment lookup closure.
///
/// Fallback chain:
/// 1. `expand_tilde(configured_cwd)` (if `Some`, non-empty, and exists as a directory)
/// 2. `$HOME` (or `%USERPROFILE%` on Windows, if set and exists as a directory)
/// 3. Platform root (`/home` on Linux, `/Users` on macOS, `C:\` on Windows, if exists as a directory)
/// 4. `"."`
pub fn resolve_terminal_cwd_with_env<F>(configured_cwd: Option<&str>, env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let env_home = env_lookup("HOME")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_lookup("USERPROFILE").filter(|s| !s.trim().is_empty()))
        .map(PathBuf::from);
    resolve_terminal_cwd_inner(configured_cwd, env_home, None, default_platform_root())
}

/// Resolves the terminal working directory against the host environment and OS home directory.
///
/// Fallback chain:
/// 1. `expand_tilde(configured_cwd)`
/// 2. `$HOME` (or `%USERPROFILE%`)
/// 3. `directories::BaseDirs::home_dir()`
/// 4. Platform root (`/home` on Linux, `/Users` on macOS, `C:\` on Windows)
/// 5. `"."`
#[must_use]
pub fn resolve_terminal_cwd(configured_cwd: Option<&str>) -> PathBuf {
    let env_home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from);
    let os_home = BaseDirs::new().map(|b| b.home_dir().to_path_buf());
    resolve_terminal_cwd_inner(configured_cwd, env_home, os_home, default_platform_root())
}

fn default_platform_root() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Users"
    } else if cfg!(windows) {
        r"C:\"
    } else {
        "/home"
    }
}

pub(crate) fn resolve_terminal_cwd_inner(
    configured_cwd: Option<&str>,
    env_home: Option<PathBuf>,
    os_home: Option<PathBuf>,
    platform_root: &str,
) -> PathBuf {
    let tilde_home = env_home.as_deref().or(os_home.as_deref());

    if let Some(raw) = configured_cwd.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = expand_tilde_with_home(raw, tilde_home);
        if is_existing_dir(&candidate) {
            return candidate;
        }
    }

    if let Some(home) = env_home
        && is_existing_dir(&home)
    {
        return home;
    }

    if let Some(home) = os_home
        && is_existing_dir(&home)
    {
        return home;
    }

    let root = PathBuf::from(platform_root);
    if is_existing_dir(&root) {
        return root;
    }

    PathBuf::from(".")
}

/// Pure-std RAII temporary directory (`0o700` on Unix) used for private per-session shell init scripts.
///
/// Automatically deletes itself and all contained files when dropped.
#[derive(Debug)]
pub struct TempInitDir {
    path: PathBuf,
}

impl TempInitDir {
    /// Creates a new private temporary directory with prefix `kh-terminal-{prefix}-<uuid>`.
    pub fn new(prefix: &str) -> Result<Self, TerminalError> {
        let dir_name = format!("kh-terminal-{prefix}-{}", Uuid::new_v4().simple());
        let path = std::env::temp_dir().join(dir_name);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|err| TerminalError::Path {
            path: path.clone(),
            reason: err.to_string(),
        })?;
        Ok(Self { path })
    }

    /// Returns the path of this temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a private (`0o600` on Unix) file inside this temporary directory.
    pub fn write_private_file(&self, filename: &str, contents: &str) -> Result<PathBuf, TerminalError> {
        let file_path = self.path.join(filename);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            options.mode(0o600);
        }
        let mut file = options.open(&file_path).map_err(|err| TerminalError::Path {
            path: file_path.clone(),
            reason: err.to_string(),
        })?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
        Ok(file_path)
    }
}

impl Drop for TempInitDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Generated shell startup arguments, optional private init directory, and RAII cleanup guard.
#[derive(Debug)]
pub struct PreparedShellInit {
    /// Command-line arguments to pass when spawning the login shell.
    pub args: Vec<String>,
    /// Private `ZDOTDIR` path for `zsh` sessions (injected into env as `ZDOTDIR`).
    pub zsh_init_dir: Option<PathBuf>,
    /// Path to generated init script file (`.bash_set_path` or `.zlogin`), if any.
    pub init_file_path: Option<PathBuf>,
    /// Generated init script content (or inline command for `fish`/`powershell`).
    pub script_contents: Option<String>,
    /// RAII guard owning the temporary directory; deleted when dropped.
    pub temp_dir: Option<TempInitDir>,
}

/// POSIX single-quote escaping (`'` -> `'\''`) so spaces, `$`, backticks, and quotes are safe.
#[must_use]
pub fn posix_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Fish single-quote escaping (`\` -> `\\`, `'` -> `\'`).
fn fish_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// PowerShell single-quote escaping doubling all five PowerShell single-quote delimiters
/// (`'`, U+2018, U+2019, U+201A, U+201B).
fn powershell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Appends POSIX/bash/zsh-compatible `NO_PROXY` normalization that strips empty and whitespace
/// tokens, deduplicates `localhost`/`127.0.0.1` and user entries, and syncs lowercase `no_proxy`
/// when present.
fn append_posix_no_proxy_normalization(script: &mut String) {
    script.push_str("kh_np_out=\"localhost,127.0.0.1\"\n");
    script.push_str("kh_np_rest=\"${NO_PROXY:-},${no_proxy:-},\"\n");
    script.push_str("while test -n \"$kh_np_rest\"; do\n");
    script.push_str("  kh_np_item=\"${kh_np_rest%%,*}\"\n");
    script.push_str("  kh_np_rest=\"${kh_np_rest#*,}\"\n");
    script.push_str(
        "  while test \"${kh_np_item# }\" != \"$kh_np_item\" || test \"${kh_np_item#\t}\" != \"$kh_np_item\"; do\n",
    );
    script.push_str("    kh_np_item=\"${kh_np_item# }\"\n");
    script.push_str("    kh_np_item=\"${kh_np_item#\t}\"\n");
    script.push_str("  done\n");
    script.push_str(
        "  while test \"${kh_np_item% }\" != \"$kh_np_item\" || test \"${kh_np_item%\t}\" != \"$kh_np_item\"; do\n",
    );
    script.push_str("    kh_np_item=\"${kh_np_item% }\"\n");
    script.push_str("    kh_np_item=\"${kh_np_item%\t}\"\n");
    script.push_str("  done\n");
    script.push_str("  case \"$kh_np_item\" in\n");
    script.push_str("    \"\"|[Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]|127.0.0.1) ;;\n");
    script.push_str("    *)\n");
    script.push_str("      case \",$kh_np_out,\" in\n");
    script.push_str("        *,\"$kh_np_item\",*) ;;\n");
    script.push_str("        *) kh_np_out=\"$kh_np_out,$kh_np_item\" ;;\n");
    script.push_str("      esac\n");
    script.push_str("      ;;\n");
    script.push_str("  esac\n");
    script.push_str("done\n");
    script.push_str("NO_PROXY=\"$kh_np_out\"\n");
    script.push_str("export NO_PROXY\n");
    script.push_str("if test -n \"${no_proxy+x}\"; then\n");
    script.push_str("  no_proxy=\"$NO_PROXY\"\n");
    script.push_str("  export no_proxy\n");
    script.push_str("fi\n");
    script.push_str("unset kh_np_out kh_np_rest kh_np_item\n");
}

/// Captures `$KUBECONFIG` safely under `set -u` and clears whitespace-only values to `""`
/// so profile-restoration logic matches [`build_terminal_env`]'s `.trim().is_empty()` check.
fn append_posix_capture_kubeconfig(script: &mut String) {
    script.push_str("tempkubeconfig=\"${KUBECONFIG:-}\"\n");
    script.push_str("kh_kc_check=\"$tempkubeconfig\"\n");
    script.push_str("while test \"${kh_kc_check#[[:space:]]}\" != \"$kh_kc_check\"; do\n");
    script.push_str("  kh_kc_check=\"${kh_kc_check#[[:space:]]}\"\n");
    script.push_str("done\n");
    script.push_str("if test -z \"$kh_kc_check\"; then\n");
    script.push_str("  tempkubeconfig=\"\"\n");
    script.push_str("fi\n");
    script.push_str("unset kh_kc_check\n");
}

/// Generates the `# lens-initscript v3` bash init file body.
#[must_use]
pub fn render_bash_init_script(prepend_dirs: &[PathBuf]) -> String {
    let mut script = String::new();
    script.push_str(LENS_INITSCRIPT_HEADER);
    script.push('\n');
    append_posix_capture_kubeconfig(&mut script);
    script.push_str("test -f \"/etc/profile\" && . \"/etc/profile\"\n");
    script.push_str("if test -f \"$HOME/.bash_profile\"; then\n");
    script.push_str("  . \"$HOME/.bash_profile\"\n");
    script.push_str("elif test -f \"$HOME/.bash_login\"; then\n");
    script.push_str("  . \"$HOME/.bash_login\"\n");
    script.push_str("elif test -f \"$HOME/.profile\"; then\n");
    script.push_str("  . \"$HOME/.profile\"\n");
    script.push_str("fi\n");

    let non_empty: Vec<String> = prepend_dirs
        .iter()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if !non_empty.is_empty() {
        let joined = non_empty.join(":");
        script.push_str("export PATH=");
        script.push_str(&posix_single_quote(&joined));
        script.push_str("\"${PATH:+:$PATH}\"\n");
    }

    script.push_str("if test -n \"$tempkubeconfig\"; then\n");
    script.push_str("  export KUBECONFIG=\"$tempkubeconfig\"\n");
    script.push_str("else\n");
    script.push_str("  unset KUBECONFIG\n");
    script.push_str("fi\n");
    append_posix_no_proxy_normalization(&mut script);
    script.push_str("unset tempkubeconfig\n");
    script
}

/// Generates the `# lens-initscript v3` zsh `.zlogin` init file body.
#[must_use]
pub fn render_zsh_init_script(prepend_dirs: &[PathBuf]) -> String {
    let mut script = String::new();
    script.push_str(LENS_INITSCRIPT_HEADER);
    script.push('\n');
    append_posix_capture_kubeconfig(&mut script);
    script.push_str("if test -n \"$OLD_ZDOTDIR\"; then\n");
    script.push_str("  export ZDOTDIR=\"$OLD_ZDOTDIR\"\n");
    script.push_str("  test -f \"$OLD_ZDOTDIR/.zshenv\" && . \"$OLD_ZDOTDIR/.zshenv\"\n");
    script.push_str("  test -f \"$OLD_ZDOTDIR/.zprofile\" && . \"$OLD_ZDOTDIR/.zprofile\"\n");
    script.push_str("  test -f \"$OLD_ZDOTDIR/.zlogin\" && . \"$OLD_ZDOTDIR/.zlogin\"\n");
    script.push_str("  test -f \"$OLD_ZDOTDIR/.zshrc\" && . \"$OLD_ZDOTDIR/.zshrc\"\n");
    script.push_str("else\n");
    script.push_str("  unset ZDOTDIR\n");
    script.push_str("fi\n");

    let non_empty: Vec<String> = prepend_dirs
        .iter()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if !non_empty.is_empty() {
        let joined = non_empty.join(":");
        script.push_str("export PATH=");
        script.push_str(&posix_single_quote(&joined));
        script.push_str("\"${PATH:+:$PATH}\"\n");
    }

    script.push_str("if test -n \"$tempkubeconfig\"; then\n");
    script.push_str("  export KUBECONFIG=\"$tempkubeconfig\"\n");
    script.push_str("else\n");
    script.push_str("  unset KUBECONFIG\n");
    script.push_str("fi\n");
    append_posix_no_proxy_normalization(&mut script);
    script.push_str("unset tempkubeconfig\n");
    script.push_str("unset OLD_ZDOTDIR\n");
    script
}

/// Generates the inline `--init-command` payload for `fish`.
#[must_use]
pub fn render_fish_init_command(
    prepend_dirs: &[PathBuf],
    kubeconfig_path: Option<&Path>,
    no_proxy: &str,
) -> String {
    let mut parts = Vec::new();
    let non_empty: Vec<String> = prepend_dirs
        .iter()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| fish_single_quote(&p.to_string_lossy()))
        .collect();
    if !non_empty.is_empty() {
        parts.push(format!("set -gx PATH {} $PATH", non_empty.join(" ")));
    }
    match kubeconfig_path
        .map(|kc| kc.to_string_lossy())
        .filter(|s| !s.trim().is_empty())
    {
        Some(kc) => {
            parts.push(format!("set -gx KUBECONFIG {}", fish_single_quote(&kc)));
        }
        None => {
            parts.push("set -e KUBECONFIG".to_string());
        }
    }
    parts.push(format!("set -gx NO_PROXY {}", fish_single_quote(no_proxy)));
    parts.push("if set -q no_proxy; set -gx no_proxy \"$NO_PROXY\"; end".to_string());
    parts.join("; ")
}

/// Generates the inline `-command` payload for `powershell` / `pwsh`.
#[must_use]
pub fn render_powershell_init_command(
    prepend_dirs: &[PathBuf],
    kubeconfig_path: Option<&Path>,
    no_proxy: &str,
) -> String {
    let mut statements = Vec::new();
    let non_empty: Vec<String> = prepend_dirs
        .iter()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if !non_empty.is_empty() {
        let joined = format!("{};", non_empty.join(";"));
        statements.push(format!(
            "$Env:PATH = {} + $Env:PATH",
            powershell_single_quote(&joined)
        ));
    }
    match kubeconfig_path
        .map(|kc| kc.to_string_lossy())
        .filter(|s| !s.trim().is_empty())
    {
        Some(kc) => {
            statements.push(format!(
                "$Env:KUBECONFIG = {}",
                powershell_single_quote(&kc)
            ));
        }
        None => {
            statements.push("Remove-Item Env:KUBECONFIG -ErrorAction SilentlyContinue".to_string());
        }
    }
    statements.push(format!(
        "$Env:NO_PROXY = {}",
        powershell_single_quote(no_proxy)
    ));
    format!("& {{ {} }}", statements.join("; "))
}

/// Prepares shell-specific init files (owned by RAII [`TempInitDir`]) and spawn arguments
/// so login profile scripts cannot clobber `PATH`, `KUBECONFIG`, or `NO_PROXY`.
pub fn prepare_shell_init(
    shell_kind: ShellKind,
    prepend_dirs: &[PathBuf],
    kubeconfig_path: Option<&Path>,
    no_proxy: &str,
) -> Result<PreparedShellInit, TerminalError> {
    match shell_kind {
        ShellKind::Bash => {
            let temp_dir = TempInitDir::new("bash")?;
            let script = render_bash_init_script(prepend_dirs);
            let init_file = temp_dir.write_private_file(".bash_set_path", &script)?;
            let args = vec![
                "--init-file".to_string(),
                init_file.to_string_lossy().into_owned(),
            ];
            Ok(PreparedShellInit {
                args,
                zsh_init_dir: None,
                init_file_path: Some(init_file),
                script_contents: Some(script),
                temp_dir: Some(temp_dir),
            })
        }
        ShellKind::Zsh => {
            let temp_dir = TempInitDir::new("zsh")?;
            let script = render_zsh_init_script(prepend_dirs);
            let init_file = temp_dir.write_private_file(".zlogin", &script)?;
            let zdotdir = temp_dir.path().to_path_buf();
            Ok(PreparedShellInit {
                args: vec!["--login".to_string()],
                zsh_init_dir: Some(zdotdir),
                init_file_path: Some(init_file),
                script_contents: Some(script),
                temp_dir: Some(temp_dir),
            })
        }
        ShellKind::Fish => {
            let cmd = render_fish_init_command(prepend_dirs, kubeconfig_path, no_proxy);
            Ok(PreparedShellInit {
                args: vec![
                    "--login".to_string(),
                    "--init-command".to_string(),
                    cmd.clone(),
                ],
                zsh_init_dir: None,
                init_file_path: None,
                script_contents: Some(cmd),
                temp_dir: None,
            })
        }
        ShellKind::PowerShell => {
            let cmd = render_powershell_init_command(prepend_dirs, kubeconfig_path, no_proxy);
            Ok(PreparedShellInit {
                args: vec!["-NoExit".to_string(), "-command".to_string(), cmd.clone()],
                zsh_init_dir: None,
                init_file_path: None,
                script_contents: Some(cmd),
                temp_dir: None,
            })
        }
        ShellKind::PosixSh => Ok(PreparedShellInit {
            args: Vec::new(),
            zsh_init_dir: None,
            init_file_path: None,
            script_contents: None,
            temp_dir: None,
        }),
    }
}
