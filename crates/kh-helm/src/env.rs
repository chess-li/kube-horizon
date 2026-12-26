//! Helm CLI configuration, `helm env` parsing, sanitized subprocess execution,
//! input validators, and `0o600` RAII temporary values files.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::error::{
    HelmError, extract_proxy_userinfo_secrets, extract_single_url_secrets,
    extract_url_userinfo_secrets, has_scheme_prefix, redact_cli_args, redact_proxy_url,
    redact_secrets, redact_single_url,
};
use crate::repos::PUBLIC_HELM_REPOS_URL;

/// Default timeout for fetching the curated Artifact Hub public repository list (10 seconds).
pub const DEFAULT_PUBLIC_REPOS_TIMEOUT_SECS: u64 = 10;

/// Default timeout for `helm` CLI subprocess execution (120 seconds).
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 120;

/// Default maximum captured bytes per subprocess stream (`stdout` / `stderr`: 32 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum length for newly installed Helm release names (OpenLens UI parity: 50 chars).
pub const MAX_RELEASE_NAME_LEN: usize = 50;

/// Maximum length accepted by the `helm` CLI itself for existing release names (53 chars).
pub const MAX_HELM_CLI_RELEASE_NAME_LEN: usize = 53;

/// Configuration for [`crate::HelmService`].
#[derive(Clone, PartialEq, Eq)]
pub struct HelmConfig {
    /// Optional explicit path to the `helm` binary. When `None`, resolves `"helm"` via `PATH`.
    pub helm_binary: Option<PathBuf>,
    /// Optional override for `HELM_REPOSITORY_CONFIG` (path to `repositories.yaml`).
    pub repository_config: Option<PathBuf>,
    /// Optional override for `HELM_REPOSITORY_CACHE` (directory holding `<repo>-index.yaml`).
    pub repository_cache: Option<PathBuf>,
    /// Optional HTTPS proxy URL applied to `helm` subprocesses and Artifact Hub HTTP fetches.
    pub https_proxy: Option<String>,
    /// Allow untrusted TLS certificates when fetching public Helm repositories over HTTPS.
    pub allow_untrusted_cas: bool,
    /// URL for the Artifact Hub curated public Helm repositories JSON feed.
    pub public_repos_url: String,
    /// HTTP timeout when fetching [`Self::public_repos_url`].
    pub public_repos_timeout: Duration,
    /// Automatically bootstrap the default `bitnami` repo when 0 repositories exist (EC#14).
    pub auto_bootstrap_bitnami: bool,
    /// Maximum runtime allowed for each `helm` CLI subprocess.
    pub command_timeout: Duration,
    /// Maximum bytes captured from each subprocess output stream (`stdout` and `stderr`).
    pub max_output_bytes: usize,
}

impl Default for HelmConfig {
    fn default() -> Self {
        Self {
            helm_binary: None,
            repository_config: None,
            repository_cache: None,
            https_proxy: None,
            allow_untrusted_cas: false,
            public_repos_url: PUBLIC_HELM_REPOS_URL.to_string(),
            public_repos_timeout: Duration::from_secs(DEFAULT_PUBLIC_REPOS_TIMEOUT_SECS),
            auto_bootstrap_bitnami: true,
            command_timeout: Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

impl HelmConfig {
    /// Builds a [`HelmConfig`] inheriting proxy and TLS settings from [`kh_core::UserPreferences`].
    #[must_use]
    pub fn from_user_preferences(prefs: &kh_core::UserPreferences) -> Self {
        let https_proxy = prefs
            .https_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        Self {
            https_proxy,
            allow_untrusted_cas: prefs.allow_untrusted_cas,
            ..Self::default()
        }
    }

    /// Returns the effective `helm` executable path (`helm_binary` or `"helm"`).
    #[must_use]
    pub fn effective_binary(&self) -> PathBuf {
        self.helm_binary
            .clone()
            .unwrap_or_else(|| PathBuf::from("helm"))
    }
}

impl fmt::Debug for HelmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_proxy = self.https_proxy.as_deref().map(redact_proxy_url);
        f.debug_struct("HelmConfig")
            .field("helm_binary", &self.helm_binary)
            .field("repository_config", &self.repository_config)
            .field("repository_cache", &self.repository_cache)
            .field("https_proxy", &redacted_proxy)
            .field("allow_untrusted_cas", &self.allow_untrusted_cas)
            .field("public_repos_url", &redact_single_url(&self.public_repos_url))
            .field("public_repos_timeout", &self.public_repos_timeout)
            .field("auto_bootstrap_bitnami", &self.auto_bootstrap_bitnami)
            .field("command_timeout", &self.command_timeout)
            .field("max_output_bytes", &self.max_output_bytes)
            .finish()
    }
}

/// Parsed output of `helm env`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmEnv {
    /// Path to Helm's `repositories.yaml` (`HELM_REPOSITORY_CONFIG`).
    pub repository_config: Option<PathBuf>,
    /// Directory containing `<repo>-index.yaml` files (`HELM_REPOSITORY_CACHE`).
    pub repository_cache: Option<PathBuf>,
    /// Path to OCI registry config (`HELM_REGISTRY_CONFIG`).
    pub registry_config: Option<PathBuf>,
    /// Helm cache home (`HELM_CACHE_HOME`).
    pub cache_home: Option<PathBuf>,
    /// Helm config home (`HELM_CONFIG_HOME`).
    pub config_home: Option<PathBuf>,
    /// Helm data home (`HELM_DATA_HOME`).
    pub data_home: Option<PathBuf>,
    /// Helm plugins directory (`HELM_PLUGINS`).
    pub plugins: Option<PathBuf>,
    /// All raw key/value pairs emitted by `helm env`.
    pub raw: BTreeMap<String, String>,
}

/// Parses stdout emitted by `helm env`.
///
/// Helm formats each variable as `KEY="VALUE"` with **no backslash escaping** of internal
/// `"`, `\`, `'`, or `=`. This parser splits on the first `=` and strips at most one outer
/// matching quote pair (`"` or `'`) without backslash-unescaping.
#[must_use]
pub fn parse_helm_env(stdout: &str) -> HelmEnv {
    let mut raw = BTreeMap::new();

    for line in stdout.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }

        let value = raw_val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw_val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(raw_val);

        raw.insert(key.to_string(), value.to_string());
    }

    let opt_path = |key: &str| -> Option<PathBuf> {
        raw.get(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };

    HelmEnv {
        repository_config: opt_path("HELM_REPOSITORY_CONFIG"),
        repository_cache: opt_path("HELM_REPOSITORY_CACHE"),
        registry_config: opt_path("HELM_REGISTRY_CONFIG"),
        cache_home: opt_path("HELM_CACHE_HOME"),
        config_home: opt_path("HELM_CONFIG_HOME"),
        data_home: opt_path("HELM_DATA_HOME"),
        plugins: opt_path("HELM_PLUGINS"),
        raw,
    }
}

/// Builds the isolated environment passed to every `helm` subprocess.
pub(crate) fn build_sanitized_env(
    config: &HelmConfig,
    kubeconfig: Option<&Path>,
) -> Vec<(OsString, OsString)> {
    build_sanitized_env_from_iter(std::env::vars_os(), config, kubeconfig)
}

/// Pure testable core for building sanitized `helm` subprocess environment variables.
pub(crate) fn build_sanitized_env_from_iter<I>(
    base_env: I,
    config: &HelmConfig,
    kubeconfig: Option<&Path>,
) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let custom_https_proxy = config
        .https_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut env_pairs: Vec<(OsString, OsString)> = Vec::new();
    let mut existing_no_proxy_raw: Vec<String> = Vec::new();

    for (key, val) in base_env {
        let lower = key.to_string_lossy().to_ascii_lowercase();

        // Strip ALL host KUBECONFIG*, HELM_KUBE*, and HELM_NAMESPACE variables to prevent
        // ambient shell settings from hijacking isolated cluster operations.
        if lower.starts_with("kubeconfig")
            || lower.starts_with("helm_kube")
            || lower == "helm_namespace"
        {
            continue;
        }

        if lower == "no_proxy" {
            if let Some(s) = val.to_str() {
                existing_no_proxy_raw.push(s.to_string());
            }
            continue;
        }

        if config.repository_config.is_some() && lower == "helm_repository_config" {
            continue;
        }

        if config.repository_cache.is_some() && lower == "helm_repository_cache" {
            continue;
        }

        if custom_https_proxy.is_some() && lower == "https_proxy" {
            continue;
        }

        env_pairs.push((key, val));
    }

    let merged_no_proxy = merge_no_proxy(&existing_no_proxy_raw);
    env_pairs.push((OsString::from("NO_PROXY"), OsString::from(&merged_no_proxy)));
    env_pairs.push((OsString::from("no_proxy"), OsString::from(&merged_no_proxy)));

    if let Some(proxy) = custom_https_proxy {
        env_pairs.push((OsString::from("HTTPS_PROXY"), OsString::from(proxy)));
        env_pairs.push((OsString::from("https_proxy"), OsString::from(proxy)));
    }

    if let Some(repo_cfg) = &config.repository_config {
        env_pairs.push((
            OsString::from("HELM_REPOSITORY_CONFIG"),
            repo_cfg.as_os_str().to_os_string(),
        ));
    }

    if let Some(repo_cache) = &config.repository_cache {
        env_pairs.push((
            OsString::from("HELM_REPOSITORY_CACHE"),
            repo_cache.as_os_str().to_os_string(),
        ));
    }

    if let Some(kc) = kubeconfig {
        env_pairs.push((OsString::from("KUBECONFIG"), kc.as_os_str().to_os_string()));
    }

    env_pairs
}

/// Merges comma-separated `NO_PROXY` lists, deduplicating case-insensitively while preserving
/// order and guaranteeing that `"localhost"` and `"127.0.0.1"` are always present.
pub(crate) fn merge_no_proxy(existing: &[String]) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw in existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if seen.insert(lower) {
                entries.push(trimmed.to_string());
            }
        }
    }

    for required in ["localhost", "127.0.0.1"] {
        if seen.insert(required.to_string()) {
            entries.push(required.to_string());
        }
    }

    entries.join(",")
}

/// Internal error classification while reading bounded subprocess streams.
enum StreamFailure {
    Overflow,
    Io(std::io::Error),
}

async fn read_bounded<R: AsyncRead + Unpin>(
    reader: Option<R>,
    max_bytes: usize,
) -> Result<Vec<u8>, StreamFailure> {
    let Some(reader) = reader else {
        return Ok(Vec::new());
    };

    let limit_plus_one = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(limit_plus_one)
        .read_to_end(&mut buf)
        .await
        .map_err(StreamFailure::Io)?;

    if buf.len() > max_bytes {
        return Err(StreamFailure::Overflow);
    }

    Ok(buf)
}

/// Runs `helm` directly (without any shell) with sanitized environment, bounded stream capture,
/// timeout enforcement, and secret redaction.
pub(crate) async fn exec_helm(
    config: &HelmConfig,
    args: &[String],
    kubeconfig: Option<&Path>,
    extra_secrets: &[&str],
) -> Result<String, HelmError> {
    exec_helm_with_stdin(config, args, kubeconfig, None, extra_secrets).await
}

/// Extracts any embedded URL or schemeless proxy userinfo secrets from `config.https_proxy`
/// and `config.public_repos_url`.
pub(crate) fn collect_config_url_secrets(config: &HelmConfig) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(proxy) = config.https_proxy.as_deref() {
        secrets.extend(extract_proxy_userinfo_secrets(proxy));
    }
    secrets.extend(extract_single_url_secrets(&config.public_repos_url));
    secrets
}

/// Runs `helm` directly (without any shell), optionally piping `stdin_bytes` and immediately
/// closing stdin (e.g. for `--password-stdin`).
pub(crate) async fn exec_helm_with_stdin(
    config: &HelmConfig,
    args: &[String],
    kubeconfig: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    extra_secrets: &[&str],
) -> Result<String, HelmError> {
    let binary = config.effective_binary();
    validate_binary_path(&binary)?;

    let mut extracted_secrets = collect_config_url_secrets(config);
    for arg in args {
        if has_scheme_prefix(arg.trim()) {
            extracted_secrets.extend(extract_single_url_secrets(arg));
        } else if arg.contains("://") {
            extracted_secrets.extend(extract_url_userinfo_secrets(arg));
        }
    }
    let mut combined_secrets: Vec<&str> =
        Vec::with_capacity(extra_secrets.len() + extracted_secrets.len());
    combined_secrets.extend_from_slice(extra_secrets);
    combined_secrets.extend(extracted_secrets.iter().map(String::as_str));

    let env_pairs = build_sanitized_env(config, kubeconfig);
    let redacted_args = redact_cli_args(args, &combined_secrets);
    let program_display = binary.to_string_lossy().into_owned();

    tracing::debug!(
        program = %program_display,
        args = ?redacted_args,
        has_kubeconfig = kubeconfig.is_some(),
        "executing helm subprocess"
    );

    let mut cmd = Command::new(&binary);
    cmd.args(args)
        .env_clear()
        .envs(env_pairs)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            HelmError::BinaryNotFound {
                binary: binary.clone(),
            }
        } else {
            HelmError::Io {
                path: binary.clone(),
                source,
            }
        }
    })?;

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let max_output_bytes = config.max_output_bytes;

    let run_fut = async {
        let write_stdin = async {
            if let (Some(mut pipe), Some(payload)) = (stdin_pipe, stdin_bytes) {
                if let Err(err) = pipe.write_all(payload).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(StreamFailure::Io(err));
                }
                if let Err(err) = pipe.shutdown().await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(StreamFailure::Io(err));
                }
                drop(pipe);
            }
            Ok(())
        };

        let read_stdout = read_bounded(stdout_pipe, max_output_bytes);
        let read_stderr = read_bounded(stderr_pipe, max_output_bytes);

        let ((), out_bytes, err_bytes) = tokio::try_join!(write_stdin, read_stdout, read_stderr)?;
        let status = child.wait().await.map_err(StreamFailure::Io)?;
        Ok::<_, StreamFailure>((status, out_bytes, err_bytes))
    };

    match tokio::time::timeout(config.command_timeout, run_fut).await {
        Ok(Ok((status, out_bytes, err_bytes))) => {
            if !status.success() {
                let raw_stderr = String::from_utf8_lossy(&err_bytes);
                let stderr = redact_secrets(raw_stderr.trim(), &combined_secrets);
                return Err(HelmError::CommandFailed {
                    program: program_display,
                    args: redacted_args,
                    exit_code: status.code(),
                    stderr,
                });
            }
            Ok(String::from_utf8_lossy(&out_bytes).into_owned())
        }
        Ok(Err(StreamFailure::Overflow)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(HelmError::OutputTooLarge {
                limit: max_output_bytes,
            })
        }
        Ok(Err(StreamFailure::Io(source))) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(HelmError::Io {
                path: binary,
                source,
            })
        }
        Err(_elapsed) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let command_summary = if redacted_args.is_empty() {
                program_display
            } else {
                format!("{program_display} {}", redacted_args.join(" "))
            };
            Err(HelmError::Timeout {
                command: command_summary,
                timeout: config.command_timeout,
            })
        }
    }
}

/// RAII temporary YAML values file created atomically with `0o600` permissions on Unix.
///
/// The file is unconditionally removed on [`Drop`], guaranteeing cleanup across normal return,
/// CLI error, timeout, task cancellation, or unwind.
pub(crate) struct TempValuesFile {
    path: PathBuf,
}

impl TempValuesFile {
    /// Creates a unique temporary values file in `std::env::temp_dir()` with `0o600` mode.
    pub(crate) fn create(yaml: &str) -> Result<Self, HelmError> {
        let dir = std::env::temp_dir();
        let file_name = format!("kh-helm-values-{}.yaml", uuid::Uuid::new_v4().simple());
        let path = dir.join(file_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&path).map_err(|source| HelmError::Io {
            path: path.clone(),
            source,
        })?;

        // Arm RAII guard immediately after creation so partial write failures still delete it.
        let guard = Self { path: path.clone() };

        file.write_all(yaml.as_bytes())
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all())
            .map_err(|source| HelmError::Io {
                path: path.clone(),
                source,
            })?;
        drop(file);

        Ok(guard)
    }

    /// Returns the filesystem path of this temporary values file.
    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempValuesFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Input & Argument-Injection Validators
// ---------------------------------------------------------------------------

fn validate_binary_path(path: &Path) -> Result<(), HelmError> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(HelmError::InvalidInput(
            "helm binary path must not be empty".to_string(),
        ));
    }
    if os_str_contains_nul_or_ctrl(raw) {
        return Err(HelmError::InvalidInput(
            "helm binary path contains invalid control characters".to_string(),
        ));
    }
    Ok(())
}

fn os_str_contains_nul_or_ctrl(s: &OsStr) -> bool {
    s.to_string_lossy()
        .chars()
        .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
}

pub(crate) fn validate_no_control_chars(value: &str, field: &str) -> Result<(), HelmError> {
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(HelmError::InvalidInput(format!(
            "{field} must not contain NUL or control characters"
        )));
    }
    Ok(())
}

/// Validates a path argument passed to a `helm` CLI flag (rejects empty, leading `-`, control chars).
pub(crate) fn validate_path_arg(path: &Path, field: &str) -> Result<String, HelmError> {
    let s = path.to_str().ok_or_else(|| {
        HelmError::InvalidInput(format!("{field} path must be valid UTF-8"))
    })?;
    if s.is_empty() {
        return Err(HelmError::InvalidInput(format!(
            "{field} path must not be empty"
        )));
    }
    validate_no_control_chars(s, field)?;
    if s.starts_with('-') {
        return Err(HelmError::InvalidInput(format!(
            "{field} path must not start with `-`"
        )));
    }
    Ok(s.to_string())
}

/// Validates a Helm repository name against argument injection and path traversal.
pub(crate) fn validate_repo_name(name: &str) -> Result<(), HelmError> {
    if name.is_empty() {
        return Err(HelmError::InvalidInput(
            "repository name must not be empty".to_string(),
        ));
    }
    if name.len() > 128 {
        return Err(HelmError::InvalidInput(
            "repository name must be at most 128 characters".to_string(),
        ));
    }
    validate_no_control_chars(name, "repository name")?;
    if name.starts_with('-') || name.starts_with('.') {
        return Err(HelmError::InvalidInput(
            "repository name must not start with `-` or `.`".to_string(),
        ));
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(HelmError::InvalidInput(
            "repository name must not contain path separators or `..`".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HelmError::InvalidInput(format!(
            "repository name `{name}` contains invalid characters"
        )));
    }
    Ok(())
}

/// Validates a numeric TCP port string in the range `1..=65535`.
fn validate_url_port(port: &str, field: &str) -> Result<(), HelmError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HelmError::InvalidInput(format!(
            "{field} port must be numeric"
        )));
    }
    if !port.parse::<u16>().is_ok_and(|p| p > 0) {
        return Err(HelmError::InvalidInput(format!(
            "{field} port must be between 1 and 65535"
        )));
    }
    Ok(())
}

/// Validates an RFC 6874 §2 `ZoneID = 1*( unreserved / pct-encoded )` suffix (after `%25`).
fn is_valid_rfc6874_zone_id(zone: &str) -> bool {
    if zone.is_empty() {
        return false;
    }
    let bytes = zone.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let Some(&h1) = bytes.get(i + 1) else {
                return false;
            };
            let Some(&h2) = bytes.get(i + 2) else {
                return false;
            };
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Validates bracketed IPv6 literal content, optionally allowing strict RFC 6874 `%25<ZoneID>`.
fn is_valid_ipv6_bracket_host(ipv6_host: &str) -> bool {
    if ipv6_host.is_empty() || ipv6_host.contains('[') {
        return false;
    }
    let addr_part = if let Some((addr, zone_raw)) = ipv6_host.split_once('%') {
        let Some(zone) = zone_raw.strip_prefix("25") else {
            return false;
        };
        if !is_valid_rfc6874_zone_id(zone) {
            return false;
        }
        addr
    } else {
        ipv6_host
    };
    addr_part.parse::<std::net::Ipv6Addr>().is_ok()
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

/// Shared URL validator for repository URLs (`http://`/`https://`/`oci://`) and
/// `public_repos_url` (`http://`/`https://`). Never echoes `url` in any error message.
fn validate_url_with_schemes(url: &str, field: &str, allow_oci: bool) -> Result<(), HelmError> {
    if url.is_empty() {
        return Err(HelmError::InvalidInput(format!("{field} must not be empty")));
    }
    validate_no_control_chars(url, field)?;
    if url.starts_with('-') {
        return Err(HelmError::InvalidInput(format!(
            "{field} must not start with `-`"
        )));
    }
    if url.chars().any(char::is_whitespace) {
        return Err(HelmError::InvalidInput(format!(
            "{field} must not contain whitespace"
        )));
    }
    if url.contains('\\') {
        return Err(HelmError::InvalidInput(format!(
            "{field} must not contain backslashes"
        )));
    }
    if url.chars().any(|c| matches!(c, '"' | '<' | '>')) {
        return Err(HelmError::InvalidInput(format!(
            "{field} must not contain raw `\"`, `<`, or `>` characters"
        )));
    }

    let after_scheme = if let Some(rest) = strip_ascii_prefix_ignore_case(url, "https://") {
        rest
    } else if let Some(rest) = strip_ascii_prefix_ignore_case(url, "http://") {
        rest
    } else if allow_oci && let Some(rest) = strip_ascii_prefix_ignore_case(url, "oci://") {
        rest
    } else {
        let allowed = if allow_oci {
            "http://, https://, or oci://"
        } else {
            "http:// or https://"
        };
        return Err(HelmError::InvalidInput(format!(
            "{field} must start with {allowed}"
        )));
    };

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority
        .rfind('@')
        .map_or(authority, |at| &authority[at + 1..]);
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = inner.split_once(']') else {
            return Err(HelmError::InvalidInput(format!(
                "{field} has an unclosed IPv6 bracket"
            )));
        };
        if !is_valid_ipv6_bracket_host(ipv6_host) {
            return Err(HelmError::InvalidInput(format!(
                "{field} must specify a valid IPv6 host literal"
            )));
        }
        if !after_bracket.is_empty() {
            let Some(port) = after_bracket.strip_prefix(':') else {
                return Err(HelmError::InvalidInput(format!(
                    "{field} has invalid characters after IPv6 host bracket"
                )));
            };
            validate_url_port(port, field)?;
        }
        ipv6_host
    } else {
        if host_port.contains('[') || host_port.contains(']') {
            return Err(HelmError::InvalidInput(format!(
                "{field} contains misplaced IPv6 brackets"
            )));
        }
        if let Some((h, port)) = host_port.split_once(':') {
            validate_url_port(port, field)?;
            h
        } else {
            host_port
        }
    };

    if host.is_empty() {
        return Err(HelmError::InvalidInput(format!(
            "{field} must specify a non-empty host"
        )));
    }
    Ok(())
}

/// Validates a Helm repository URL (`http://`, `https://`, or `oci://` with non-empty host).
pub(crate) fn validate_repo_url(url: &str) -> Result<(), HelmError> {
    validate_url_with_schemes(url, "repository URL", true)
}

/// Validates `HelmConfig::public_repos_url` (`http://` or `https://` with non-empty host).
pub(crate) fn validate_public_repos_url(url: &str) -> Result<(), HelmError> {
    validate_url_with_schemes(url, "public_repos_url", false)
}

/// Validates a chart name within a repository against path traversal and argument injection.
pub(crate) fn validate_chart_name(name: &str) -> Result<(), HelmError> {
    if name.is_empty() {
        return Err(HelmError::InvalidInput(
            "chart name must not be empty".to_string(),
        ));
    }
    if name.len() > 128 {
        return Err(HelmError::InvalidInput(
            "chart name must be at most 128 characters".to_string(),
        ));
    }
    validate_no_control_chars(name, "chart name")?;
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(HelmError::InvalidInput(
            "chart name must start with an ASCII alphanumeric character".to_string(),
        ));
    }
    if name.contains("..") {
        return Err(HelmError::InvalidInput(
            "chart name must not contain `..`".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HelmError::InvalidInput(format!(
            "chart name `{name}` contains invalid characters"
        )));
    }
    Ok(())
}

/// Checks whether `s` starts with an RFC 3986 URI scheme prefix (`<alpha>[<alnum>+.-]*:`).
fn has_uri_scheme_prefix(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates a chart reference passed to `helm install` / `helm upgrade` (`repo/chart`, URL, OCI, or local path).
pub(crate) fn validate_chart_ref(chart_ref: &str) -> Result<(), HelmError> {
    if chart_ref.is_empty() {
        return Err(HelmError::InvalidInput(
            "chart reference must not be empty".to_string(),
        ));
    }
    validate_no_control_chars(chart_ref, "chart reference")?;
    if chart_ref.chars().any(char::is_whitespace) {
        return Err(HelmError::InvalidInput(
            "chart reference must not contain whitespace".to_string(),
        ));
    }
    if chart_ref.starts_with('-') {
        return Err(HelmError::InvalidInput(
            "chart reference must not start with `-`".to_string(),
        ));
    }
    if chart_ref.contains('\\') {
        return Err(HelmError::InvalidInput(
            "chart reference must not contain backslashes".to_string(),
        ));
    }
    if chart_ref
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\'' | '"' | '(' | ')'))
    {
        return Err(HelmError::InvalidInput(
            "chart reference contains disallowed metacharacters".to_string(),
        ));
    }
    if chart_ref.split('/').any(|seg| seg == "..") {
        return Err(HelmError::InvalidInput(
            "chart reference must not contain `..` path traversal segments".to_string(),
        ));
    }
    if chart_ref.contains("://") || has_uri_scheme_prefix(chart_ref) {
        return validate_repo_url(chart_ref);
    }
    Ok(())
}

/// Validates an optional chart version constraint or exact SemVer string.
pub(crate) fn validate_version(version: &str) -> Result<(), HelmError> {
    if version.is_empty() {
        return Err(HelmError::InvalidInput(
            "chart version must not be empty".to_string(),
        ));
    }
    validate_no_control_chars(version, "chart version")?;
    if version.starts_with('-') {
        return Err(HelmError::InvalidInput(
            "chart version must not start with `-`".to_string(),
        ));
    }
    if version.chars().any(char::is_whitespace) {
        return Err(HelmError::InvalidInput(
            "chart version must not contain whitespace".to_string(),
        ));
    }
    if version.contains("..") {
        return Err(HelmError::InvalidInput(
            "chart version must not contain `..`".to_string(),
        ));
    }
    if !version.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'+' | b'~' | b'^' | b'=' | b'<' | b'>' | b'!' | b'*' | b'|' | b',' | b'-'
            )
    }) {
        return Err(HelmError::InvalidInput(format!(
            "chart version `{version}` contains invalid characters"
        )));
    }
    Ok(())
}

/// Validates a repository username passed to `--username`.
pub(crate) fn validate_username(username: &str) -> Result<(), HelmError> {
    validate_no_control_chars(username, "repository username")?;
    if username.starts_with('-') {
        return Err(HelmError::InvalidInput(
            "repository username must not start with `-`".to_string(),
        ));
    }
    Ok(())
}

/// Validates a repository password piped via `--password-stdin`.
pub(crate) fn validate_password(password: &str) -> Result<(), HelmError> {
    validate_no_control_chars(password, "repository password")
}

/// Validates a Kubernetes namespace name (DNS-1123 label, `1..=63` chars).
pub(crate) fn validate_namespace(ns: &str) -> Result<(), HelmError> {
    if ns.is_empty() || ns.len() > 63 {
        return Err(HelmError::InvalidInput(format!(
            "namespace `{ns}` must be between 1 and 63 characters"
        )));
    }
    let bytes = ns.as_bytes();
    let valid = bytes.first().is_some_and(is_lower_alnum)
        && bytes.last().is_some_and(is_lower_alnum)
        && bytes.iter().all(|b| is_lower_alnum(b) || *b == b'-');
    if !valid {
        return Err(HelmError::InvalidInput(format!(
            "namespace `{ns}` must be a valid DNS-1123 label (lowercase alphanumeric and `-`)"
        )));
    }
    Ok(())
}

/// Validates a new Helm release name against OpenLens's `MAX_RELEASE_NAME_LEN` (`50`) limit
/// and Helm's DNS-1123 subdomain rule `^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`.
pub fn validate_release_name(name: &str) -> Result<(), HelmError> {
    validate_release_name_with_max(name, MAX_RELEASE_NAME_LEN)
}

/// Validates an existing release name up to Helm CLI's 53-char limit.
pub(crate) fn validate_existing_release_name(name: &str) -> Result<(), HelmError> {
    validate_release_name_with_max(name, MAX_HELM_CLI_RELEASE_NAME_LEN)
}

fn validate_release_name_with_max(name: &str, max_len: usize) -> Result<(), HelmError> {
    if name.is_empty() {
        return Err(HelmError::InvalidReleaseName {
            name: name.to_string(),
            reason: "release name must not be empty".to_string(),
        });
    }
    if name.len() > max_len {
        return Err(HelmError::InvalidReleaseName {
            name: name.to_string(),
            reason: format!("release name length {} exceeds maximum of {max_len}", name.len()),
        });
    }
    for label in name.split('.') {
        let bytes = label.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.first().is_some_and(is_lower_alnum)
            && bytes.last().is_some_and(is_lower_alnum)
            && bytes.iter().all(|b| is_lower_alnum(b) || *b == b'-');
        if !valid {
            return Err(HelmError::InvalidReleaseName {
                name: name.to_string(),
                reason: "must match DNS-1123 subdomain format (lowercase alphanumeric, `-`, and `.`)"
                    .to_string(),
            });
        }
    }
    Ok(())
}

const fn is_lower_alnum(b: &u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helm_env_preserves_embedded_quotes_backslashes_and_equals() {
        let raw = concat!(
            "HELM_BIN=\"helm\"\n",
            "HELM_KUBEAPISERVER=\"\"\n",
            "HELM_REPOSITORY_CONFIG=\"/tmp/a=b/c\\d/e\"f/g'h\"\n",
            "HELM_REPOSITORY_CACHE=\"/tmp/dir'single/cache dir\"\r\n",
            "HELM_REGISTRY_CONFIG=\"/etc/helm/registry.json\"\n",
            "HELM_CACHE_HOME=\"/tmp/cache\"\n",
            "HELM_CONFIG_HOME=\"/tmp/config\"\n",
            "HELM_DATA_HOME=\"/tmp/data\"\n",
            "HELM_PLUGINS=\"/tmp/plugins\"\n",
            "UNQUOTED=plain=val\n",
            "\n",
        );

        let env = parse_helm_env(raw);
        assert_eq!(
            env.repository_config.as_deref(),
            Some(Path::new("/tmp/a=b/c\\d/e\"f/g'h"))
        );
        assert_eq!(
            env.repository_cache.as_deref(),
            Some(Path::new("/tmp/dir'single/cache dir"))
        );
        assert_eq!(
            env.registry_config.as_deref(),
            Some(Path::new("/etc/helm/registry.json"))
        );
        assert_eq!(env.cache_home.as_deref(), Some(Path::new("/tmp/cache")));
        assert_eq!(env.config_home.as_deref(), Some(Path::new("/tmp/config")));
        assert_eq!(env.data_home.as_deref(), Some(Path::new("/tmp/data")));
        assert_eq!(env.plugins.as_deref(), Some(Path::new("/tmp/plugins")));
        assert_eq!(env.raw.get("HELM_KUBEAPISERVER").map(String::as_str), Some(""));
        assert_eq!(env.raw.get("UNQUOTED").map(String::as_str), Some("plain=val"));
    }

    #[test]
    fn sanitized_env_strips_kubeconfig_and_helm_kube_and_merges_no_proxy() {
        let host = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("KUBECONFIG"), OsString::from("/host/kube")),
            (OsString::from("kubeconfig_extra"), OsString::from("/host/kube2")),
            (OsString::from("HELM_KUBECONTEXT"), OsString::from("bad-ctx")),
            (OsString::from("HELM_KUBETOKEN"), OsString::from("leak-tok")),
            (OsString::from("HELM_KUBEAPISERVER"), OsString::from("https://evil")),
            (OsString::from("HELM_NAMESPACE"), OsString::from("host-ns")),
            (OsString::from("NO_PROXY"), OsString::from("corp.local, LOCALHOST , .internal")),
            (OsString::from("no_proxy"), OsString::from("corp.local,10.0.0.0/8")),
            (OsString::from("HTTPS_PROXY"), OsString::from("http://host-proxy:8080")),
            (OsString::from("HELM_REPOSITORY_CONFIG"), OsString::from("/host/repos.yaml")),
        ];

        let cfg = HelmConfig {
            repository_config: Some(PathBuf::from("/isolated/repos.yaml")),
            repository_cache: Some(PathBuf::from("/isolated/cache")),
            https_proxy: Some("http://user:pw@custom-proxy:3128".to_string()),
            ..HelmConfig::default()
        };

        let sanitized = build_sanitized_env_from_iter(
            host,
            &cfg,
            Some(Path::new("/isolated/kubeconfig")),
        );

        let map: BTreeMap<String, String> = sanitized
            .into_iter()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()))
            .collect();

        assert_eq!(map.get("KUBECONFIG").map(String::as_str), Some("/isolated/kubeconfig"));
        assert!(!map.contains_key("kubeconfig_extra"));
        assert!(!map.contains_key("HELM_KUBECONTEXT"));
        assert!(!map.contains_key("HELM_KUBETOKEN"));
        assert!(!map.contains_key("HELM_KUBEAPISERVER"));
        assert!(!map.contains_key("HELM_NAMESPACE"));
        assert_eq!(
            map.get("NO_PROXY").map(String::as_str),
            Some("corp.local,LOCALHOST,.internal,10.0.0.0/8,127.0.0.1")
        );
        assert_eq!(map.get("no_proxy"), map.get("NO_PROXY"));
        assert_eq!(
            map.get("HTTPS_PROXY").map(String::as_str),
            Some("http://user:pw@custom-proxy:3128")
        );
        assert_eq!(
            map.get("HELM_REPOSITORY_CONFIG").map(String::as_str),
            Some("/isolated/repos.yaml")
        );
        assert_eq!(
            map.get("HELM_REPOSITORY_CACHE").map(String::as_str),
            Some("/isolated/cache")
        );
    }

    #[test]
    fn helm_config_debug_redacts_proxy_credentials() {
        let cfg = HelmConfig {
            https_proxy: Some("http://alice:super;secret,1@proxy.example.com:8080".to_string()),
            public_repos_url: "https://bob:pub'pw)2@charts.example.com/repos.json".to_string(),
            ..HelmConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super;secret,1"));
        assert!(!dbg.contains("pub'pw)2"));
        assert!(dbg.contains("http://alice:[REDACTED]@proxy.example.com:8080"));
        assert!(dbg.contains("https://bob:[REDACTED]@charts.example.com/repos.json"));

        // Schemeless Go `HTTPS_PROXY` and `<`/`>`/`"` URL credentials are redacted in Debug & collected.
        let schemeless_cfg = HelmConfig {
            https_proxy: Some("alice:NoScheme<Secret>\"99;a,b@proxy.local:8080".to_string()),
            public_repos_url: "https://bob:Pub<Secret>\"77@charts.local/repos.json".to_string(),
            ..HelmConfig::default()
        };
        let schemeless_dbg = format!("{schemeless_cfg:?}");
        assert!(!schemeless_dbg.contains("NoScheme"));
        assert!(!schemeless_dbg.contains("Pub<Secret"));
        assert!(schemeless_dbg.contains("alice:[REDACTED]@proxy.local:8080"));
        assert!(schemeless_dbg.contains("https://bob:[REDACTED]@charts.local/repos.json"));
        let collected = collect_config_url_secrets(&schemeless_cfg);
        assert!(collected.contains(&"NoScheme<Secret>\"99;a,b".to_string()));
        assert!(collected.contains(&"Pub<Secret>\"77".to_string()));

        // Token-only schemeless proxy & non-credential schemeless proxy.
        let token_cfg = HelmConfig {
            https_proxy: Some("TokSecret99@proxy.local:8080".to_string()),
            ..HelmConfig::default()
        };
        let token_dbg = format!("{token_cfg:?}");
        assert!(!token_dbg.contains("TokSecret99"));
        assert!(token_dbg.contains("[REDACTED]@proxy.local:8080"));
        assert_eq!(
            collect_config_url_secrets(&token_cfg),
            vec!["TokSecret99".to_string()]
        );

        let plain_cfg = HelmConfig {
            https_proxy: Some("proxy.local:8080".to_string()),
            ..HelmConfig::default()
        };
        assert!(format!("{plain_cfg:?}").contains("proxy.local:8080"));
        assert!(collect_config_url_secrets(&plain_cfg).is_empty());

        // Unvalidated HelmConfig with interior spaces, NBSP, backslashes, or `://` in proxy/URL
        // STILL redacts in Debug and extracts cleanly via collect_config_url_secrets.
        for (proxy, pub_url, expected_proxy_sec, expected_pub_sec) in [
            (
                "alice:Space Pw99@proxy.local:8080",
                "http://bob:Pub Space99@charts.local/repos.json",
                "Space Pw99",
                "Pub Space99",
            ),
            (
                "alice:QuerySep99@proxy.local:8080/p?u=http://x",
                "http://bob:Http\u{00A0}Nbsp99@charts.local/repos.json",
                "QuerySep99",
                "Http\u{00A0}Nbsp99",
            ),
            (
                "alice:PwSep99://foo@proxy.local:8080",
                r"http://bob:80\BsSecret99@charts.local/repos.json",
                "PwSep99://foo",
                r"80\BsSecret99",
            ),
        ] {
            let dirty_cfg = HelmConfig {
                https_proxy: Some(proxy.to_string()),
                public_repos_url: pub_url.to_string(),
                ..HelmConfig::default()
            };
            let dbg = format!("{dirty_cfg:?}");
            assert!(!dbg.contains(expected_proxy_sec), "proxy leaked in Debug: {dbg}");
            assert!(!dbg.contains(expected_pub_sec), "pub_url leaked in Debug: {dbg}");
            let collected = collect_config_url_secrets(&dirty_cfg);
            assert!(
                collected.contains(&expected_proxy_sec.to_string()),
                "missing proxy secret {expected_proxy_sec} in {collected:?}"
            );
            assert!(
                collected.contains(&expected_pub_sec.to_string()),
                "missing pub_url secret {expected_pub_sec} in {collected:?}"
            );
        }
    }

    #[test]
    fn helm_config_from_user_preferences_maps_proxy_and_tls() {
        let prefs = kh_core::UserPreferences {
            https_proxy: Some("  https://proxy.internal:8443  ".to_string()),
            allow_untrusted_cas: true,
            ..kh_core::UserPreferences::default()
        };
        let cfg = HelmConfig::from_user_preferences(&prefs);
        assert_eq!(
            cfg.https_proxy.as_deref(),
            Some("https://proxy.internal:8443")
        );
        assert!(cfg.allow_untrusted_cas);

        let prefs2 = kh_core::UserPreferences {
            https_proxy: Some("   ".to_string()),
            allow_untrusted_cas: false,
            ..kh_core::UserPreferences::default()
        };
        let cfg2 = HelmConfig::from_user_preferences(&prefs2);
        assert_eq!(cfg2.https_proxy, None);
        assert!(!cfg2.allow_untrusted_cas);
    }

    #[test]
    fn validators_reject_injection_and_enforce_boundaries() {
        assert!(validate_repo_name("bitnami").is_ok());
        assert!(validate_repo_name("my_repo.v1-beta").is_ok());
        assert!(validate_repo_name("-flag").is_err());
        assert!(validate_repo_name("../escape").is_err());
        assert!(validate_repo_name("a/b").is_err());
        assert!(validate_repo_name("a\\b").is_err());
        assert!(validate_repo_name(".hidden").is_err());
        assert!(validate_repo_name("has space").is_err());
        assert!(validate_repo_name("has\0nul").is_err());
        assert!(validate_repo_name("has\nline").is_err());

        assert!(validate_repo_url("https://charts.bitnami.com/bitnami").is_ok());
        assert!(validate_repo_url("http://127.0.0.1:1/repo").is_ok());
        assert!(validate_repo_url("http://127.0.0.1:8080/repo").is_ok());
        assert!(validate_repo_url("https://charts.example.com:65535/repo").is_ok());
        assert!(validate_repo_url("oci://registry.example.com/charts").is_ok());
        assert!(validate_repo_url("https://[::1]:8080/charts").is_ok());
        assert!(validate_repo_url("https://[::1]:1/charts").is_ok());
        assert!(validate_repo_url("https://[::1]:65535/charts").is_ok());
        assert!(validate_repo_url("https://[::1]/charts").is_ok());
        assert!(validate_repo_url("https://[2001:db8::1]/charts").is_ok());
        assert!(validate_repo_url("https://[fe80::1%25eth0]:8080/charts").is_ok());
        assert!(validate_repo_url("https://[fe80::1%25eth%200]:8080/charts").is_ok());
        assert!(validate_repo_url("https://[fe80::1%25en0.1_a-b~c]:8080/charts").is_ok());
        assert!(validate_repo_url("-bad").is_err());
        assert!(validate_repo_url("file:///etc/passwd").is_err());
        assert!(validate_repo_url("https://").is_err());
        // Backslashes & raw `"`, `<`, `>` rejected as defense-in-depth (matching `helm repo add`).
        assert!(validate_repo_url(r"http://alice:80\BsSecret99@127.0.0.1:1/repo").is_err());
        assert!(validate_repo_url(r"https://charts.example.com/repo\foo").is_err());
        assert!(validate_repo_url("http://alice:Pw<Secret99@127.0.0.1:1/repo").is_err());
        assert!(validate_repo_url("http://alice:Pw>Secret99@127.0.0.1:1/repo").is_err());
        assert!(validate_repo_url("http://alice:Pw\"Secret99@127.0.0.1:1/repo").is_err());
        assert!(validate_repo_url("https://charts.example.com/repo?a=<b>").is_err());
        // Port bounds 1..=65535 enforced for both hostname/IPv4 and bracketed IPv6.
        assert!(validate_repo_url("https://host:0/charts").is_err());
        assert!(validate_repo_url("https://host:65536/charts").is_err());
        assert!(validate_repo_url("https://host:99999999999/charts").is_err());
        assert!(validate_repo_url("https://host:+80/charts").is_err());
        assert!(validate_repo_url("https://[::1]:0/charts").is_err());
        assert!(validate_repo_url("https://[::1]:65536/charts").is_err());
        assert!(validate_repo_url("https://[::1]:99999999999/charts").is_err());
        // Strict RFC 6874 IPv6 zone IDs & malformed brackets must return Err (never panic!).
        assert!(validate_repo_url("https://[]/charts").is_err());
        assert!(validate_repo_url("http://[]:8080/repo").is_err());
        assert!(validate_repo_url("https://[not-ipv6]/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%]/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%25]/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%eth0]:8080/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%25%ZZ]:8080/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%25eth%2]:8080/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%25eth%]:8080/charts").is_err());
        assert!(validate_repo_url("https://[fe80::1%25é]:8080/charts").is_err());
        assert!(validate_repo_url("https://[::1").is_err());
        assert!(validate_repo_url("https://[::1/repo").is_err());
        assert!(validate_repo_url("https://[::1]evil/charts").is_err());
        assert!(validate_repo_url("https://[::1]:abc/charts").is_err());
        assert!(validate_repo_url("https://[::1]:/charts").is_err());
        assert!(validate_repo_url("https://host:/charts").is_err());
        assert!(validate_repo_url("https://host:abc/charts").is_err());
        assert!(validate_repo_url("https://ho]st/charts").is_err());
        assert!(validate_repo_url("https://[[::1]/charts").is_err());
        assert!(validate_repo_url("https://[[::1]]/charts").is_err());

        // `validate_public_repos_url`: HTTP(S) only (rejects `oci://`), whitespace, `\`, `"`, `<`, `>`,
        // port bounds, and strict RFC 6874 IPv6.
        assert!(validate_public_repos_url("https://charts.example.com/repos.json").is_ok());
        assert!(validate_public_repos_url("http://127.0.0.1:8080/repos.json").is_ok());
        assert!(validate_public_repos_url("http://[fe80::1%25eth0]:8080/repos.json").is_ok());
        for bad_pub in [
            "oci://registry.example.com/charts",
            "http://alice:Pw Space99@127.0.0.1:8080/repos.json",
            "http://alice:Http\u{00A0}Nbsp99@127.0.0.1:8080/repos.json",
            "http://alice:Line\u{2028}Sep99@127.0.0.1:8080/repos.json",
            r"http://alice:80\BsSecret99@127.0.0.1:8080/repos.json",
            "http://alice:Http<Secret99@127.0.0.1:8080/repos.json",
            "http://alice:Http>Secret99@127.0.0.1:8080/repos.json",
            "http://alice:Http\"Secret99@127.0.0.1:8080/repos.json",
            "http://127.0.0.1:0/repos.json",
            "http://127.0.0.1:65536/repos.json",
            "http://[not-ipv6]/repos.json",
            "http://[fe80::1%eth0]:8080/repos.json",
            "http://[fe80::1%25%ZZ]:8080/repos.json",
        ] {
            let err = validate_public_repos_url(bad_pub)
                .expect_err(&format!("must reject bad public_repos_url: {bad_pub}"));
            assert!(!err.to_string().contains("Secret99"));
            assert!(!err.to_string().contains("Space99"));
        }

        // Chart name strict ASCII allowlist.
        assert!(validate_chart_name("nginx").is_ok());
        assert!(validate_chart_name("kube-prometheus-stack").is_ok());
        assert!(validate_chart_name("my_chart.v1").is_ok());
        assert!(validate_chart_name("").is_err());
        assert!(validate_chart_name("-flag").is_err());
        assert!(validate_chart_name(".hidden").is_err());
        assert!(validate_chart_name("_leading").is_err());
        assert!(validate_chart_name("../escape").is_err());
        assert!(validate_chart_name("foo;rm").is_err());
        assert!(validate_chart_name("javascript:alert(1)").is_err());
        assert!(validate_chart_name("foo bar").is_err());
        assert!(validate_chart_name("foo\nbar").is_err());
        assert!(validate_chart_name(&"a".repeat(129)).is_err());

        // Chart ref hardened against whitespace/flags/traversal/disallowed schemes/shell meta.
        assert!(validate_chart_ref("bitnami/nginx").is_ok());
        assert!(validate_chart_ref("/tmp/charts/mychart-1.0.0.tgz").is_ok());
        assert!(validate_chart_ref("./mychart").is_ok());
        assert!(validate_chart_ref("charts/mychart").is_ok());
        assert!(validate_chart_ref("https://charts.example.com/mychart-1.0.0.tgz").is_ok());
        assert!(validate_chart_ref("oci://registry.example.com:5000/charts/demo").is_ok());
        assert!(validate_chart_ref("  --kube-token=evil").is_err());
        assert!(validate_chart_ref("../escape").is_err());
        assert!(validate_chart_ref("a/b/../../c").is_err());
        assert!(validate_chart_ref("file:///etc/passwd").is_err());
        assert!(validate_chart_ref("javascript:alert(1)").is_err());
        assert!(validate_chart_ref("javascript:void").is_err());
        assert!(validate_chart_ref("ftp://evil.com/repo").is_err());
        assert!(validate_chart_ref("; rm -rf /").is_err());
        assert!(validate_chart_ref("foo bar").is_err());
        assert!(validate_chart_ref("foo;rm").is_err());
        assert!(validate_chart_ref("foo\\bar").is_err());
        assert!(validate_chart_ref("valid\n").is_err());
        assert!(validate_chart_ref("https://[::1/chart.tgz").is_err());

        // Version hardened against traversal, schemes, shell meta, and control chars.
        assert!(validate_version("1.2.3").is_ok());
        assert!(validate_version("v1.2.3-rc.1+build.4").is_ok());
        assert!(validate_version(">=1.0.0,<2.0.0").is_ok());
        assert!(validate_version("^1.2.0").is_ok());
        assert!(validate_version("~1.2").is_ok());
        assert!(validate_version("1.2.x").is_ok());
        assert!(validate_version("1.0.0-2024.01.01").is_ok());
        assert!(validate_version("../escape").is_err());
        assert!(validate_version("file:///etc/passwd").is_err());
        assert!(validate_version("javascript:alert(1)").is_err());
        assert!(validate_version("ftp://evil.com/repo").is_err());
        assert!(validate_version("foo;rm").is_err());
        assert!(validate_version("valid\n").is_err());
        assert!(validate_version("-1.0.0").is_err());
        assert!(validate_version("1.0.0 2.0.0").is_err());

        assert!(validate_namespace("default").is_ok());
        assert!(validate_namespace("kube-system").is_ok());
        assert!(validate_namespace("-bad").is_err());
        assert!(validate_namespace("BadCase").is_err());
        assert!(validate_namespace(&"a".repeat(64)).is_err());

        let exact_50 = "a".repeat(MAX_RELEASE_NAME_LEN);
        let over_50 = "a".repeat(MAX_RELEASE_NAME_LEN + 1);
        assert!(validate_release_name(&exact_50).is_ok());
        assert!(matches!(
            validate_release_name(&over_50),
            Err(HelmError::InvalidReleaseName { .. })
        ));
        assert!(validate_release_name("my-app.v1").is_ok());
        assert!(validate_release_name("-bad").is_err());
        assert!(validate_release_name("bad-").is_err());
        assert!(validate_release_name("a..b").is_err());
        assert!(validate_release_name("Upper").is_err());

        let exact_53 = "a".repeat(MAX_HELM_CLI_RELEASE_NAME_LEN);
        let over_53 = "a".repeat(MAX_HELM_CLI_RELEASE_NAME_LEN + 1);
        assert!(validate_existing_release_name(&exact_53).is_ok());
        assert!(validate_existing_release_name(&over_53).is_err());
    }

    #[test]
    fn temp_values_file_has_0600_mode_and_cleans_up_on_drop() {
        let path = {
            let guard = TempValuesFile::create("replicaCount: 2\n").expect("create temp values");
            let p = guard.path().to_path_buf();
            assert!(p.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).expect("metadata").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            p
        };
        assert!(!path.exists(), "TempValuesFile must be deleted on Drop");
    }
}
