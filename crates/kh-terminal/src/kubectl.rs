//! Version-matched `kubectl` binary manager with platform-gated mirrors, streaming atomic
//! installation, JSON verification, and offline fallback (Feature F17.3).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use directories::ProjectDirs;
use kh_core::UserPreferences;
pub use kh_core::{KUBECTL_MIRROR_CHINA_URL, KUBECTL_MIRROR_DEFAULT_URL, KubectlDownloadMirror};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use uuid::Uuid;

use crate::env::{TerminalEnvConfig, build_terminal_env, expand_tilde, is_executable_file};
use crate::error::TerminalError;

/// Default fallback `kubectl` release version when cluster version is missing or malformed
/// (matches upstream OpenLens bundled version fallback).
pub const DEFAULT_BUNDLED_KUBECTL_VERSION: &str = "1.23.3";

/// Default HTTP download timeout for `kubectl` binary downloads.
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Default subprocess timeout for `kubectl version --client --output json` verification.
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Exact 28-entry upstream `@k8slens/kubectl-versions` map covering Kubernetes `1.0` through `1.27`.
const LEGACY_KUBECTL_VERSIONS: [(&str, &str); 28] = [
    ("1.0", "1.0.7"),
    ("1.1", "1.1.8"),
    ("1.2", "1.2.7"),
    ("1.3", "1.3.10"),
    ("1.4", "1.4.12"),
    ("1.5", "1.5.8"),
    ("1.6", "1.6.13"),
    ("1.7", "1.7.16"),
    ("1.8", "1.8.15"),
    ("1.9", "1.9.11"),
    ("1.10", "1.10.13"),
    ("1.11", "1.11.10"),
    ("1.12", "1.12.10"),
    ("1.13", "1.13.12"),
    ("1.14", "1.14.10"),
    ("1.15", "1.15.12"),
    ("1.16", "1.16.15"),
    ("1.17", "1.17.17"),
    ("1.18", "1.18.20"),
    ("1.19", "1.19.16"),
    ("1.20", "1.20.15"),
    ("1.21", "1.21.14"),
    ("1.22", "1.22.17"),
    ("1.23", "1.23.17"),
    ("1.24", "1.24.14"),
    ("1.25", "1.25.10"),
    ("1.26", "1.26.5"),
    ("1.27", "1.27.2"),
];

/// Returns the [`KubectlDownloadMirror`] options supported on the given operating system.
///
/// Matches upstream `packageMirrors` (Survey 3 EC#15):
/// - `"macos"` / `"darwin"` -> `[KubectlDownloadMirror::Default]` only (`China` excluded)
/// - `"linux"` / `"windows"` / `"win32"` -> `[KubectlDownloadMirror::Default, KubectlDownloadMirror::China]`
#[must_use]
pub fn available_mirrors_for_platform(os: &str) -> Vec<KubectlDownloadMirror> {
    KubectlDownloadMirror::available_for_os(os)
}

/// Normalizes a Rust/Node OS identifier into the Kubernetes release URL OS segment.
#[must_use]
pub fn normalize_k8s_os(os: &str) -> &'static str {
    match os.trim().to_ascii_lowercase().as_str() {
        "macos" | "darwin" => "darwin",
        "windows" | "win32" => "windows",
        _ => "linux",
    }
}

/// Normalizes a Rust/Node architecture identifier into the Kubernetes release URL arch segment.
#[must_use]
pub fn normalize_k8s_arch(arch: &str) -> &'static str {
    match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64",
        "x86" | "x32" | "ia32" | "386" => "386",
        "arm" => "arm",
        _ => "amd64",
    }
}

/// Returns the `kubectl` executable filename for a normalized Kubernetes OS segment.
#[must_use]
pub fn kubectl_binary_name(k8s_os: &str) -> &'static str {
    if k8s_os.eq_ignore_ascii_case("windows") {
        "kubectl.exe"
    } else {
        "kubectl"
    }
}

/// Parses a lenient `[v]MAJOR.MINOR[.PATCH][...]` Kubernetes version into `(major, minor, patch)`.
fn parse_lenient_k8s_version(input: &str) -> Option<(u64, u64, u64)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    // Strip build metadata (`+k3s1`) and prerelease suffix (`-eks-abc`, `-rc.1`).
    let core = without_v
        .split(['+', '-'])
        .next()
        .unwrap_or("")
        .trim();
    if core.is_empty() {
        return None;
    }

    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn canonical_fallback_version(bundled_version: Option<&str>) -> String {
    if let Some(raw) = bundled_version.map(str::trim).filter(|s| !s.is_empty())
        && let Some((maj, min, patch)) = parse_lenient_k8s_version(raw)
    {
        return format!("{maj}.{min}.{patch}");
    }
    DEFAULT_BUNDLED_KUBECTL_VERSION.to_string()
}

/// Maps a Kubernetes cluster `gitVersion` string (e.g., `"v1.26.3"`, `"v1.31.2+k3s1"`,
/// `"1.29.4-eks-a5565ad"`) to the canonical `X.Y.Z` `kubectl` release version (without leading `"v"`).
///
/// - Uses the exact 28-entry upstream `@k8slens/kubectl-versions` map for Kubernetes `1.0`..`1.27`.
/// - For Kubernetes `>= 1.28` (not in legacy map), returns coerced `major.minor.patch` with any
///   leading `v`, prerelease tag, and build metadata stripped.
/// - On empty or malformed input, falls back to `bundled_version` (or [`DEFAULT_BUNDLED_KUBECTL_VERSION`]).
#[must_use]
pub fn map_cluster_version_to_kubectl(
    cluster_version: &str,
    bundled_version: Option<&str>,
) -> String {
    let Some((major, minor, patch)) = parse_lenient_k8s_version(cluster_version) else {
        return canonical_fallback_version(bundled_version);
    };

    let major_minor = format!("{major}.{minor}");
    for (key, mapped) in LEGACY_KUBECTL_VERSIONS {
        if key == major_minor {
            return mapped.to_string();
        }
    }

    format!("{major}.{minor}.{patch}")
}

/// Client version metadata parsed from `kubectl version --client --output json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubectlVersionInfo {
    /// Client git version string (e.g., `"v1.38.0"`).
    pub git_version: String,
    /// Optional major version string (e.g., `"1"`).
    pub major: Option<String>,
    /// Optional minor version string (e.g., `"38"` or `"31+"`).
    pub minor: Option<String>,
    /// Optional target platform string (e.g., `"linux/amd64"`).
    pub platform: Option<String>,
    /// Optional kustomize version string (e.g., `"v5.8.3"`).
    pub kustomize_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawKubectlVersionOutput {
    #[serde(rename = "clientVersion")]
    client_version: RawClientVersion,
    #[serde(rename = "kustomizeVersion")]
    kustomize_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawClientVersion {
    #[serde(rename = "gitVersion")]
    git_version: String,
    major: Option<String>,
    minor: Option<String>,
    platform: Option<String>,
}

/// Verifies a `kubectl` executable by running `<path> version --client --output json` with the
/// default 10-second timeout and parsing `clientVersion`.
pub async fn verify_kubectl_binary(path: &Path) -> Result<KubectlVersionInfo, TerminalError> {
    verify_kubectl_binary_with_timeout(path, DEFAULT_VERIFY_TIMEOUT).await
}

/// Verifies a `kubectl` executable with an explicit timeout.
pub async fn verify_kubectl_binary_with_timeout(
    path: &Path,
    timeout: Duration,
) -> Result<KubectlVersionInfo, TerminalError> {
    let meta = fs::metadata(path).map_err(|err| {
        TerminalError::Kubectl(format!(
            "kubectl binary `{}` is not accessible: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(TerminalError::Kubectl(format!(
            "kubectl path `{}` is not a regular file",
            path.display()
        )));
    }

    let clean_env = build_terminal_env(&TerminalEnvConfig::default());
    let mut cmd = Command::new(path);
    cmd.args(["version", "--client", "--output", "json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear()
        .envs(&clean_env);

    let output = if tokio::time::Instant::now().checked_add(timeout).is_some() {
        tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| {
                TerminalError::Kubectl(format!(
                    "timed out verifying kubectl binary `{}` after {}ms",
                    path.display(),
                    timeout.as_millis()
                ))
            })?
    } else {
        cmd.output().await
    }
    .map_err(|err| {
        TerminalError::Kubectl(format!(
            "failed to execute kubectl binary `{}`: {err}",
            path.display()
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TerminalError::Kubectl(format!(
            "kubectl verification exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }

    let parsed: RawKubectlVersionOutput = serde_json::from_slice(&output.stdout).map_err(|err| {
        TerminalError::Kubectl(format!(
            "failed to parse `kubectl version --client --output json`: {err}"
        ))
    })?;

    let git_version = parsed.client_version.git_version.trim().to_string();
    if git_version.is_empty() {
        return Err(TerminalError::Kubectl(
            "kubectl version output contained empty `clientVersion.gitVersion`".to_string(),
        ));
    }

    Ok(KubectlVersionInfo {
        git_version,
        major: parsed.client_version.major,
        minor: parsed.client_version.minor,
        platform: parsed.client_version.platform,
        kustomize_version: parsed.kustomize_version,
    })
}

fn versions_match(observed_git_version: &str, target_version: &str) -> bool {
    match (
        parse_lenient_k8s_version(observed_git_version),
        parse_lenient_k8s_version(target_version),
    ) {
        (Some(obs), Some(tgt)) => obs == tgt,
        _ => {
            let obs_norm = observed_git_version
                .trim()
                .strip_prefix('v')
                .unwrap_or(observed_git_version.trim());
            let tgt_norm = target_version
                .trim()
                .strip_prefix('v')
                .unwrap_or(target_version.trim());
            obs_norm == tgt_norm
        }
    }
}

/// Configuration for [`KubectlManager`].
#[derive(Debug, Clone)]
pub struct KubectlConfig {
    /// Default base directory for cached downloaded `kubectl` binaries.
    pub binaries_cache_dir: PathBuf,
    /// Optional bundled `kubectl` binary used as primary offline fallback.
    pub bundled_kubectl_path: Option<PathBuf>,
    /// Bundled `kubectl` version used as version fallback when cluster version is malformed.
    pub bundled_kubectl_version: String,
    /// Optional override for the `Default` mirror base URL (useful for tests or custom mirrors).
    pub default_mirror_url_override: Option<String>,
    /// Optional override for the `China` mirror base URL (useful for tests or custom mirrors).
    pub china_mirror_url_override: Option<String>,
    /// Timeout for HTTP binary downloads.
    pub download_timeout: Duration,
    /// Timeout for `kubectl version --client --output json` verification.
    pub verify_timeout: Duration,
    /// Optional target OS override (defaults to `std::env::consts::OS`).
    pub target_os_override: Option<String>,
    /// Optional target architecture override (defaults to `std::env::consts::ARCH`).
    pub target_arch_override: Option<String>,
}

impl Default for KubectlConfig {
    fn default() -> Self {
        let binaries_cache_dir = ProjectDirs::from("io", "kubehorizon", "kube-horizon")
            .map(|dirs| dirs.data_local_dir().join("binaries"))
            .unwrap_or_else(|| std::env::temp_dir().join("kube-horizon-binaries"));
        Self {
            binaries_cache_dir,
            bundled_kubectl_path: None,
            bundled_kubectl_version: DEFAULT_BUNDLED_KUBECTL_VERSION.to_string(),
            default_mirror_url_override: None,
            china_mirror_url_override: None,
            download_timeout: DEFAULT_DOWNLOAD_TIMEOUT,
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            target_os_override: None,
            target_arch_override: None,
        }
    }
}

/// RAII guard that unlinks a temporary download file on drop unless explicitly defused after
/// successful atomic rename.
struct TempFileUnlinkGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileUnlinkGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileUnlinkGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

const MAX_SYMLINK_EXPANSIONS: usize = 40;

type TargetLockMap = HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>;

static TARGET_LOCKS: OnceLock<parking_lot::Mutex<TargetLockMap>> = OnceLock::new();

#[derive(Debug)]
enum PathResolveError {
    SymlinkLoop { path: PathBuf },
    NotADirectory { path: PathBuf },
    DanglingSymlink { path: PathBuf },
    Io { path: PathBuf, source: std::io::Error },
}

impl std::fmt::Display for PathResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SymlinkLoop { path } => write!(
                f,
                "too many levels of symbolic links while resolving `{}`",
                path.display()
            ),
            Self::NotADirectory { path } => {
                write!(f, "path component `{}` is not a directory", path.display())
            }
            Self::DanglingSymlink { path } => write!(
                f,
                "cannot traverse through dangling symbolic link `{}`",
                path.display()
            ),
            Self::Io { path, source } => {
                write!(f, "I/O error resolving `{}`: {source}", path.display())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CurState {
    /// `cur` exists on disk as a directory (including root `/` or Windows prefix root).
    ExistingDir,
    /// `cur` exists on disk as a non-directory (regular file, FIFO, socket, device).
    ExistingNonDir,
    /// `cur` does not exist on disk and was reached purely via non-existent normal segments
    /// from an `ExistingDir` in the caller path (never inside an expanded symlink target).
    MissingNormal { depth: usize },
    /// `cur` traversed a symlink whose target does not exist on disk.
    DanglingSymlinkTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedKubectlPaths {
    /// Canonicalized `(canonical_parent, leaf)` key for `TARGET_LOCKS` deduplication.
    lock_key: PathBuf,
    /// Effective directory passed to `fs::create_dir_all` and temp-file creation.
    version_dir: PathBuf,
    /// Effective binary path checked, verified, atomically renamed into, and returned.
    target_path: PathBuf,
}

struct PathWalker {
    cur: PathBuf,
    state: CurState,
    remaining_expansions: usize,
}

impl PathWalker {
    fn new() -> Self {
        Self {
            cur: PathBuf::new(),
            state: CurState::ExistingDir,
            remaining_expansions: MAX_SYMLINK_EXPANSIONS,
        }
    }

    fn reset_for_symlink_target(&mut self, link_target: &Path) {
        match link_target.components().next() {
            Some(std::path::Component::Prefix(_)) => {
                self.cur.clear();
            }
            Some(std::path::Component::RootDir) => {
                let prefix = self.cur.components().next().and_then(|c| match c {
                    std::path::Component::Prefix(p) => Some(p.as_os_str().to_os_string()),
                    _ => None,
                });
                self.cur.clear();
                if let Some(p) = prefix {
                    self.cur.push(p);
                }
            }
            _ => {}
        }
        self.state = CurState::ExistingDir;
    }

    fn walk(&mut self, path: &Path, in_symlink: bool) -> Result<(), PathResolveError> {
        for comp in path.components() {
            self.step(comp, in_symlink)?;
        }
        Ok(())
    }

    fn step(
        &mut self,
        comp: std::path::Component<'_>,
        in_symlink: bool,
    ) -> Result<(), PathResolveError> {
        match comp {
            std::path::Component::Prefix(prefix) => {
                self.cur.push(prefix.as_os_str());
                self.state = CurState::ExistingDir;
                Ok(())
            }
            std::path::Component::RootDir => {
                self.cur.push(std::path::Component::RootDir.as_os_str());
                self.state = CurState::ExistingDir;
                Ok(())
            }
            std::path::Component::CurDir => match self.state {
                CurState::ExistingNonDir => Err(PathResolveError::NotADirectory {
                    path: self.cur.clone(),
                }),
                CurState::ExistingDir
                | CurState::MissingNormal { .. }
                | CurState::DanglingSymlinkTarget => Ok(()),
            },
            std::path::Component::ParentDir => match self.state {
                CurState::ExistingDir => {
                    let joined = self.cur.join(std::path::Component::ParentDir.as_os_str());
                    match fs::symlink_metadata(&joined) {
                        Ok(meta) if meta.is_dir() => {
                            let _ = self.cur.pop();
                            Ok(())
                        }
                        Ok(_) => Err(PathResolveError::NotADirectory {
                            path: self.cur.clone(),
                        }),
                        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                            Err(PathResolveError::NotADirectory {
                                path: self.cur.clone(),
                            })
                        }
                        Err(source) => Err(PathResolveError::Io {
                            path: joined,
                            source,
                        }),
                    }
                }
                CurState::ExistingNonDir => Err(PathResolveError::NotADirectory {
                    path: self.cur.clone(),
                }),
                CurState::MissingNormal { depth } => {
                    let _ = self.cur.pop();
                    self.state = if depth <= 1 {
                        CurState::ExistingDir
                    } else {
                        CurState::MissingNormal { depth: depth - 1 }
                    };
                    Ok(())
                }
                CurState::DanglingSymlinkTarget => Err(PathResolveError::DanglingSymlink {
                    path: self.cur.clone(),
                }),
            },
            std::path::Component::Normal(seg) => match self.state {
                CurState::ExistingNonDir => Err(PathResolveError::NotADirectory {
                    path: self.cur.clone(),
                }),
                CurState::MissingNormal { depth } => {
                    self.cur.push(seg);
                    self.state = CurState::MissingNormal { depth: depth + 1 };
                    Ok(())
                }
                CurState::DanglingSymlinkTarget => {
                    self.cur.push(seg);
                    Ok(())
                }
                CurState::ExistingDir => {
                    self.cur.push(seg);
                    match fs::symlink_metadata(&self.cur) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            if self.remaining_expansions == 0 {
                                return Err(PathResolveError::SymlinkLoop {
                                    path: self.cur.clone(),
                                });
                            }
                            self.remaining_expansions -= 1;
                            let link_target =
                                fs::read_link(&self.cur).map_err(|source| PathResolveError::Io {
                                    path: self.cur.clone(),
                                    source,
                                })?;
                            if link_target.as_os_str().is_empty() {
                                return Err(PathResolveError::DanglingSymlink {
                                    path: self.cur.clone(),
                                });
                            }
                            let _ = self.cur.pop();
                            self.reset_for_symlink_target(&link_target);
                            self.walk(&link_target, true)
                        }
                        Ok(meta) if meta.is_dir() => Ok(()),
                        Ok(_) => {
                            self.state = CurState::ExistingNonDir;
                            Ok(())
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            self.state = if in_symlink {
                                CurState::DanglingSymlinkTarget
                            } else {
                                CurState::MissingNormal { depth: 1 }
                            };
                            Ok(())
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                            Err(PathResolveError::NotADirectory {
                                path: self.cur.clone(),
                            })
                        }
                        Err(source) => Err(PathResolveError::Io {
                            path: self.cur.clone(),
                            source,
                        }),
                    }
                }
            },
        }
    }
}

fn anchor_path(path: &Path) -> Result<PathBuf, PathResolveError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|source| PathResolveError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(cwd.join(path))
    }
}

/// Strictly resolves `raw_version_dir` using pure `symlink_metadata` + `read_link` POSIX
/// symlink-before-`..` semantics with a single shared `MAX_SYMLINK_EXPANSIONS` budget across the
/// entire call tree, returning both the canonical `TARGET_LOCKS` key and the effective
/// `(version_dir, target_path)` without ever expanding trailing dangling symlinks into
/// non-existent creation targets.
fn resolve_kubectl_target_paths(
    raw_version_dir: &Path,
    bin_name: &str,
) -> Result<ResolvedKubectlPaths, PathResolveError> {
    let anchored_version_dir = anchor_path(raw_version_dir)?;
    let components: Vec<std::path::Component<'_>> = anchored_version_dir.components().collect();
    let last_parent_idx = components
        .iter()
        .rposition(|c| matches!(c, std::path::Component::ParentDir));

    let mut walker = PathWalker::new();
    let mut effective_version_dir: Option<PathBuf> = None;

    for (idx, comp) in components.into_iter().enumerate() {
        walker.step(comp, false)?;

        if let Some(last_idx) = last_parent_idx {
            if idx == last_idx {
                effective_version_dir = Some(walker.cur.clone());
            } else if idx > last_idx
                && let Some(effective) = &mut effective_version_dir
                && let std::path::Component::Normal(seg) = comp
            {
                effective.push(seg);
            }
        }
    }

    if walker.state == CurState::ExistingNonDir {
        return Err(PathResolveError::NotADirectory { path: walker.cur });
    }

    let version_dir = effective_version_dir.unwrap_or_else(|| raw_version_dir.to_path_buf());
    let target_path = version_dir.join(bin_name);
    let lock_key = walker.cur.join(bin_name);

    Ok(ResolvedKubectlPaths {
        lock_key,
        version_dir,
        target_path,
    })
}

fn lock_for_canonical_key(key: PathBuf) -> Arc<tokio::sync::Mutex<()>> {
    let map = TARGET_LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let mut guard = map.lock();
    if guard.len() > 64 {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

fn remove_file_if_same_identity(path: &Path, observed_identity: Option<(u64, u64)>) {
    if let Some(expected) = observed_identity
        && let Some(current) = file_identity(path)
        && current != expected
    {
        tracing::debug!(
            path = %path.display(),
            "skipping corrupt kubectl unlink because target file was replaced concurrently"
        );
        return;
    }
    let _ = fs::remove_file(path);
}

/// Manages version-matched `kubectl` resolution, platform-gated mirror downloads, verification,
/// atomic installation, and offline fallback.
#[derive(Debug, Clone)]
pub struct KubectlManager {
    config: KubectlConfig,
}

impl KubectlManager {
    /// Creates a new [`KubectlManager`] with the given configuration.
    #[must_use]
    pub fn new(config: KubectlConfig) -> Self {
        Self { config }
    }

    /// Returns a reference to this manager's [`KubectlConfig`].
    #[must_use]
    pub fn config(&self) -> &KubectlConfig {
        &self.config
    }

    fn target_os_raw(&self) -> &str {
        self.config
            .target_os_override
            .as_deref()
            .unwrap_or(std::env::consts::OS)
    }

    fn target_arch_raw(&self) -> &str {
        self.config
            .target_arch_override
            .as_deref()
            .unwrap_or(std::env::consts::ARCH)
    }

    /// Enforces platform gating on the requested mirror (forcing [`KubectlDownloadMirror::Default`]
    /// if [`KubectlDownloadMirror::China`] is requested on `macos`/`darwin`).
    #[must_use]
    pub fn effective_mirror(&self, requested: KubectlDownloadMirror) -> KubectlDownloadMirror {
        let allowed = available_mirrors_for_platform(self.target_os_raw());
        if allowed.contains(&requested) {
            requested
        } else {
            KubectlDownloadMirror::Default
        }
    }

    /// Builds the exact download URL for a `kubectl` release version and requested mirror,
    /// applying platform gating and optional mirror URL overrides.
    #[must_use]
    pub fn build_download_url(
        &self,
        kubectl_version: &str,
        requested_mirror: KubectlDownloadMirror,
    ) -> String {
        let effective = self.effective_mirror(requested_mirror);
        let base_url = match effective {
            KubectlDownloadMirror::Default => self
                .config
                .default_mirror_url_override
                .as_deref()
                .unwrap_or(effective.url()),
            KubectlDownloadMirror::China => self
                .config
                .china_mirror_url_override
                .as_deref()
                .unwrap_or(effective.url()),
        };

        let trimmed_base = base_url.trim_end_matches('/');
        let version_no_v = match parse_lenient_k8s_version(kubectl_version) {
            Some((maj, min, patch)) => format!("{maj}.{min}.{patch}"),
            None => DEFAULT_BUNDLED_KUBECTL_VERSION.to_string(),
        };
        let k8s_os = normalize_k8s_os(self.target_os_raw());
        let k8s_arch = normalize_k8s_arch(self.target_arch_raw());
        let bin_name = kubectl_binary_name(k8s_os);

        format!("{trimmed_base}/v{version_no_v}/bin/{k8s_os}/{k8s_arch}/{bin_name}")
    }

    /// Searches `PATH` in pure std for a system-installed `kubectl` executable.
    #[must_use]
    pub fn find_system_kubectl() -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        let bin_name = kubectl_binary_name(normalize_k8s_os(std::env::consts::OS));
        Self::find_kubectl_in_path_os(&path_var, bin_name)
    }

    fn find_kubectl_in_path_os(path_var: &std::ffi::OsStr, bin_name: &str) -> Option<PathBuf> {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Resolves the offline fallback `kubectl` path:
    /// `bundled_kubectl_path` (if configured & exists) -> system `kubectl` on `PATH` -> `"kubectl"`.
    #[must_use]
    pub fn fallback_kubectl_path(&self) -> PathBuf {
        if let Some(bundled) = &self.config.bundled_kubectl_path
            && is_executable_file(bundled)
        {
            return bundled.clone();
        }
        if let Some(system) = Self::find_system_kubectl() {
            return system;
        }
        PathBuf::from(kubectl_binary_name(normalize_k8s_os(self.target_os_raw())))
    }

    /// Resolves the best available `kubectl` binary path for `cluster_version` and `prefs`.
    ///
    /// - When `prefs.download_kubectl_binaries` is `false`, performs zero network I/O and returns
    ///   `prefs.kubectl_binaries_path` (tilde-expanded) or the bundled/system fallback.
    /// - When `prefs.download_kubectl_binaries` is `true`, verifies any cached binary first; if
    ///   missing or invalid, downloads atomically from the effective mirror, sets `0o755`,
    ///   verifies via `kubectl version --client --output json`, and renames into place.
    /// - On any network, HTTP, I/O, or verification failure, cleans up temp artifacts and falls
    ///   back cleanly to the bundled/system `kubectl`.
    pub async fn resolve_kubectl_path(
        &self,
        cluster_version: &str,
        prefs: &UserPreferences,
    ) -> PathBuf {
        if !prefs.download_kubectl_binaries {
            if let Some(custom_path) = prefs
                .kubectl_binaries_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return expand_tilde(custom_path);
            }
            return self.fallback_kubectl_path();
        }

        let target_ver = map_cluster_version_to_kubectl(
            cluster_version,
            Some(&self.config.bundled_kubectl_version),
        );

        let cache_base = prefs
            .download_binaries_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde)
            .unwrap_or_else(|| self.config.binaries_cache_dir.clone());

        let k8s_os = normalize_k8s_os(self.target_os_raw());
        let bin_name = kubectl_binary_name(k8s_os);
        let raw_version_dir = cache_base.join("kubectl").join(&target_ver);

        // Strictly resolve the cache directory once outside the global lock table mutex.
        // Rejects ELOOP cycles/over-depth chains, ENOTDIR non-directory traversals, and
        // dangling `..` traversals cleanly with zero HTTP requests or directory mutations.
        let ResolvedKubectlPaths {
            lock_key,
            version_dir,
            target_path,
        } = match resolve_kubectl_target_paths(&raw_version_dir, bin_name) {
            Ok(resolved) => resolved,
            Err(err) => {
                tracing::warn!(
                    version = %target_ver,
                    cache_dir = %cache_base.display(),
                    error = %err,
                    "invalid kubectl cache path; falling back to bundled/system kubectl"
                );
                return self.fallback_kubectl_path();
            }
        };

        // Serialize per-target-path cache verification, corrupt cleanup, and atomic installation so
        // concurrent callers never race to unlink a freshly installed valid binary and deduplicate
        // downloads cleanly.
        let target_lock = lock_for_canonical_key(lock_key);
        let _path_guard = target_lock.lock().await;

        // Fast path: reuse verified cached binary if present and version-matched.
        if target_path.is_file() {
            let observed_identity = file_identity(&target_path);
            match verify_kubectl_binary_with_timeout(&target_path, self.config.verify_timeout).await
            {
                Ok(info) if versions_match(&info.git_version, &target_ver) => {
                    return target_path;
                }
                Ok(info) => {
                    tracing::warn!(
                        expected = %target_ver,
                        actual = %info.git_version,
                        path = %target_path.display(),
                        "cached kubectl version mismatch; removing and re-downloading"
                    );
                    remove_file_if_same_identity(&target_path, observed_identity);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        path = %target_path.display(),
                        "cached kubectl failed verification; removing and re-downloading"
                    );
                    remove_file_if_same_identity(&target_path, observed_identity);
                }
            }
        }

        match self
            .download_and_install(&target_ver, &version_dir, &target_path, prefs)
            .await
        {
            Ok(()) => target_path,
            Err(err) => {
                tracing::warn!(
                    version = %target_ver,
                    error = %err,
                    "kubectl download/install failed; falling back to bundled/system kubectl"
                );
                self.fallback_kubectl_path()
            }
        }
    }

    async fn download_and_install(
        &self,
        target_ver: &str,
        version_dir: &Path,
        target_path: &Path,
        prefs: &UserPreferences,
    ) -> Result<(), TerminalError> {
        fs::create_dir_all(version_dir).map_err(|err| TerminalError::Path {
            path: version_dir.to_path_buf(),
            reason: err.to_string(),
        })?;

        let mut client_builder = reqwest::Client::builder()
            .timeout(self.config.download_timeout)
            .connect_timeout(self.config.download_timeout.min(Duration::from_secs(15)))
            .tls_danger_accept_invalid_certs(prefs.allow_untrusted_cas);

        if let Some(proxy_url) = prefs
            .https_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let proxy = reqwest::Proxy::all(proxy_url)?;
            client_builder = client_builder.proxy(proxy);
        }

        let client = client_builder.build()?;
        let url = self.build_download_url(target_ver, prefs.download_mirror);
        tracing::debug!(url = %url, version = %target_ver, "downloading kubectl binary");

        let mut response = client.get(&url).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(TerminalError::Kubectl(format!(
                "mirror returned HTTP {status} for {url}"
            )));
        }

        let tmp_name = format!(
            ".kubectl.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        );
        let tmp_path = version_dir.join(tmp_name);
        let mut unlink_guard = TempFileUnlinkGuard::new(tmp_path.clone());

        // Stream chunks directly to disk and ensure file handle is completely closed before exec
        // (closing the writable fd prevents Linux ETXTBSY "Text file busy").
        {
            let file = File::create(&tmp_path).map_err(|err| TerminalError::Path {
                path: tmp_path.clone(),
                reason: err.to_string(),
            })?;
            let mut writer = BufWriter::new(file);
            let mut total_bytes: u64 = 0;

            while let Some(chunk) = response.chunk().await? {
                writer.write_all(&chunk)?;
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            }

            if total_bytes == 0 {
                return Err(TerminalError::Kubectl(format!(
                    "downloaded empty kubectl binary from {url}"
                )));
            }

            writer.flush()?;
            let file = writer.into_inner().map_err(|err| err.into_error())?;
            file.sync_all()?;
            // `file` drops cleanly here before chmod + exec verification.
        }

        #[cfg(unix)]
        {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).map_err(|err| {
                TerminalError::Path {
                    path: tmp_path.clone(),
                    reason: err.to_string(),
                }
            })?;
        }

        let version_info =
            verify_kubectl_binary_with_timeout(&tmp_path, self.config.verify_timeout).await?;
        if !versions_match(&version_info.git_version, target_ver) {
            return Err(TerminalError::Kubectl(format!(
                "downloaded kubectl reported version `{}`, expected `{target_ver}`",
                version_info.git_version
            )));
        }

        fs::rename(&tmp_path, target_path).map_err(|err| TerminalError::Path {
            path: target_path.to_path_buf(),
            reason: err.to_string(),
        })?;
        unlink_guard.defuse();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::TempInitDir;

    #[test]
    fn resolve_kubectl_target_paths_enforces_strict_posix_rules_and_lock_stability() {
        let temp = TempInitDir::new("kubectl-canon-key").expect("temp dir");
        let root = temp.path();

        let real_cache = root.join("real_cache");
        fs::create_dir_all(&real_cache).expect("create real_cache");
        let existing_sub = root.join("existing_sub");
        fs::create_dir_all(&existing_sub).expect("create existing_sub");

        let direct_dir = real_cache.join("kubectl/1.31.15");
        let via_existing_dotdot = root.join("existing_sub/../real_cache/kubectl/1.31.15");
        let via_missing_dotdot = root.join("missing_sub/../real_cache/kubectl/1.31.15");
        let via_curdir = root.join("./real_cache/./kubectl/1.31.15");

        let direct_res = resolve_kubectl_target_paths(&direct_dir, "kubectl").expect("direct");
        let existing_dd_res =
            resolve_kubectl_target_paths(&via_existing_dotdot, "kubectl").expect("existing ..");
        let missing_dd_res =
            resolve_kubectl_target_paths(&via_missing_dotdot, "kubectl").expect("missing ..");
        let curdir_res = resolve_kubectl_target_paths(&via_curdir, "kubectl").expect("curdir");

        assert_eq!(existing_dd_res.lock_key, direct_res.lock_key);
        assert_eq!(missing_dd_res.lock_key, direct_res.lock_key);
        assert_eq!(missing_dd_res.version_dir, direct_res.lock_key.parent().unwrap());
        assert_eq!(curdir_res.lock_key, direct_res.lock_key);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Existing directory symlink matches direct lock key while preserving `link_cache`
            // in effective `version_dir` / `target_path`.
            let link_cache = root.join("link_cache");
            symlink(&real_cache, &link_cache).expect("symlink link_cache");
            let via_link_dir = link_cache.join("kubectl/1.31.15");
            let via_link = resolve_kubectl_target_paths(&via_link_dir, "kubectl").expect("link");
            assert_eq!(via_link.lock_key, direct_res.lock_key);
            assert_eq!(via_link.version_dir, via_link_dir);
            assert_eq!(via_link.target_path, via_link_dir.join("kubectl"));

            // Dangling directory symlink matches before AND after target creation, while keeping
            // `dangling_link` verbatim in `version_dir` for BOTH direct and `missing_sub/../dangling_link`.
            let future_cache = root.join("future_cache");
            let dangling_link = root.join("dangling_link");
            symlink(&future_cache, &dangling_link).expect("symlink dangling_link");
            let dangling_dir = dangling_link.join("kubectl/1.31.15");
            let dangling_dotdot_dir = root.join("missing_sub/../dangling_link/kubectl/1.31.15");
            let future_dir = future_cache.join("kubectl/1.31.15");

            let dangling_before =
                resolve_kubectl_target_paths(&dangling_dir, "kubectl").expect("dangling before");
            let dangling_dd_before = resolve_kubectl_target_paths(&dangling_dotdot_dir, "kubectl")
                .expect("dangling dotdot before");
            let future_before =
                resolve_kubectl_target_paths(&future_dir, "kubectl").expect("future before");
            assert_eq!(dangling_before.lock_key, future_before.lock_key);
            assert_eq!(dangling_dd_before.lock_key, future_before.lock_key);
            assert_eq!(dangling_before.version_dir, dangling_dir);
            assert!(
                dangling_dd_before
                    .version_dir
                    .ends_with("dangling_link/kubectl/1.31.15"),
                "missing_sub/../dangling_link must preserve `dangling_link` instead of rewriting to future_cache, got: {}",
                dangling_dd_before.version_dir.display()
            );

            fs::create_dir_all(&future_dir).expect("create future version dir");
            let dangling_after =
                resolve_kubectl_target_paths(&dangling_dir, "kubectl").expect("dangling after");
            let future_after =
                resolve_kubectl_target_paths(&future_dir, "kubectl").expect("future after");
            assert_eq!(dangling_after.lock_key, dangling_before.lock_key);
            assert_eq!(future_after.lock_key, dangling_before.lock_key);

            // POSIX symlink-before-`..` semantics: `sym_sub -> other/nested` means
            // `sym_sub/../real_cache` resolves to `other/real_cache`, NOT `root/real_cache`.
            let other_nested = root.join("other/nested");
            let other_real = root.join("other/real_cache");
            fs::create_dir_all(&other_nested).expect("create other/nested");
            fs::create_dir_all(&other_real).expect("create other/real_cache");
            let sym_sub = root.join("sym_sub");
            symlink(&other_nested, &sym_sub).expect("symlink sym_sub");
            let via_sym_dotdot = root.join("sym_sub/../real_cache/kubectl/1.31.15");
            let other_direct = other_real.join("kubectl/1.31.15");
            let sym_res = resolve_kubectl_target_paths(&via_sym_dotdot, "kubectl").expect("sym ..");
            let other_res =
                resolve_kubectl_target_paths(&other_direct, "kubectl").expect("other direct");
            assert_eq!(sym_res.lock_key, other_res.lock_key);
            assert_ne!(sym_res.lock_key, direct_res.lock_key);

            // Leaf symlink keeps identical lock key before and after atomic file replacement.
            fs::create_dir_all(&direct_dir).expect("create version_dir");
            let direct_bin = direct_dir.join("kubectl");
            let external_target = root.join("external_bin");
            fs::write(&external_target, "old").expect("write external_bin");
            symlink(&external_target, &direct_bin).expect("symlink leaf kubectl");
            let key_as_symlink = resolve_kubectl_target_paths(&direct_dir, "kubectl")
                .expect("leaf symlink")
                .lock_key;
            assert_eq!(key_as_symlink, direct_res.lock_key);

            let replacement = direct_dir.join(".tmp.new");
            fs::write(&replacement, "new").expect("write replacement");
            fs::rename(&replacement, &direct_bin).expect("replace leaf symlink");
            let key_after_replace = resolve_kubectl_target_paths(&direct_dir, "kubectl")
                .expect("leaf after replace")
                .lock_key;
            assert_eq!(key_after_replace, direct_res.lock_key);

            // Symlink cycle (`loop_a <-> loop_b`) and `loop_a/../real_cache` -> Err(SymlinkLoop).
            let loop_a = root.join("loop_a");
            let loop_b = root.join("loop_b");
            symlink(&loop_b, &loop_a).expect("symlink loop_a");
            symlink(&loop_a, &loop_b).expect("symlink loop_b");
            assert!(matches!(
                resolve_kubectl_target_paths(&loop_a.join("kubectl/1.31.15"), "kubectl"),
                Err(PathResolveError::SymlinkLoop { .. })
            ));
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("loop_a/../real_cache/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::SymlinkLoop { .. })
            ));

            // Exponential branching symlink bomb (`bomb -> bomb/../bomb`) -> Err(SymlinkLoop) < 200ms.
            let bomb = root.join("bomb");
            symlink("bomb/../bomb", &bomb).expect("symlink bomb");
            let t_bomb = std::time::Instant::now();
            assert!(matches!(
                resolve_kubectl_target_paths(&bomb.join("kubectl/1.31.15"), "kubectl"),
                Err(PathResolveError::SymlinkLoop { .. })
            ));
            assert!(
                t_bomb.elapsed() < Duration::from_millis(200),
                "cyclic branching symlink bomb took {:?}",
                t_bomb.elapsed()
            );

            // 18-level acyclic dangling DAG (`dag_s0 -> dag_s1/../dag_s1`, ..., `dag_s18 -> missing`)
            // fails immediately on `..` after dangling target in < 200ms.
            for i in 0..18 {
                let link_path = root.join(format!("dag_s{i}"));
                let target = format!("dag_s{}/../dag_s{}", i + 1, i + 1);
                symlink(&target, &link_path).expect("symlink dag link");
            }
            symlink("dag_missing_target", root.join("dag_s18")).expect("symlink dag leaf");
            let t_dag = std::time::Instant::now();
            assert!(matches!(
                resolve_kubectl_target_paths(&root.join("dag_s0/kubectl/1.31.15"), "kubectl"),
                Err(PathResolveError::DanglingSymlink { .. })
            ));
            assert!(
                t_dag.elapsed() < Duration::from_millis(200),
                "18-level acyclic dangling DAG took {:?}",
                t_dag.elapsed()
            );

            // Upward escape cycle (`up_bomb -> up_bomb/..`) -> Err(SymlinkLoop), zero `..` unwind.
            let up_bomb = root.join("up_bomb");
            symlink("up_bomb/..", &up_bomb).expect("symlink up_bomb");
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("missing_sub/../up_bomb/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::SymlinkLoop { .. })
            ));

            // 45-link ELOOP chain exceeding MAX_SYMLINK_EXPANSIONS (40) -> Err(SymlinkLoop).
            for i in 0..44 {
                symlink(format!("e{}", i + 1), root.join(format!("e{i}"))).expect("chain link");
            }
            symlink(&real_cache, root.join("e44")).expect("chain tail");
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("missing_sub/../e0/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::SymlinkLoop { .. })
            ));

            // Regular file `ENOTDIR` traversals -> Err(NotADirectory).
            let not_a_dir = root.join("not_a_dir");
            fs::write(&not_a_dir, "regular file").expect("write not_a_dir");
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("not_a_dir/../real_cache/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::NotADirectory { .. })
            ));
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("not_a_dir/sub/../../real_cache/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::NotADirectory { .. })
            ));

            // Dangling symlink followed by `..` and symlink target containing `missing_dir/..`
            // -> Err(DanglingSymlink).
            symlink("missing_target", root.join("dangling_sub")).expect("symlink dangling_sub");
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("dangling_sub/../real_cache/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::DanglingSymlink { .. })
            ));
            symlink("missing_dir/../real_cache", root.join("sneaky")).expect("symlink sneaky");
            assert!(matches!(
                resolve_kubectl_target_paths(
                    &root.join("missing_sub/../sneaky/kubectl/1.31.15"),
                    "kubectl"
                ),
                Err(PathResolveError::DanglingSymlink { .. })
            ));
        }
    }
}
