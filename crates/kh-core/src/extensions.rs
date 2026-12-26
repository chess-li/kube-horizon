//! Native manifest-driven Extension Manager core (F07).
//!
//! Supports installing extensions from local directories, `.tar`/`.tgz`/`.tar.gz` archives
//! (from file paths or raw bytes for URL/drag-and-drop bridges), and standalone manifest files
//! (`package.json` and/or `kube-horizon-extension.json`), with:
//!
//! - Strict archive & filesystem security (path traversal, absolute path, symlink/hardlink/device
//!   rejection, and bounded streaming decompression-bomb guards).
//! - Full SemVer 2.0.0 + npm `engines.lens` range compatibility evaluation against host `6.5.0`.
//! - Persistent lifecycle management (`Enabled` / `Disabled` / `Incompatible`) backed by
//!   `lens-extensions.json` via [`PersistenceManager`], fixing upstream EC#8 (`"Enable"` label).
//! - Declarative hook aggregation (`weblinks`, `commands`, `status_bar_items`, `sidebar_items`,
//!   `yaml_templates`) strictly from enabled, compatible extensions.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::persistence::{
    ExtensionsStoreState, PersistedExtensionState, PersistenceError, PersistenceManager,
};

/// Host OpenLens extension API compatibility version (`packages/core/package.json` `6.5.0`).
pub const HOST_LENS_VERSION: &str = "6.5.0";

/// Maximum total uncompressed bytes accepted when installing an extension archive or directory (64 MiB).
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum uncompressed size of any single file inside an extension archive or directory (16 MiB).
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of filesystem entries allowed in an extension archive or directory.
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;

/// Maximum manifest JSON file size (2 MiB).
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

/// Standard npm manifest filename.
pub const PACKAGE_JSON_FILE: &str = "package.json";

/// Kube Horizon native declarative extension manifest filename.
pub const KH_MANIFEST_FILE: &str = "kube-horizon-extension.json";

/// Errors returned by extension discovery, installation, validation, and lifecycle operations.
#[derive(Debug, Error)]
pub enum ExtensionError {
    /// Filesystem I/O failure.
    #[error("extension I/O error at '{path}': {source}")]
    Io {
        /// Path associated with the failure.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Persistence layer failure while reading or writing `lens-extensions.json`.
    #[error("extension persistence error: {0}")]
    Persistence(#[from] PersistenceError),
    /// Neither `package.json` nor `kube-horizon-extension.json` was found in the extension bundle.
    #[error("invalid extension bundle: neither package.json nor kube-horizon-extension.json found")]
    MissingManifest,
    /// Manifest JSON could not be parsed or failed validation.
    #[error("invalid extension manifest: {0}")]
    InvalidManifest(String),
    /// Archive could not be decoded as a valid `.tar` or `.tgz` stream.
    #[error("invalid extension archive: {0}")]
    InvalidArchive(String),
    /// Archive or source directory contained a forbidden path, symlink, hardlink, or special file.
    #[error("unsafe extension entry '{path}': {reason}")]
    UnsafeArchiveEntry {
        /// Offending entry path.
        path: String,
        /// Human-readable security rejection reason.
        reason: String,
    },
    /// Archive or directory exceeded entry count, per-file size, or total uncompressed size limits.
    #[error("extension archive limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
    /// Requested extension ID was not found in the manager.
    #[error("extension '{0}' not found")]
    NotFound(String),
    /// Attempted to enable or disable an extension that is incompatible with the host version.
    #[error("extension '{id}' is incompatible with host version {HOST_LENS_VERSION}: {reason}")]
    Incompatible {
        /// Extension identifier.
        id: String,
        /// Compatibility rejection detail.
        reason: String,
    },
    /// Invalid `engines.lens` syntax under strict upstream OpenLens compatibility check.
    #[error("{0}")]
    InvalidEngineRange(String),
    /// Raw install input string was not a valid URL, path, or npm package specifier.
    #[error("Invalid URL, absolute path, or extension name")]
    InvalidInstallInput,
}

/// Lifecycle status of an installed extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionStatus {
    /// Compatible and actively contributing hooks.
    Enabled,
    /// Compatible but currently disabled by the user.
    Disabled,
    /// Incompatible with [`HOST_LENS_VERSION`]; cannot be enabled.
    Incompatible,
}

impl ExtensionStatus {
    /// Returns the human-readable status label shown in the Extensions UI.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Incompatible => "Incompatible",
        }
    }

    /// Returns the action button label for toggling this extension, fixing upstream EC#8
    /// (disabled extensions display `"Enable"` instead of `"Enabled"`, and incompatible
    /// extensions omit the toggle action).
    pub const fn toggle_action_label(self) -> Option<&'static str> {
        match self {
            Self::Enabled => Some("Disable"),
            Self::Disabled => Some("Enable"),
            Self::Incompatible => None,
        }
    }
}

/// Engine compatibility constraints declared in an extension manifest (`manifest.engines`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExtensionEngines {
    /// OpenLens API version range (e.g. `"^6.5.0"`, `">=6.0.0 <7.0.0"`, `"6.5.x"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens: Option<String>,
}

/// Execution scope for an extension-contributed Command Palette command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionCommandScope {
    /// Available everywhere in the application (default).
    #[default]
    Global,
    /// Available only when viewing a Kubernetes cluster.
    Cluster,
    /// Available only when a matching catalog entity is active.
    Entity,
}

/// Alignment side for an extension-contributed StatusBar item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusBarPosition {
    /// Anchored to the left side of the StatusBar (default).
    #[default]
    Left,
    /// Anchored to the right side of the StatusBar.
    Right,
}

/// Declarative hook 1: Catalog WebLink contributed by an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionWebLinkHook {
    /// Optional explicit entity UID override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Display name in the Catalog Web Links category.
    pub name: String,
    /// Target URL.
    pub url: String,
}

/// Declarative hook 2: Command Palette command contributed by an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionCommandHook {
    /// Stable command identifier.
    pub id: String,
    /// User-visible Command Palette title.
    pub title: String,
    /// Visibility scope (`global`, `cluster`, or `entity`).
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub scope: ExtensionCommandScope,
    /// Declarative action target (route, deep link, or command URI).
    pub action: String,
}

/// Declarative hook 3: StatusBar item contributed by an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionStatusBarItemHook {
    /// Stable item identifier.
    pub id: String,
    /// Text label displayed in the bottom StatusBar.
    pub label: String,
    /// Left or right StatusBar placement.
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub position: StatusBarPosition,
    /// Optional hover tooltip text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    /// Optional command ID or action invoked on click.
    #[serde(
        rename = "commandId",
        alias = "command_id",
        alias = "action",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub command_id: Option<String>,
}

fn default_sidebar_order() -> i32 {
    100
}

fn deserialize_sidebar_order<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i32>::deserialize(deserializer)?.unwrap_or_else(default_sidebar_order))
}

/// Declarative hook 4: Cluster Sidebar navigation item contributed by an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSidebarItemHook {
    /// Stable sidebar node identifier.
    pub id: String,
    /// Optional parent sidebar category ID (top-level when `None`).
    #[serde(
        rename = "parentId",
        alias = "parent_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_id: Option<String>,
    /// Visible sidebar entry label.
    pub title: String,
    /// Target route path.
    pub route: String,
    /// Relative sort order (default `100`).
    #[serde(
        default = "default_sidebar_order",
        deserialize_with = "deserialize_sidebar_order",
        alias = "orderNumber",
        alias = "order_number"
    )]
    pub order: i32,
    /// Optional Material icon name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Declarative hook 5: Custom Create-Resource YAML template contributed by an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionYamlTemplateHook {
    /// Template display name.
    pub name: String,
    /// Optional template group/folder label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Raw YAML template body.
    #[serde(alias = "yaml", alias = "template")]
    pub content: String,
}

/// Collection of all 5 native declarative extension hook types.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeclarativeHooks {
    /// Contributed catalog Web Links.
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub weblinks: Vec<ExtensionWebLinkHook>,
    /// Contributed Command Palette commands.
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub commands: Vec<ExtensionCommandHook>,
    /// Contributed bottom StatusBar items.
    #[serde(
        rename = "statusBarItems",
        alias = "status_bar_items",
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub status_bar_items: Vec<ExtensionStatusBarItemHook>,
    /// Contributed cluster Sidebar items.
    #[serde(
        rename = "sidebarItems",
        alias = "sidebar_items",
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub sidebar_items: Vec<ExtensionSidebarItemHook>,
    /// Contributed Create-Resource YAML templates.
    #[serde(
        rename = "yamlTemplates",
        alias = "yaml_templates",
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub yaml_templates: Vec<ExtensionYamlTemplateHook>,
}

impl DeclarativeHooks {
    /// Appends all hooks from `other` into `self`.
    pub fn extend_from(&mut self, other: &Self) {
        self.weblinks.extend(other.weblinks.iter().cloned());
        self.commands.extend(other.commands.iter().cloned());
        self.status_bar_items
            .extend(other.status_bar_items.iter().cloned());
        self.sidebar_items
            .extend(other.sidebar_items.iter().cloned());
        self.yaml_templates
            .extend(other.yaml_templates.iter().cloned());
    }

    /// Returns `true` if no hooks of any kind are present.
    pub fn is_empty(&self) -> bool {
        self.weblinks.is_empty()
            && self.commands.is_empty()
            && self.status_bar_items.is_empty()
            && self.sidebar_items.is_empty()
            && self.yaml_templates.is_empty()
    }
}

/// Alias for [`DeclarativeHooks`] returned by [`ExtensionManager::active_hooks`].
pub type ActiveExtensionHooks = DeclarativeHooks;

/// Parsed extension manifest (`package.json` and/or `kube-horizon-extension.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    /// Unique extension package name (e.g. `"my-ext"` or `"@publisher/my-ext"`).
    pub name: String,
    /// Extension version string.
    pub version: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional publisher name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Host engine compatibility declarations (`engines.lens`).
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default"
    )]
    pub engines: ExtensionEngines,
    /// Native declarative hooks contributed by this extension.
    #[serde(
        default,
        deserialize_with = "crate::persistence::deserialize_null_default",
        alias = "kubeHorizon",
        alias = "kube_horizon",
        alias = "contributes"
    )]
    pub hooks: DeclarativeHooks,
}

impl ExtensionManifest {
    /// Validates required manifest fields and checks `name` against path-traversal characters.
    pub fn validate(&self) -> Result<(), ExtensionError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ExtensionError::InvalidManifest(
                "manifest 'name' must be non-empty".to_string(),
            ));
        }
        if name != self.name {
            return Err(ExtensionError::InvalidManifest(
                "manifest 'name' must not have leading or trailing whitespace".to_string(),
            ));
        }
        if name.len() > 214 {
            return Err(ExtensionError::InvalidManifest(
                "manifest 'name' exceeds 214 characters".to_string(),
            ));
        }
        if name.contains('\0')
            || name.contains('\\')
            || name.contains("..")
            || name
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(ExtensionError::InvalidManifest(format!(
                "manifest 'name' contains forbidden characters: '{name}'"
            )));
        }
        if let Some(scoped) = name.strip_prefix('@') {
            let Some((scope, pkg)) = scoped.split_once('/') else {
                return Err(ExtensionError::InvalidManifest(format!(
                    "scoped manifest 'name' must be '@scope/pkg': '{name}'"
                )));
            };
            if scope.is_empty()
                || pkg.is_empty()
                || pkg.contains('/')
                || scope.starts_with('.')
                || pkg.starts_with('.')
            {
                return Err(ExtensionError::InvalidManifest(format!(
                    "invalid scoped manifest 'name': '{name}'"
                )));
            }
        } else if name.contains('/') || name.starts_with('.') {
            return Err(ExtensionError::InvalidManifest(format!(
                "unscoped manifest 'name' cannot contain '/' or start with '.': '{name}'"
            )));
        }

        if self.version.trim().is_empty() {
            return Err(ExtensionError::InvalidManifest(
                "manifest 'version' must be non-empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Evaluates compatibility of this manifest against `host_version`.
    ///
    /// Returns `(true, None)` when compatible (including when `engines.lens` is omitted)
    /// or `(false, Some(reason))` when incompatible.
    pub fn check_compatibility(&self, host_version: &str) -> (bool, Option<String>) {
        match self.engines.lens.as_deref() {
            None => (true, None),
            Some(range) => {
                if is_lens_engine_compatible(range, host_version) {
                    (true, None)
                } else {
                    (
                        false,
                        Some(format!(
                            "engines.lens '{range}' is not satisfied by host version {host_version}"
                        )),
                    )
                }
            }
        }
    }
}

/// Parsed user input from the Extensions page install box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionInstallInput {
    /// HTTP/HTTPS tarball URL.
    Url(String),
    /// Local filesystem directory, `.tar`/`.tgz`/`.tar.gz`, or manifest file path.
    LocalPath(PathBuf),
    /// Registry package specification (`[@scope/]name[@version]`).
    NpmPackage {
        /// Optional `@scope` (without leading `@`).
        scope: Option<String>,
        /// Package name.
        name: String,
        /// Optional version or tag after `@`.
        version: Option<String>,
    },
}

impl ExtensionInstallInput {
    /// Classifies raw user install input into a URL, local path, or npm package specifier.
    pub fn parse(raw: &str) -> Result<Self, ExtensionError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(ExtensionError::InvalidInstallInput);
        }

        // 1. HTTP / HTTPS URL
        if let Some(rest) = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
        {
            if rest.is_empty() || trimmed.chars().any(char::is_whitespace) {
                return Err(ExtensionError::InvalidInstallInput);
            }
            let host = rest.split('/').next().unwrap_or("");
            if host.is_empty() {
                return Err(ExtensionError::InvalidInstallInput);
            }
            return Ok(Self::Url(trimmed.to_string()));
        }

        // Reject unsupported URL schemes (e.g. file://, ftp://, javascript:)
        if trimmed.contains("://") {
            return Err(ExtensionError::InvalidInstallInput);
        }

        // 2. Local filesystem path (Unix/Windows/relative/home or known archive/manifest extension)
        let lower = trimmed.to_ascii_lowercase();
        let is_windows_drive = trimmed.len() >= 3
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
            && matches!(trimmed.as_bytes()[2], b'/' | b'\\');
        let looks_like_path = trimmed.starts_with('/')
            || trimmed.starts_with("./")
            || trimmed.starts_with("../")
            || trimmed.starts_with("~/")
            || trimmed.starts_with('\\')
            || is_windows_drive
            || lower.ends_with(".tgz")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tar")
            || lower.ends_with(".json");

        if looks_like_path {
            return Ok(Self::LocalPath(PathBuf::from(trimmed)));
        }

        // 3. npm package specifier: [@scope/]name[@version]
        if trimmed.chars().any(char::is_whitespace) {
            return Err(ExtensionError::InvalidInstallInput);
        }

        let (scope, rest) = if let Some(after_at) = trimmed.strip_prefix('@') {
            let Some((scope_part, pkg_part)) = after_at.split_once('/') else {
                return Err(ExtensionError::InvalidInstallInput);
            };
            if !is_valid_npm_ident(scope_part) {
                return Err(ExtensionError::InvalidInstallInput);
            }
            (Some(scope_part.to_string()), pkg_part)
        } else {
            (None, trimmed)
        };

        let (name_part, version) = match rest.split_once('@') {
            Some((n, v)) => {
                if v.is_empty() || v.contains('@') || v.contains('/') {
                    return Err(ExtensionError::InvalidInstallInput);
                }
                (n, Some(v.to_string()))
            }
            None => (rest, None),
        };

        if !is_valid_npm_ident(name_part) {
            return Err(ExtensionError::InvalidInstallInput);
        }

        Ok(Self::NpmPackage {
            scope,
            name: name_part.to_string(),
            version,
        })
    }
}

fn is_valid_npm_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 214
        && !ident.starts_with('.')
        && !ident.starts_with('_')
        && !ident.contains("..")
        && ident
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

// ---------------------------------------------------------------------------
// SemVer 2.0.0 & npm `engines.lens` Range Engine (Zero External Crates)
// ---------------------------------------------------------------------------

/// A single SemVer 2.0.0 prerelease identifier (numeric or alphanumeric).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrereleaseIdent {
    /// Pure ASCII-digit numeric identifier (compared numerically, always `< AlphaNumeric`).
    Numeric(u64),
    /// Alphanumeric identifier containing at least one non-digit (compared lexically).
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// SemVer 2.0.0 version triple with optional prerelease identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Optional dot-separated prerelease identifiers (empty for stable releases).
    pub prerelease: Vec<PrereleaseIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl SemVer {
    /// Parses a full SemVer 2.0.0 string (`[v]MAJOR.MINOR.PATCH[-prerelease][+build]`).
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let body = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);

        let (without_build, build) = match body.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (body, None),
        };
        if let Some(b) = build
            && !is_valid_build_metadata(b)
        {
            return None;
        }

        let (core, pre_str) = match without_build.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (without_build, None),
        };

        let mut parts = core.split('.');
        let major = parse_semver_num(parts.next()?)?;
        let minor = parse_semver_num(parts.next()?)?;
        let patch = parse_semver_num(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }

        let prerelease = match pre_str {
            Some(pre) => parse_prerelease(pre)?,
            None => Vec::new(),
        };

        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    fn release(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease: Vec::new(),
        }
    }

    fn pre_zero(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease: vec![PrereleaseIdent::Numeric(0)],
        }
    }
}

fn parse_semver_num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn is_valid_build_metadata(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_prerelease(s: &str) -> Option<Vec<PrereleaseIdent>> {
    if s.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in s.split('.') {
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        if part.bytes().all(|b| b.is_ascii_digit()) {
            let num = parse_semver_num(part)?;
            out.push(PrereleaseIdent::Numeric(num));
        } else {
            out.push(PrereleaseIdent::AlphaNumeric(part.to_string()));
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
struct PrimitiveComparator {
    op: CmpOp,
    version: SemVer,
    /// True when `version.prerelease` came directly from user input rather than synthetic `-0` bounds.
    explicit_prerelease: bool,
}

impl PrimitiveComparator {
    fn new(op: CmpOp, version: SemVer, explicit_prerelease: bool) -> Self {
        Self {
            op,
            version,
            explicit_prerelease,
        }
    }

    fn matches(&self, host: &SemVer) -> bool {
        match self.op {
            CmpOp::Eq => host == &self.version,
            CmpOp::Lt => host < &self.version,
            CmpOp::Le => host <= &self.version,
            CmpOp::Gt => host > &self.version,
            CmpOp::Ge => host >= &self.version,
        }
    }
}

#[derive(Debug, Clone)]
struct PartialVersion {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    prerelease: Vec<PrereleaseIdent>,
}

fn is_wildcard_part(s: &str) -> bool {
    matches!(s, "*" | "x" | "X")
}

fn parse_partial_version(raw: &str) -> Option<PartialVersion> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let (without_build, build) = match body.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (body, None),
    };
    if let Some(b) = build
        && !is_valid_build_metadata(b)
    {
        return None;
    }

    let (core, pre_str) = match without_build.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }

    let parse_opt = |p: &str| -> Option<Option<u64>> {
        if is_wildcard_part(p) {
            Some(None)
        } else {
            Some(Some(parse_semver_num(p)?))
        }
    };

    let major = parse_opt(parts[0])?;
    let minor = match parts.get(1) {
        Some(p) => parse_opt(p)?,
        None => None,
    };
    let patch = match parts.get(2) {
        Some(p) => parse_opt(p)?,
        None => None,
    };

    // Wildcard major cannot have numeric minor/patch; wildcard minor cannot have numeric patch.
    if major.is_none() && (minor.is_some() || patch.is_some()) {
        return None;
    }
    if minor.is_none() && patch.is_some() {
        return None;
    }

    let prerelease = match pre_str {
        Some(pre) => {
            // Prerelease only valid on full major.minor.patch versions.
            if major.is_none() || minor.is_none() || patch.is_none() {
                return None;
            }
            parse_prerelease(pre)?
        }
        None => Vec::new(),
    };

    Some(PartialVersion {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn expand_hyphen_range(lhs_raw: &str, rhs_raw: &str) -> Option<Vec<PrimitiveComparator>> {
    let lhs = parse_partial_version(lhs_raw)?;
    let rhs = parse_partial_version(rhs_raw)?;
    let mut out = Vec::new();

    if let Some(maj) = lhs.major {
        let min = lhs.minor.unwrap_or(0);
        let pat = lhs.patch.unwrap_or(0);
        let has_pre = !lhs.prerelease.is_empty();
        out.push(PrimitiveComparator::new(
            CmpOp::Ge,
            SemVer {
                major: maj,
                minor: min,
                patch: pat,
                prerelease: lhs.prerelease,
            },
            has_pre,
        ));
    }

    if let Some(maj) = rhs.major {
        match (rhs.minor, rhs.patch) {
            (Some(min), Some(pat)) => {
                let has_pre = !rhs.prerelease.is_empty();
                out.push(PrimitiveComparator::new(
                    CmpOp::Le,
                    SemVer {
                        major: maj,
                        minor: min,
                        patch: pat,
                        prerelease: rhs.prerelease,
                    },
                    has_pre,
                ));
            }
            (Some(min), None) => {
                let next_min = min.checked_add(1)?;
                out.push(PrimitiveComparator::new(
                    CmpOp::Lt,
                    SemVer::pre_zero(maj, next_min, 0),
                    false,
                ));
            }
            (None, None) => {
                let next_maj = maj.checked_add(1)?;
                out.push(PrimitiveComparator::new(
                    CmpOp::Lt,
                    SemVer::pre_zero(next_maj, 0, 0),
                    false,
                ));
            }
            (None, Some(_)) => return None,
        }
    }

    Some(out)
}

fn expand_single_comparator(token: &str) -> Option<Vec<PrimitiveComparator>> {
    let (prefix, rest) = if let Some(r) = token.strip_prefix(">=") {
        (">=", r)
    } else if let Some(r) = token.strip_prefix("<=") {
        ("<=", r)
    } else if let Some(r) = token.strip_prefix('>') {
        (">", r)
    } else if let Some(r) = token.strip_prefix('<') {
        ("<", r)
    } else if let Some(r) = token.strip_prefix('^') {
        ("^", r)
    } else if let Some(r) = token.strip_prefix('~') {
        ("~", r)
    } else if let Some(r) = token.strip_prefix('=') {
        ("=", r)
    } else {
        ("", token)
    };

    let pv = parse_partial_version(rest)?;
    let mut out = Vec::new();

    match prefix {
        "^" => {
            let Some(maj) = pv.major else {
                // `^*` matches everything >= 0.0.0
                out.push(PrimitiveComparator::new(
                    CmpOp::Ge,
                    SemVer::release(0, 0, 0),
                    false,
                ));
                return Some(out);
            };
            let min = pv.minor.unwrap_or(0);
            let pat = pv.patch.unwrap_or(0);
            let has_pre = !pv.prerelease.is_empty();
            out.push(PrimitiveComparator::new(
                CmpOp::Ge,
                SemVer {
                    major: maj,
                    minor: min,
                    patch: pat,
                    prerelease: pv.prerelease,
                },
                has_pre,
            ));

            let upper = if maj > 0 {
                SemVer::pre_zero(maj.checked_add(1)?, 0, 0)
            } else if let Some(m) = pv.minor {
                if m > 0 {
                    SemVer::pre_zero(0, m.checked_add(1)?, 0)
                } else if let Some(p) = pv.patch {
                    SemVer::pre_zero(0, 0, p.checked_add(1)?)
                } else {
                    SemVer::pre_zero(0, 1, 0)
                }
            } else {
                SemVer::pre_zero(1, 0, 0)
            };
            out.push(PrimitiveComparator::new(CmpOp::Lt, upper, false));
        }
        "~" => {
            let Some(maj) = pv.major else {
                out.push(PrimitiveComparator::new(
                    CmpOp::Ge,
                    SemVer::release(0, 0, 0),
                    false,
                ));
                return Some(out);
            };
            let min = pv.minor.unwrap_or(0);
            let pat = pv.patch.unwrap_or(0);
            let has_pre = !pv.prerelease.is_empty();
            out.push(PrimitiveComparator::new(
                CmpOp::Ge,
                SemVer {
                    major: maj,
                    minor: min,
                    patch: pat,
                    prerelease: pv.prerelease,
                },
                has_pre,
            ));

            let upper = if let Some(m) = pv.minor {
                SemVer::pre_zero(maj, m.checked_add(1)?, 0)
            } else {
                SemVer::pre_zero(maj.checked_add(1)?, 0, 0)
            };
            out.push(PrimitiveComparator::new(CmpOp::Lt, upper, false));
        }
        "" | "=" => {
            let Some(maj) = pv.major else {
                out.push(PrimitiveComparator::new(
                    CmpOp::Ge,
                    SemVer::release(0, 0, 0),
                    false,
                ));
                return Some(out);
            };
            match (pv.minor, pv.patch) {
                (Some(min), Some(pat)) => {
                    let has_pre = !pv.prerelease.is_empty();
                    out.push(PrimitiveComparator::new(
                        CmpOp::Eq,
                        SemVer {
                            major: maj,
                            minor: min,
                            patch: pat,
                            prerelease: pv.prerelease,
                        },
                        has_pre,
                    ));
                }
                (Some(min), None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Ge,
                        SemVer::release(maj, min, 0),
                        false,
                    ));
                    out.push(PrimitiveComparator::new(
                        CmpOp::Lt,
                        SemVer::pre_zero(maj, min.checked_add(1)?, 0),
                        false,
                    ));
                }
                (None, None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Ge,
                        SemVer::release(maj, 0, 0),
                        false,
                    ));
                    out.push(PrimitiveComparator::new(
                        CmpOp::Lt,
                        SemVer::pre_zero(maj.checked_add(1)?, 0, 0),
                        false,
                    ));
                }
                (None, Some(_)) => return None,
            }
        }
        ">=" => {
            let maj = pv.major.unwrap_or(0);
            let min = pv.minor.unwrap_or(0);
            let pat = pv.patch.unwrap_or(0);
            let has_pre = !pv.prerelease.is_empty();
            out.push(PrimitiveComparator::new(
                CmpOp::Ge,
                SemVer {
                    major: maj,
                    minor: min,
                    patch: pat,
                    prerelease: pv.prerelease,
                },
                has_pre,
            ));
        }
        "<=" => {
            if let Some(maj) = pv.major {
                match (pv.minor, pv.patch) {
                    (Some(min), Some(pat)) => {
                        let has_pre = !pv.prerelease.is_empty();
                        out.push(PrimitiveComparator::new(
                            CmpOp::Le,
                            SemVer {
                                major: maj,
                                minor: min,
                                patch: pat,
                                prerelease: pv.prerelease,
                            },
                            has_pre,
                        ));
                    }
                    (Some(min), None) => {
                        out.push(PrimitiveComparator::new(
                            CmpOp::Lt,
                            SemVer::pre_zero(maj, min.checked_add(1)?, 0),
                            false,
                        ));
                    }
                    (None, None) => {
                        out.push(PrimitiveComparator::new(
                            CmpOp::Lt,
                            SemVer::pre_zero(maj.checked_add(1)?, 0, 0),
                            false,
                        ));
                    }
                    (None, Some(_)) => return None,
                }
            } else {
                out.push(PrimitiveComparator::new(
                    CmpOp::Ge,
                    SemVer::release(0, 0, 0),
                    false,
                ));
            }
        }
        ">" => {
            let Some(maj) = pv.major else {
                // `>*` matches nothing
                out.push(PrimitiveComparator::new(
                    CmpOp::Lt,
                    SemVer::pre_zero(0, 0, 0),
                    false,
                ));
                return Some(out);
            };
            match (pv.minor, pv.patch) {
                (Some(min), Some(pat)) => {
                    let has_pre = !pv.prerelease.is_empty();
                    out.push(PrimitiveComparator::new(
                        CmpOp::Gt,
                        SemVer {
                            major: maj,
                            minor: min,
                            patch: pat,
                            prerelease: pv.prerelease,
                        },
                        has_pre,
                    ));
                }
                (Some(min), None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Ge,
                        SemVer::release(maj, min.checked_add(1)?, 0),
                        false,
                    ));
                }
                (None, None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Ge,
                        SemVer::release(maj.checked_add(1)?, 0, 0),
                        false,
                    ));
                }
                (None, Some(_)) => return None,
            }
        }
        "<" => {
            let Some(maj) = pv.major else {
                out.push(PrimitiveComparator::new(
                    CmpOp::Lt,
                    SemVer::pre_zero(0, 0, 0),
                    false,
                ));
                return Some(out);
            };
            match (pv.minor, pv.patch) {
                (Some(min), Some(pat)) => {
                    let has_pre = !pv.prerelease.is_empty();
                    out.push(PrimitiveComparator::new(
                        CmpOp::Lt,
                        SemVer {
                            major: maj,
                            minor: min,
                            patch: pat,
                            prerelease: pv.prerelease,
                        },
                        has_pre,
                    ));
                }
                (Some(min), None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Lt,
                        SemVer::pre_zero(maj, min, 0),
                        false,
                    ));
                }
                (None, None) => {
                    out.push(PrimitiveComparator::new(
                        CmpOp::Lt,
                        SemVer::pre_zero(maj, 0, 0),
                        false,
                    ));
                }
                (None, Some(_)) => return None,
            }
        }
        _ => return None,
    }

    Some(out)
}

fn parse_comparator_set(branch: &str) -> Option<Vec<PrimitiveComparator>> {
    let raw_tokens: Vec<&str> = branch.split_whitespace().collect();
    if raw_tokens.is_empty() {
        return None;
    }

    // Merge spaced operators (`>= 6.0.0` -> `>=6.0.0`, `^ 6.5` -> `^6.5`).
    let mut tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
    let mut i = 0;
    while i < raw_tokens.len() {
        let tok = raw_tokens[i];
        if matches!(tok, ">=" | "<=" | ">" | "<" | "=" | "^" | "~") {
            let next = raw_tokens.get(i + 1)?;
            tokens.push(format!("{tok}{next}"));
            i += 2;
        } else {
            tokens.push(tok.to_string());
            i += 1;
        }
    }

    let mut comparators = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        if tokens.get(idx + 1).is_some_and(|t| t == "-") {
            let rhs = tokens.get(idx + 2)?;
            comparators.extend(expand_hyphen_range(&tokens[idx], rhs)?);
            idx += 3;
        } else if tokens[idx] == "-" {
            return None;
        } else {
            comparators.extend(expand_single_comparator(&tokens[idx])?);
            idx += 1;
        }
    }

    if comparators.is_empty() {
        return None;
    }
    Some(comparators)
}

fn comparator_set_matches(set: &[PrimitiveComparator], host: &SemVer) -> bool {
    if !set.iter().all(|cmp| cmp.matches(host)) {
        return false;
    }

    if !host.prerelease.is_empty() {
        // npm semver rule: a prerelease host only matches if at least one comparator in
        // this AND-branch explicitly specifies a prerelease on the same (major, minor, patch).
        let allowed_tuple = set.iter().any(|cmp| {
            cmp.explicit_prerelease
                && cmp.version.major == host.major
                && cmp.version.minor == host.minor
                && cmp.version.patch == host.patch
        });
        if !allowed_tuple {
            return false;
        }
    }

    true
}

/// Evaluates whether `host_version` satisfies an npm SemVer range expression (`engines.lens`).
///
/// Supports `||` unions, space-separated AND comparators, caret (`^`), tilde (`~`), hyphen
/// ranges (`A - B`), comparison operators (`>=`, `<=`, `>`, `<`, `=`), exact versions,
/// wildcards / X-ranges (`*`, `x`, `6.*`, `6.5.x`), and SemVer 2.0.0 prereleases.
/// Returns `false` for empty or malformed ranges or invalid host versions.
pub fn is_lens_engine_compatible(range: &str, host_version: &str) -> bool {
    let Some(host) = SemVer::parse(host_version) else {
        return false;
    };
    let trimmed = range.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Parse ALL OR-branches upfront so partially-malformed ranges like `"^6.0.0 || bad"` fail cleanly.
    let mut branches = Vec::new();
    for branch in trimmed.split("||") {
        let Some(parsed) = parse_comparator_set(branch) else {
            return false;
        };
        branches.push(parsed);
    }

    branches
        .iter()
        .any(|set| comparator_set_matches(set, &host))
}

/// Evaluates compatibility using upstream OpenLens's strict `isCompatibleExtension` rule
/// (`packages/core/src/extensions/extension-discovery/is-compatible-extension/is-compatible-extension.ts`).
///
/// Requires `range` to start with `^` or a digit followed by `MAJOR.MINOR`, coerces to `^MAJOR.MINOR`,
/// and checks against `host_version`.
pub fn is_upstream_openlens_compatible(
    range: &str,
    host_version: &str,
) -> Result<bool, ExtensionError> {
    let error_msg = || {
        format!(
            "Invalid format for \"manifest.engines.lens\"=\"{range}\"\n\
             Range versions can only be specified starting with '^'.\n\
             Otherwise it's recommended to use plain %MAJOR.%MINOR to match with supported Lens version."
        )
    };

    let rest = range.strip_prefix('^').unwrap_or(range);
    let mut chars = rest.char_indices().peekable();

    let maj_start = 0;
    while chars.peek().is_some_and(|(_, c)| c.is_ascii_digit()) {
        chars.next();
    }
    let maj_end = chars.peek().map_or(rest.len(), |(i, _)| *i);
    if maj_end == maj_start {
        return Err(ExtensionError::InvalidEngineRange(error_msg()));
    }
    if chars.next().map(|(_, c)| c) != Some('.') {
        return Err(ExtensionError::InvalidEngineRange(error_msg()));
    }
    let min_start = chars.peek().map_or(rest.len(), |(i, _)| *i);
    while chars.peek().is_some_and(|(_, c)| c.is_ascii_digit()) {
        chars.next();
    }
    let min_end = chars.peek().map_or(rest.len(), |(i, _)| *i);
    if min_end == min_start {
        return Err(ExtensionError::InvalidEngineRange(error_msg()));
    }
    // Enforce word boundary after `%MAJOR.%MINOR` (reject e.g. `6.5abc`).
    if let Some((_, next_ch)) = chars.peek()
        && (next_ch.is_ascii_alphanumeric() || *next_ch == '_')
    {
        return Err(ExtensionError::InvalidEngineRange(error_msg()));
    }

    let major: u64 = rest[maj_start..maj_end]
        .parse()
        .map_err(|_| ExtensionError::InvalidEngineRange(error_msg()))?;
    let minor: u64 = rest[min_start..min_end]
        .parse()
        .map_err(|_| ExtensionError::InvalidEngineRange(error_msg()))?;

    let coerced_caret = format!("^{major}.{minor}");
    Ok(is_lens_engine_compatible(&coerced_caret, host_version))
}

// ---------------------------------------------------------------------------
// ExtensionRecord & Archive/Directory Secure Staging
// ---------------------------------------------------------------------------

/// Runtime metadata for a single installed extension managed by [`ExtensionManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionRecord {
    /// Canonical extension identifier (`manifest.name`).
    pub id: String,
    /// Parsed extension manifest (`package.json` / `kube-horizon-extension.json`).
    pub manifest: ExtensionManifest,
    /// Absolute directory on disk where this extension is installed.
    #[serde(rename = "installDir", alias = "install_dir")]
    pub install_dir: PathBuf,
    /// Current lifecycle status (`Enabled`, `Disabled`, or `Incompatible`).
    pub status: ExtensionStatus,
    /// Whether `manifest.engines.lens` is satisfied by [`HOST_LENS_VERSION`].
    pub compatible: bool,
    /// Optional explanation when `compatible == false`.
    #[serde(
        rename = "compatibilityReason",
        alias = "compatibility_reason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub compatibility_reason: Option<String>,
}

struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    fn create(extensions_dir: &Path) -> Result<Self, ExtensionError> {
        fs::create_dir_all(extensions_dir).map_err(|source| ExtensionError::Io {
            path: extensions_dir.to_path_buf(),
            source,
        })?;
        let path = extensions_dir.join(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&path).map_err(|source| ExtensionError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic, path-safe directory slug (`[a-z0-9-]`) derived from `extension_id`.
fn safe_install_dir_name(extension_id: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in extension_id.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "ext" } else { slug };
    let hash = format!("{:x}", md5::compute(extension_id.as_bytes()));
    format!("{slug}-{}", &hash[..12])
}

/// Validates and sanitizes an untrusted tar entry path strictly into a relative `PathBuf`
/// containing only `Component::Normal` segments.
fn sanitize_archive_entry_path(
    raw_bytes: &[u8],
    path: &Path,
) -> Result<Option<PathBuf>, ExtensionError> {
    let display = String::from_utf8_lossy(raw_bytes).into_owned();
    if raw_bytes.is_empty() {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: display,
            reason: "empty archive entry path".to_string(),
        });
    }
    if raw_bytes.contains(&0) {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: display,
            reason: "NUL byte in archive entry path".to_string(),
        });
    }
    if raw_bytes.contains(&b'\\') {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: display,
            reason: "backslash separator forbidden in archive entry path".to_string(),
        });
    }
    if raw_bytes.starts_with(b"/") {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: display,
            reason: "absolute path forbidden in archive".to_string(),
        });
    }
    for segment in raw_bytes.split(|&b| b == b'/') {
        if segment == b".." {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: display,
                reason: "parent directory traversal ('..') forbidden in archive".to_string(),
            });
        }
    }

    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display,
                    reason: "parent directory traversal ('..') forbidden in archive".to_string(),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display,
                    reason: "absolute or prefixed path forbidden in archive".to_string(),
                });
            }
        }
    }

    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn copy_bounded<R: Read>(
    reader: R,
    dest_path: &Path,
    max_file_bytes: u64,
    remaining_total_bytes: u64,
) -> Result<u64, ExtensionError> {
    let limit = max_file_bytes.min(remaining_total_bytes);
    let mut bounded = reader.take(limit.saturating_add(1));

    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_path)
        .map_err(|source| ExtensionError::Io {
            path: dest_path.to_path_buf(),
            source,
        })?;

    let copied = io::copy(&mut bounded, &mut out).map_err(|source| ExtensionError::Io {
        path: dest_path.to_path_buf(),
        source,
    })?;

    if copied > limit {
        return Err(ExtensionError::ArchiveLimitExceeded(format!(
            "entry '{}' exceeded size limit ({limit} bytes)",
            dest_path.display()
        )));
    }

    Ok(copied)
}

fn extract_tar_stream_with_limits<R: Read>(
    reader: R,
    staging_dir: &Path,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_entries: usize,
) -> Result<(), ExtensionError> {
    // Cap total decompressed stream bytes (including PAX/GNU metadata headers & tar padding)
    // so crafted metadata bombs cannot allocate unbounded memory before entries are yielded.
    let max_stream_bytes = max_total_bytes
        .saturating_add((max_entries as u64).saturating_add(4).saturating_mul(1024))
        .saturating_add(2 * 1024 * 1024);
    let mut archive = tar::Archive::new(reader.take(max_stream_bytes));
    let entries = archive
        .entries()
        .map_err(|err| ExtensionError::InvalidArchive(err.to_string()))?;

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut saw_any_entry = false;

    for entry_result in entries {
        let entry = entry_result.map_err(|err| ExtensionError::InvalidArchive(err.to_string()))?;
        saw_any_entry = true;

        entry_count = entry_count.saturating_add(1);
        if entry_count > max_entries {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "archive exceeds maximum of {max_entries} entries"
            )));
        }

        let raw_bytes = entry.path_bytes().into_owned();
        let entry_path = entry
            .path()
            .map_err(|err| ExtensionError::InvalidArchive(err.to_string()))?
            .into_owned();
        let display_path = String::from_utf8_lossy(&raw_bytes).into_owned();

        let entry_type = entry.header().entry_type();
        match entry_type {
            tar::EntryType::Symlink => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display_path,
                    reason: "symlinks are forbidden in extension archives".to_string(),
                });
            }
            tar::EntryType::Link => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display_path,
                    reason: "hardlinks are forbidden in extension archives".to_string(),
                });
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display_path,
                    reason: "special device or FIFO nodes are forbidden in extension archives"
                        .to_string(),
                });
            }
            tar::EntryType::Regular | tar::EntryType::Directory => {}
            other => {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: display_path,
                    reason: format!("unsupported tar entry type '{other:?}'"),
                });
            }
        }

        let Some(rel_path) = sanitize_archive_entry_path(&raw_bytes, &entry_path)? else {
            if entry_type == tar::EntryType::Directory {
                continue;
            }
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: display_path,
                reason: "regular file cannot resolve to staging root".to_string(),
            });
        };

        let target_path = staging_dir.join(&rel_path);
        if !target_path.starts_with(staging_dir) {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: display_path,
                reason: "resolved path escaped staging root".to_string(),
            });
        }

        if entry_type == tar::EntryType::Directory {
            fs::create_dir_all(&target_path).map_err(|source| ExtensionError::Io {
                path: target_path,
                source,
            })?;
            continue;
        }

        // Check declared header size upfront before opening or writing anything.
        let declared_size = entry.size();
        if declared_size > max_file_bytes {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "file '{display_path}' declares {declared_size} bytes (max {max_file_bytes})"
            )));
        }
        if total_bytes.saturating_add(declared_size) > max_total_bytes {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "archive total size exceeds {max_total_bytes} bytes"
            )));
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|source| ExtensionError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let remaining = max_total_bytes.saturating_sub(total_bytes);
        let written = copy_bounded(entry, &target_path, max_file_bytes, remaining)?;
        total_bytes = total_bytes.saturating_add(written);
    }

    if !saw_any_entry {
        return Err(ExtensionError::InvalidArchive(
            "archive contains no entries".to_string(),
        ));
    }

    Ok(())
}

fn is_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn copy_dir_secure(
    src_dir: &Path,
    dst_dir: &Path,
    extensions_dir: &Path,
    entry_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), ExtensionError> {
    let meta = fs::symlink_metadata(src_dir).map_err(|source| ExtensionError::Io {
        path: src_dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: src_dir.display().to_string(),
            reason: "symlinks are forbidden when installing extension directories".to_string(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(ExtensionError::InvalidManifest(format!(
            "'{}' is not a directory",
            src_dir.display()
        )));
    }

    // Prevent infinite self-recursion if source directory is an ancestor of extensions_dir.
    if let (Ok(canon_src), Ok(canon_ext)) = (fs::canonicalize(src_dir), fs::canonicalize(extensions_dir))
        && canon_ext.starts_with(&canon_src)
    {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: src_dir.display().to_string(),
            reason: "source directory cannot contain the extensions installation directory"
                .to_string(),
        });
    }

    copy_dir_recursive(src_dir, dst_dir, entry_count, total_bytes)
}

fn copy_dir_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    entry_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), ExtensionError> {
    let entries = fs::read_dir(src_dir).map_err(|source| ExtensionError::Io {
        path: src_dir.to_path_buf(),
        source,
    })?;

    for item in entries {
        let entry = item.map_err(|source| ExtensionError::Io {
            path: src_dir.to_path_buf(),
            source,
        })?;
        let src_path = entry.path();
        let file_name = entry.file_name();
        let dst_path = dst_dir.join(&file_name);

        *entry_count = entry_count.saturating_add(1);
        if *entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "directory exceeds maximum of {MAX_ARCHIVE_ENTRIES} entries"
            )));
        }

        let meta = fs::symlink_metadata(&src_path).map_err(|source| ExtensionError::Io {
            path: src_path.clone(),
            source,
        })?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: src_path.display().to_string(),
                reason: "symlinks are forbidden inside extension directories".to_string(),
            });
        }
        if ftype.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|source| ExtensionError::Io {
                path: dst_path.clone(),
                source,
            })?;
            copy_dir_recursive(&src_path, &dst_path, entry_count, total_bytes)?;
        } else if ftype.is_file() {
            let size = meta.len();
            if size > MAX_ARCHIVE_FILE_BYTES {
                return Err(ExtensionError::ArchiveLimitExceeded(format!(
                    "file '{}' exceeds {MAX_ARCHIVE_FILE_BYTES} bytes",
                    src_path.display()
                )));
            }
            if total_bytes.saturating_add(size) > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
                return Err(ExtensionError::ArchiveLimitExceeded(format!(
                    "directory exceeds {MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes total"
                )));
            }
            let file = File::open(&src_path).map_err(|source| ExtensionError::Io {
                path: src_path.clone(),
                source,
            })?;
            let remaining = MAX_ARCHIVE_UNCOMPRESSED_BYTES.saturating_sub(*total_bytes);
            let copied = copy_bounded(file, &dst_path, MAX_ARCHIVE_FILE_BYTES, remaining)?;
            *total_bytes = total_bytes.saturating_add(copied);
        } else {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: src_path.display().to_string(),
                reason: "special files are forbidden inside extension directories".to_string(),
            });
        }
    }

    Ok(())
}

fn read_json_object_bounded(path: &Path) -> Result<serde_json::Value, ExtensionError> {
    let meta = fs::symlink_metadata(path).map_err(|source| ExtensionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ExtensionError::UnsafeArchiveEntry {
            path: path.display().to_string(),
            reason: "manifest file must be a regular non-symlink file".to_string(),
        });
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(ExtensionError::ArchiveLimitExceeded(format!(
            "manifest '{}' exceeds {MAX_MANIFEST_BYTES} bytes",
            path.display()
        )));
    }
    let file = File::open(path).map_err(|source| ExtensionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|source| ExtensionError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ExtensionError::ArchiveLimitExceeded(format!(
            "manifest '{}' exceeds {MAX_MANIFEST_BYTES} bytes",
            path.display()
        )));
    }
    let value: serde_json::Value = serde_json::from_slice(&buf)
        .map_err(|err| ExtensionError::InvalidManifest(err.to_string()))?;
    if !value.is_object() {
        return Err(ExtensionError::InvalidManifest(
            "manifest JSON root must be an object".to_string(),
        ));
    }
    Ok(value)
}

fn merge_json_objects(base: &mut serde_json::Value, overlay: serde_json::Value) {
    if let (serde_json::Value::Object(base_map), serde_json::Value::Object(overlay_map)) =
        (base, overlay)
    {
        for (key, value) in overlay_map {
            match (base_map.get_mut(&key), value) {
                (Some(existing), val @ serde_json::Value::Object(_)) if existing.is_object() => {
                    merge_json_objects(existing, val);
                }
                (_, val) => {
                    base_map.insert(key, val);
                }
            }
        }
    }
}

fn has_manifest_file(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(KH_MANIFEST_FILE)).is_ok_and(|m| m.file_type().is_file())
        || fs::symlink_metadata(dir.join(PACKAGE_JSON_FILE))
            .is_ok_and(|m| m.file_type().is_file())
}

/// Resolves the root directory containing `package.json` or `kube-horizon-extension.json`,
/// transparently unwrapping a single top-level directory (such as npm's `package/`).
fn resolve_staged_content_root(staging_dir: &Path) -> Result<PathBuf, ExtensionError> {
    if has_manifest_file(staging_dir) {
        return Ok(staging_dir.to_path_buf());
    }

    let entries: Vec<PathBuf> = fs::read_dir(staging_dir)
        .map_err(|source| ExtensionError::Io {
            path: staging_dir.to_path_buf(),
            source,
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();

    if entries.len() == 1 && entries[0].is_dir() && has_manifest_file(&entries[0]) {
        return Ok(entries[0].clone());
    }

    Err(ExtensionError::MissingManifest)
}

/// Loads and validates an [`ExtensionManifest`] from an extension directory containing
/// `package.json`, `kube-horizon-extension.json`, or both (merging `kube-horizon-extension.json`
/// on top of `package.json`).
pub fn load_manifest_from_dir(dir: &Path) -> Result<ExtensionManifest, ExtensionError> {
    let pkg_path = dir.join(PACKAGE_JSON_FILE);
    let kh_path = dir.join(KH_MANIFEST_FILE);

    let has_pkg = fs::symlink_metadata(&pkg_path).is_ok();
    let has_kh = fs::symlink_metadata(&kh_path).is_ok();

    let merged = match (has_pkg, has_kh) {
        (false, false) => return Err(ExtensionError::MissingManifest),
        (true, false) => read_json_object_bounded(&pkg_path)?,
        (false, true) => read_json_object_bounded(&kh_path)?,
        (true, true) => {
            let mut base = read_json_object_bounded(&pkg_path)?;
            let overlay = read_json_object_bounded(&kh_path)?;
            merge_json_objects(&mut base, overlay);
            base
        }
    };

    let manifest: ExtensionManifest = serde_json::from_value(merged)
        .map_err(|err| ExtensionError::InvalidManifest(err.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// ExtensionManager
// ---------------------------------------------------------------------------

/// Native manifest-driven Extension Manager backed by [`PersistenceManager`].
#[derive(Debug, Clone)]
pub struct ExtensionManager {
    persistence: PersistenceManager,
    host_version: String,
    records: BTreeMap<String, ExtensionRecord>,
}

impl ExtensionManager {
    /// Creates an [`ExtensionManager`] rooted at `persistence`, restoring persisted state from
    /// `lens-extensions.json` and scanning `<config_dir>/extensions` for installed bundles.
    pub fn new(persistence: PersistenceManager) -> Self {
        Self::with_host_version(persistence, HOST_LENS_VERSION)
    }

    /// Creates an [`ExtensionManager`] with an explicit host compatibility version.
    pub fn with_host_version(
        persistence: PersistenceManager,
        host_version: impl Into<String>,
    ) -> Self {
        let mut manager = Self {
            persistence,
            host_version: host_version.into(),
            records: BTreeMap::new(),
        };
        manager.reload_from_disk();
        manager
    }

    /// Returns the underlying [`PersistenceManager`].
    pub fn persistence(&self) -> &PersistenceManager {
        &self.persistence
    }

    /// Returns `<config_dir>/extensions`.
    pub fn extensions_dir(&self) -> PathBuf {
        self.persistence.extensions_dir()
    }

    /// Returns the host Lens compatibility version (default `"6.5.0"`).
    pub fn host_version(&self) -> &str {
        &self.host_version
    }

    /// Reloads installed extensions from `<config_dir>/extensions` reconciled with `lens-extensions.json`.
    pub fn reload_from_disk(&mut self) {
        self.records.clear();
        let persisted = self.persistence.load_extensions_store();
        let ext_dir = self.extensions_dir();

        let Ok(entries) = fs::read_dir(&ext_dir) else {
            return;
        };

        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }

            let Ok(manifest) = load_manifest_from_dir(&path) else {
                continue;
            };
            let id = manifest.name.clone();
            let (compatible, compatibility_reason) = manifest.check_compatibility(&self.host_version);

            let status = if !compatible {
                ExtensionStatus::Incompatible
            } else if lookup_persisted_extension(&persisted, &id)
                .is_some_and(|state| state.enabled)
            {
                ExtensionStatus::Enabled
            } else {
                ExtensionStatus::Disabled
            };

            self.records.insert(
                id.clone(),
                ExtensionRecord {
                    id,
                    manifest,
                    install_dir: path,
                    status,
                    compatible,
                    compatibility_reason,
                },
            );
        }
    }

    /// Installs an extension from a directory, `.tar`/`.tgz`/`.tar.gz` archive, or manifest file.
    pub fn install_from_path(
        &mut self,
        path: impl AsRef<Path>,
    ) -> Result<ExtensionRecord, ExtensionError> {
        let path = path.as_ref();
        let meta = fs::symlink_metadata(path).map_err(|source| ExtensionError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: path.display().to_string(),
                reason: "symlinks are forbidden as extension install sources".to_string(),
            });
        }
        if meta.file_type().is_dir() {
            return self.install_from_dir(path);
        }
        if !meta.file_type().is_file() {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: path.display().to_string(),
                reason: "install source must be a regular file or directory".to_string(),
            });
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if file_name == PACKAGE_JSON_FILE
            || file_name == KH_MANIFEST_FILE
            || file_name.ends_with(".json")
        {
            return self.install_from_manifest(path);
        }

        self.install_from_tarball(path)
    }

    /// Installs an extension by securely copying a local directory into `<config_dir>/extensions`.
    pub fn install_from_dir(
        &mut self,
        dir: impl AsRef<Path>,
    ) -> Result<ExtensionRecord, ExtensionError> {
        let dir = dir.as_ref();
        let ext_dir = self.extensions_dir();
        let staging = StagingDirGuard::create(&ext_dir)?;

        let mut entry_count = 0usize;
        let mut total_bytes = 0u64;
        copy_dir_secure(
            dir,
            staging.path(),
            &ext_dir,
            &mut entry_count,
            &mut total_bytes,
        )?;

        self.finalize_staged_install(staging.path())
    }

    /// Installs an extension from a `.tar`, `.tgz`, or `.tar.gz` file on disk.
    pub fn install_from_tarball(
        &mut self,
        archive: impl AsRef<Path>,
    ) -> Result<ExtensionRecord, ExtensionError> {
        let archive = archive.as_ref();
        let meta = fs::symlink_metadata(archive).map_err(|source| ExtensionError::Io {
            path: archive.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ExtensionError::UnsafeArchiveEntry {
                path: archive.display().to_string(),
                reason: "archive path must be a regular non-symlink file".to_string(),
            });
        }
        if meta.len() > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "archive file '{}' exceeds {MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes",
                archive.display()
            )));
        }

        let mut magic = [0u8; 2];
        let mut probe = File::open(archive).map_err(|source| ExtensionError::Io {
            path: archive.to_path_buf(),
            source,
        })?;
        let n = probe.read(&mut magic).map_err(|source| ExtensionError::Io {
            path: archive.to_path_buf(),
            source,
        })?;
        drop(probe);

        let file = File::open(archive).map_err(|source| ExtensionError::Io {
            path: archive.to_path_buf(),
            source,
        })?;

        let ext_dir = self.extensions_dir();
        let staging = StagingDirGuard::create(&ext_dir)?;

        if n >= 2 && is_gzip_magic(&magic) {
            let gz = GzDecoder::new(file);
            extract_tar_stream_with_limits(
                gz,
                staging.path(),
                MAX_ARCHIVE_FILE_BYTES,
                MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                MAX_ARCHIVE_ENTRIES,
            )?;
        } else {
            extract_tar_stream_with_limits(
                file,
                staging.path(),
                MAX_ARCHIVE_FILE_BYTES,
                MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                MAX_ARCHIVE_ENTRIES,
            )?;
        }

        self.finalize_staged_install(staging.path())
    }

    /// Installs an extension from raw `.tar` or `.tgz`/`.tar.gz` bytes (bridging URL downloads).
    pub fn install_from_tarball_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<ExtensionRecord, ExtensionError> {
        if bytes.is_empty() {
            return Err(ExtensionError::InvalidArchive(
                "archive byte slice is empty".to_string(),
            ));
        }
        if bytes.len() as u64 > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err(ExtensionError::ArchiveLimitExceeded(format!(
                "archive byte payload exceeds {MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
            )));
        }

        let ext_dir = self.extensions_dir();
        let staging = StagingDirGuard::create(&ext_dir)?;

        if is_gzip_magic(bytes) {
            let gz = GzDecoder::new(Cursor::new(bytes));
            extract_tar_stream_with_limits(
                gz,
                staging.path(),
                MAX_ARCHIVE_FILE_BYTES,
                MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                MAX_ARCHIVE_ENTRIES,
            )?;
        } else {
            extract_tar_stream_with_limits(
                Cursor::new(bytes),
                staging.path(),
                MAX_ARCHIVE_FILE_BYTES,
                MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                MAX_ARCHIVE_ENTRIES,
            )?;
        }

        self.finalize_staged_install(staging.path())
    }

    /// Installs a standalone declarative extension directly from a manifest JSON file
    /// (`package.json`, `kube-horizon-extension.json`, or another `.json` manifest).
    ///
    /// Copies only the validated manifest file into the extension's install directory so
    /// unrelated sibling files (e.g. in `/tmp`) are never swept up.
    pub fn install_from_manifest(
        &mut self,
        manifest_path: impl AsRef<Path>,
    ) -> Result<ExtensionRecord, ExtensionError> {
        let manifest_path = manifest_path.as_ref();
        let value = read_json_object_bounded(manifest_path)?;
        let manifest: ExtensionManifest = serde_json::from_value(value)
            .map_err(|err| ExtensionError::InvalidManifest(err.to_string()))?;
        manifest.validate()?;

        let ext_dir = self.extensions_dir();
        let staging = StagingDirGuard::create(&ext_dir)?;

        let target_filename = match manifest_path.file_name().and_then(|n| n.to_str()) {
            Some(PACKAGE_JSON_FILE) => PACKAGE_JSON_FILE,
            _ => KH_MANIFEST_FILE,
        };
        let staged_manifest = staging.path().join(target_filename);
        let serialized = serde_json::to_vec_pretty(&manifest)
            .map_err(|err| ExtensionError::InvalidManifest(err.to_string()))?;
        fs::write(&staged_manifest, serialized).map_err(|source| ExtensionError::Io {
            path: staged_manifest,
            source,
        })?;

        self.finalize_staged_install(staging.path())
    }

    fn finalize_staged_install(&mut self, staging_dir: &Path) -> Result<ExtensionRecord, ExtensionError> {
        let content_root = resolve_staged_content_root(staging_dir)?;
        let manifest = load_manifest_from_dir(&content_root)?;
        let id = manifest.name.clone();
        let (compatible, compatibility_reason) = manifest.check_compatibility(&self.host_version);

        let old_install_dir = self.records.get(&id).map(|r| r.install_dir.clone());
        let ext_dir = self.extensions_dir();
        let final_dir = ext_dir.join(safe_install_dir_name(&id));

        // Pre-validate BOTH old_dir (when upgrading from a different folder) and final_dir
        // BEFORE performing any disk mutation so symlink/non-directory anomalies fail cleanly.
        let old_dir_to_backup = match old_install_dir {
            Some(ref old_dir) if old_dir != &final_dir => {
                if validate_extension_dir_for_removal(old_dir, &ext_dir)? {
                    Some(old_dir.clone())
                } else {
                    None
                }
            }
            _ => None,
        };
        let final_exists = validate_extension_dir_for_removal(&final_dir, &ext_dir)?;

        let persisted_before = self.persistence.load_extensions_store();
        let status = if !compatible {
            ExtensionStatus::Incompatible
        } else if let Some(prev) = lookup_persisted_extension(&persisted_before, &id) {
            if prev.enabled {
                ExtensionStatus::Enabled
            } else {
                ExtensionStatus::Disabled
            }
        } else {
            ExtensionStatus::Enabled
        };

        // Atomically move any existing directories to hidden dot-prefixed backups inside
        // <extensions_dir> (which reload_from_disk ignores) so any downstream failure can
        // restore both disk and memory transactionally.
        let backup_final = if final_exists {
            let backup = ext_dir.join(format!(".backup-final-{}", uuid::Uuid::new_v4().simple()));
            fs::rename(&final_dir, &backup).map_err(|source| ExtensionError::Io {
                path: final_dir.clone(),
                source,
            })?;
            Some(backup)
        } else {
            None
        };

        let backup_old = if let Some(ref old_dir) = old_dir_to_backup {
            let backup = ext_dir.join(format!(".backup-old-{}", uuid::Uuid::new_v4().simple()));
            if let Err(source) = fs::rename(old_dir, &backup) {
                if let Some(ref bf) = backup_final {
                    let _ = fs::rename(bf, &final_dir);
                }
                return Err(ExtensionError::Io {
                    path: old_dir.clone(),
                    source,
                });
            }
            Some((old_dir.clone(), backup))
        } else {
            None
        };

        if let Err(source) = fs::rename(&content_root, &final_dir) {
            if let Some((ref old_dir, ref bo)) = backup_old {
                let _ = fs::rename(bo, old_dir);
            }
            if let Some(ref bf) = backup_final {
                let _ = fs::rename(bf, &final_dir);
            }
            return Err(ExtensionError::Io {
                path: final_dir,
                source,
            });
        }

        let record = ExtensionRecord {
            id: id.clone(),
            manifest,
            install_dir: final_dir.clone(),
            status,
            compatible,
            compatibility_reason,
        };
        let prev_record = self.records.insert(id.clone(), record.clone());
        if let Err(err) = self.persist_state() {
            match prev_record {
                Some(prev) => {
                    self.records.insert(id, prev);
                }
                None => {
                    self.records.remove(&id);
                }
            }
            let _ = fs::remove_dir_all(&final_dir);
            if let Some(ref bf) = backup_final {
                let _ = fs::rename(bf, &final_dir);
            }
            if let Some((ref old_dir, ref bo)) = backup_old {
                let _ = fs::rename(bo, old_dir);
            }
            return Err(err);
        }

        if let Some(ref bf) = backup_final {
            let _ = fs::remove_dir_all(bf);
        }
        if let Some((_, ref bo)) = backup_old {
            let _ = fs::remove_dir_all(bo);
        }
        Ok(record)
    }

    /// Enables an installed compatible extension and persists `lens-extensions.json`.
    pub fn enable(&mut self, id: &str) -> Result<(), ExtensionError> {
        let prev_status = {
            let record = self
                .records
                .get_mut(id)
                .ok_or_else(|| ExtensionError::NotFound(id.to_string()))?;
            if !record.compatible || record.status == ExtensionStatus::Incompatible {
                return Err(ExtensionError::Incompatible {
                    id: id.to_string(),
                    reason: record
                        .compatibility_reason
                        .clone()
                        .unwrap_or_else(|| "incompatible extension".to_string()),
                });
            }
            let prev = record.status;
            record.status = ExtensionStatus::Enabled;
            prev
        };

        if let Err(err) = self.persist_state() {
            if let Some(record) = self.records.get_mut(id) {
                record.status = prev_status;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Disables an installed compatible extension and persists `lens-extensions.json`.
    pub fn disable(&mut self, id: &str) -> Result<(), ExtensionError> {
        let prev_status = {
            let record = self
                .records
                .get_mut(id)
                .ok_or_else(|| ExtensionError::NotFound(id.to_string()))?;
            if !record.compatible || record.status == ExtensionStatus::Incompatible {
                return Err(ExtensionError::Incompatible {
                    id: id.to_string(),
                    reason: record
                        .compatibility_reason
                        .clone()
                        .unwrap_or_else(|| "incompatible extension".to_string()),
                });
            }
            let prev = record.status;
            record.status = ExtensionStatus::Disabled;
            prev
        };

        if let Err(err) = self.persist_state() {
            if let Some(record) = self.records.get_mut(id) {
                record.status = prev_status;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Uninstalls an extension, removing its unpacked directory strictly inside `<config_dir>/extensions`
    /// and removing its entry from `lens-extensions.json`.
    pub fn uninstall(&mut self, id: &str) -> Result<ExtensionRecord, ExtensionError> {
        let install_dir = self
            .records
            .get(id)
            .ok_or_else(|| ExtensionError::NotFound(id.to_string()))?
            .install_dir
            .clone();

        let ext_dir = self.extensions_dir();
        let dir_exists = validate_extension_dir_for_removal(&install_dir, &ext_dir)?;
        let trash_dir = if dir_exists {
            let trash = ext_dir.join(format!(".trash-{}", uuid::Uuid::new_v4().simple()));
            fs::rename(&install_dir, &trash).map_err(|source| ExtensionError::Io {
                path: install_dir.clone(),
                source,
            })?;
            Some(trash)
        } else {
            None
        };

        let record = self
            .records
            .remove(id)
            .ok_or_else(|| ExtensionError::NotFound(id.to_string()))?;

        if let Err(err) = self.persist_state() {
            self.records.insert(record.id.clone(), record);
            if let Some(ref trash) = trash_dir {
                let _ = fs::rename(trash, &install_dir);
            }
            return Err(err);
        }

        if let Some(ref trash) = trash_dir {
            let _ = fs::remove_dir_all(trash);
        }
        Ok(record)
    }

    /// Returns all installed extensions in deterministic ID order.
    pub fn list(&self) -> Vec<&ExtensionRecord> {
        self.records.values().collect()
    }

    /// Looks up an installed extension by ID (`manifest.name`).
    pub fn get(&self, id: &str) -> Option<&ExtensionRecord> {
        self.records.get(id)
    }

    /// Collects all declarative hooks strictly from extensions that are BOTH compatible and enabled.
    pub fn active_hooks(&self) -> ActiveExtensionHooks {
        let mut hooks = ActiveExtensionHooks::default();
        for record in self.records.values() {
            if record.compatible && record.status == ExtensionStatus::Enabled {
                hooks.extend_from(&record.manifest.hooks);
            }
        }
        hooks
    }

    fn persist_state(&self) -> Result<(), ExtensionError> {
        let mut state = ExtensionsStoreState::default();
        for record in self.records.values() {
            let install_dir = record
                .install_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string);
            state.extensions.insert(
                record.id.clone(),
                PersistedExtensionState {
                    enabled: record.compatible && record.status == ExtensionStatus::Enabled,
                    name: record.manifest.name.clone(),
                    version: Some(record.manifest.version.clone()),
                    install_dir,
                },
            );
        }
        self.persistence.save_extensions_store(&state)?;
        Ok(())
    }
}

fn lookup_persisted_extension<'a>(
    store: &'a ExtensionsStoreState,
    id: &str,
) -> Option<&'a PersistedExtensionState> {
    store
        .extensions
        .get(id)
        .or_else(|| store.extensions.values().find(|state| state.name == id))
}

fn validate_extension_dir_for_removal(dir: &Path, ext_dir: &Path) -> Result<bool, ExtensionError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: dir.display().to_string(),
                    reason: "extension install path must be a non-symlink directory".to_string(),
                });
            }
            let has_normal_leaf =
                matches!(dir.components().next_back(), Some(Component::Normal(_)));
            let inside_extensions_dir =
                has_normal_leaf && dir.parent().is_some_and(|parent| parent == ext_dir);
            if !inside_extensions_dir {
                return Err(ExtensionError::UnsafeArchiveEntry {
                    path: dir.display().to_string(),
                    reason: "refusing to delete directory outside extensions root".to_string(),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ExtensionError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "kh-core-ext-{label}-{}",
                uuid::Uuid::new_v4().simple()
            ));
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

    fn sample_manifest_json(name: &str, lens_engine: Option<&str>) -> String {
        let engines = match lens_engine {
            Some(expr) => format!(r#""engines": {{ "lens": "{expr}" }},"#),
            None => String::new(),
        };
        format!(
            r#"{{
                "name": "{name}",
                "version": "1.0.0",
                "description": "Sample extension",
                "publisher": "acme",
                {engines}
                "hooks": {{
                    "weblinks": [{{ "id": "ext-link-{name}", "name": "Ext Portal", "url": "https://ext.example" }}],
                    "commands": [{{ "id": "cmd-{name}", "title": "Run Ext Cmd", "scope": "cluster", "action": "/ext" }}],
                    "statusBarItems": [{{ "id": "sb-{name}", "label": "ExtOK", "position": "right", "tooltip": "Healthy", "commandId": "cmd-{name}" }}],
                    "sidebarItems": [{{ "id": "side-{name}", "parentId": "workloads", "title": "Ext View", "route": "/ext/view", "order": 42, "icon": "extension" }}],
                    "yamlTemplates": [{{ "name": "Ext Pod", "group": "Custom", "content": "apiVersion: v1\nkind: Pod\n" }}]
                }}
            }}"#
        )
    }

    fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, *content)
                .expect("append tar entry");
        }
        builder.into_inner().expect("finish tar")
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    /// Writes a raw 512-byte POSIX/USTAR tar header directly (bypassing `tar::Builder` path guards)
    /// to test adversarial archives containing `../`, `/abs`, symlinks, hardlinks, or oversized files.
    fn build_raw_adversarial_tar(
        path_bytes: &[u8],
        typeflag: u8,
        linkname_bytes: &[u8],
        declared_size: u64,
        body: &[u8],
    ) -> Vec<u8> {
        let mut header = [0u8; 512];
        let name_len = path_bytes.len().min(100);
        header[..name_len].copy_from_slice(&path_bytes[..name_len]);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{declared_size:011o}\0");
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        let link_len = linkname_bytes.len().min(100);
        header[157..157 + link_len].copy_from_slice(&linkname_bytes[..link_len]);
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut out = Vec::with_capacity(512 + body.len() + 1536);
        out.extend_from_slice(&header);
        out.extend_from_slice(body);
        let pad = (512 - (body.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn semver_engines_lens_range_matrix() {
        let should_match = [
            ("^6.5.0", "6.5.0"),
            ("^6.0.0", "6.5.0"),
            ("^6.5", "6.5.0"),
            ("^6", "6.5.0"),
            ("~6.5.0", "6.5.0"),
            ("~6.5.0", "6.5.9"),
            ("~6.5", "6.5.0"),
            ("~6", "6.5.0"),
            ("6.5.0", "6.5.0"),
            ("=6.5.0", "6.5.0"),
            ("v6.5.0", "6.5.0"),
            ("*", "6.5.0"),
            ("x", "6.5.0"),
            ("6.*", "6.5.0"),
            ("6.x", "6.5.0"),
            ("6.5.*", "6.5.0"),
            ("6.5.x", "6.5.0"),
            ("6", "6.5.0"),
            ("6.5", "6.5.0"),
            (">=6.0.0 <7.0.0", "6.5.0"),
            (">= 6.0.0 <= 6.5.0", "6.5.0"),
            ("6.0.0 - 6.5.0", "6.5.0"),
            ("6.0 - 6.5", "6.5.0"),
            ("^5.0.0 || ^6.0.0", "6.5.0"),
            ("^6.5.0-alpha.0", "6.5.0"),
            (">=6.5.0-beta.1", "6.5.0"),
            ("^6.5.0-beta.1", "6.5.0-beta.2"),
            ("^0.2.3", "0.2.5"),
            ("^0.0.3", "0.0.3"),
            ("6.5.0+build.42", "6.5.0"),
        ];
        for (range, host) in should_match {
            assert!(
                is_lens_engine_compatible(range, host),
                "expected range '{range}' to match host '{host}'"
            );
        }

        let should_reject = [
            ("^6.5.1", "6.5.0"),
            ("^5.0.0", "6.5.0"),
            ("^7.0.0", "6.5.0"),
            ("~6.4.0", "6.5.0"),
            ("~6.5.0", "6.6.0"),
            ("6.5.1", "6.5.0"),
            ("6.4.x", "6.5.0"),
            (">6.5.0", "6.5.0"),
            ("<6.5.0", "6.5.0"),
            ("6.0 - 6.4", "6.5.0"),
            ("^5.0.0 || ^7.0.0", "6.5.0"),
            ("^6.5.0-beta.2", "6.5.0-beta.1"),
            ("^6.0.0", "6.5.0-alpha.1"),
            ("^6.0.0", "7.0.0-alpha.0"),
            ("^0.2.3", "0.3.0"),
            ("^0.0.3", "0.0.4"),
            ("", "6.5.0"),
            ("   ", "6.5.0"),
            ("not-a-version", "6.5.0"),
            ("==6.5.0", "6.5.0"),
            ("^6.0.0 || ", "6.5.0"),
            ("^6.0.0 || invalid", "6.5.0"),
            ("6.x.1", "6.5.0"),
            ("^6.5.0", "not-valid-host"),
        ];
        for (range, host) in should_reject {
            assert!(
                !is_lens_engine_compatible(range, host),
                "expected range '{range}' NOT to match host '{host}'"
            );
        }

        // Strict upstream OpenLens rule
        assert!(is_upstream_openlens_compatible("^6.5.0", "6.5.0").unwrap());
        assert!(is_upstream_openlens_compatible("6.0", "6.5.0").unwrap());
        assert!(!is_upstream_openlens_compatible("^5.5", "6.5.0").unwrap());
        assert!(is_upstream_openlens_compatible(">=6.0", "6.5.0").is_err());
        assert!(is_upstream_openlens_compatible("*", "6.5.0").is_err());
    }

    #[test]
    fn status_labels_fix_upstream_ec8_typo_and_install_input_classifier() {
        assert_eq!(ExtensionStatus::Enabled.display_name(), "Enabled");
        assert_eq!(ExtensionStatus::Disabled.display_name(), "Disabled");
        assert_eq!(ExtensionStatus::Incompatible.display_name(), "Incompatible");

        assert_eq!(ExtensionStatus::Enabled.toggle_action_label(), Some("Disable"));
        assert_eq!(ExtensionStatus::Disabled.toggle_action_label(), Some("Enable"));
        assert_eq!(ExtensionStatus::Incompatible.toggle_action_label(), None);

        assert_eq!(
            ExtensionInstallInput::parse("https://example.com/ext.tgz").unwrap(),
            ExtensionInstallInput::Url("https://example.com/ext.tgz".to_string())
        );
        assert_eq!(
            ExtensionInstallInput::parse("/tmp/my-ext.tgz").unwrap(),
            ExtensionInstallInput::LocalPath(PathBuf::from("/tmp/my-ext.tgz"))
        );
        assert_eq!(
            ExtensionInstallInput::parse("@acme/lens-ext@1.2.3").unwrap(),
            ExtensionInstallInput::NpmPackage {
                scope: Some("acme".to_string()),
                name: "lens-ext".to_string(),
                version: Some("1.2.3".to_string()),
            }
        );
        assert_eq!(
            ExtensionInstallInput::parse("simple-ext").unwrap(),
            ExtensionInstallInput::NpmPackage {
                scope: None,
                name: "simple-ext".to_string(),
                version: None,
            }
        );
        let err = ExtensionInstallInput::parse("   ").expect_err("blank input");
        assert_eq!(err.to_string(), "Invalid URL, absolute path, or extension name");
        assert!(ExtensionInstallInput::parse("ftp://example.com/x.tgz").is_err());
    }

    #[test]
    fn install_from_dir_tar_tgz_package_wrapper_manifest_bytes_and_lifecycle_hooks() {
        let cfg = TestTempDir::new("lifecycle-cfg");
        let src = TestTempDir::new("lifecycle-src");
        let pm = PersistenceManager::open(cfg.path()).expect("open persistence");
        let mut mgr = ExtensionManager::new(pm.clone());

        // 1. Install from local directory (dual package.json + kube-horizon-extension.json)
        let ext_dir = src.path().join("dir-ext");
        fs::create_dir_all(&ext_dir).expect("mkdir ext_dir");
        fs::write(
            ext_dir.join(PACKAGE_JSON_FILE),
            r#"{"name": "@acme/dir-ext", "version": "2.1.0", "engines": {"lens": "^6.0.0"}}"#,
        )
        .expect("write package.json");
        fs::write(
            ext_dir.join(KH_MANIFEST_FILE),
            r#"{"hooks": {"weblinks": [{"name": "Dir Link", "url": "https://dir.example"}]}}"#,
        )
        .expect("write kh manifest");
        let rec_dir = mgr.install_from_path(&ext_dir).expect("install dir");
        assert_eq!(rec_dir.id, "@acme/dir-ext");
        assert_eq!(rec_dir.status, ExtensionStatus::Enabled);
        assert!(rec_dir.compatible);

        // 2. Install from flat .tar file
        let tar_bytes = build_tar_bytes(&[(
            "package.json",
            sample_manifest_json("tar-ext", Some("^6.5.0")).as_bytes(),
        )]);
        let tar_path = src.path().join("tar-ext.tar");
        fs::write(&tar_path, &tar_bytes).expect("write .tar");
        let rec_tar = mgr.install_from_path(&tar_path).expect("install .tar");
        assert_eq!(rec_tar.id, "tar-ext");
        assert_eq!(rec_tar.status, ExtensionStatus::Enabled);

        // 3. Install from .tgz with npm `package/` wrapper
        let wrapped_tar = build_tar_bytes(&[(
            "package/package.json",
            sample_manifest_json("tgz-wrapped", Some(">=6.0.0 <7.0.0")).as_bytes(),
        )]);
        let tgz_bytes = gzip_bytes(&wrapped_tar);
        let tgz_path = src.path().join("wrapped.tgz");
        fs::write(&tgz_path, &tgz_bytes).expect("write .tgz");
        let rec_tgz = mgr.install_from_path(&tgz_path).expect("install .tgz");
        assert_eq!(rec_tgz.id, "tgz-wrapped");
        assert_eq!(rec_tgz.status, ExtensionStatus::Enabled);

        // 4. Install from direct standalone manifest file (should NOT copy sibling files in src/)
        let standalone_manifest = src.path().join("kube-horizon-extension.json");
        fs::write(
            &standalone_manifest,
            sample_manifest_json("manifest-only", None),
        )
        .expect("write standalone manifest");
        let rec_manifest = mgr
            .install_from_path(&standalone_manifest)
            .expect("install manifest");
        assert_eq!(rec_manifest.id, "manifest-only");
        assert_eq!(rec_manifest.status, ExtensionStatus::Enabled);
        assert!(
            !rec_manifest.install_dir.join("tar-ext.tar").exists(),
            "standalone manifest install must not copy unrelated sibling files"
        );

        // 5. Install incompatible extension from raw bytes
        let incompat_tar = build_tar_bytes(&[(
            "package/package.json",
            sample_manifest_json("future-ext", Some("^7.0.0")).as_bytes(),
        )]);
        let incompat_tgz = gzip_bytes(&incompat_tar);
        let rec_incompat = mgr
            .install_from_tarball_bytes(&incompat_tgz)
            .expect("install incompatible");
        assert_eq!(rec_incompat.status, ExtensionStatus::Incompatible);
        assert!(!rec_incompat.compatible);
        assert!(rec_incompat.compatibility_reason.is_some());

        // Incompatible extension CANNOT be enabled or disabled
        assert!(matches!(
            mgr.enable("future-ext"),
            Err(ExtensionError::Incompatible { .. })
        ));
        assert!(matches!(
            mgr.disable("future-ext"),
            Err(ExtensionError::Incompatible { .. })
        ));

        // Active hooks include all 5 hook types from enabled compatible extensions ONLY
        // (future-ext is excluded even though it declares all 5 hook types!)
        let hooks = mgr.active_hooks();
        assert_eq!(hooks.weblinks.len(), 4); // dir-ext + tar-ext + tgz-wrapped + manifest-only
        assert_eq!(hooks.commands.len(), 3); // tar-ext + tgz-wrapped + manifest-only
        assert_eq!(hooks.status_bar_items.len(), 3);
        assert_eq!(hooks.sidebar_items.len(), 3);
        assert_eq!(hooks.yaml_templates.len(), 3);
        assert!(!hooks.commands.iter().any(|c| c.id.contains("future-ext")));

        // Disable tar-ext -> its hooks vanish immediately
        mgr.disable("tar-ext").expect("disable tar-ext");
        assert_eq!(
            mgr.get("tar-ext").unwrap().status,
            ExtensionStatus::Disabled
        );
        let hooks_after_disable = mgr.active_hooks();
        assert_eq!(hooks_after_disable.commands.len(), 2);
        assert!(!hooks_after_disable
            .commands
            .iter()
            .any(|c| c.id == "cmd-tar-ext"));

        // Persistence reload preserves Enabled, Disabled, and Incompatible states across restarts
        let mut reloaded = ExtensionManager::new(pm);
        assert_eq!(reloaded.list().len(), 5);
        assert_eq!(
            reloaded.get("@acme/dir-ext").unwrap().status,
            ExtensionStatus::Enabled
        );
        assert_eq!(
            reloaded.get("tar-ext").unwrap().status,
            ExtensionStatus::Disabled
        );
        assert_eq!(
            reloaded.get("future-ext").unwrap().status,
            ExtensionStatus::Incompatible
        );

        // Re-enable tar-ext restores its hooks
        reloaded.enable("tar-ext").expect("re-enable tar-ext");
        assert_eq!(reloaded.active_hooks().commands.len(), 3);

        // Uninstall deletes directory on disk and removes from store
        let install_dir_copy = reloaded.get("tar-ext").unwrap().install_dir.clone();
        assert!(install_dir_copy.exists());
        reloaded.uninstall("tar-ext").expect("uninstall tar-ext");
        assert!(!install_dir_copy.exists());
        assert!(reloaded.get("tar-ext").is_none());
        assert!(matches!(
            reloaded.uninstall("tar-ext"),
            Err(ExtensionError::NotFound(_))
        ));
    }

    #[test]
    fn rejects_traversal_absolute_symlinks_hardlinks_and_decompression_bombs() {
        let cfg = TestTempDir::new("sec-cfg");
        let src = TestTempDir::new("sec-src");
        let pm = PersistenceManager::open(cfg.path()).expect("open");
        let mut mgr = ExtensionManager::new(pm);

        // 1. Path traversal `../evil.json`
        let traversal_tar = build_raw_adversarial_tar(b"../evil.json", b'0', b"", 2, b"{}");
        assert!(
            matches!(
                mgr.install_from_tarball_bytes(&traversal_tar),
                Err(ExtensionError::UnsafeArchiveEntry { .. })
            ),
            "must reject '../' path traversal"
        );

        // 2. Nested path traversal `package/../../evil.json`
        let nested_traversal =
            build_raw_adversarial_tar(b"package/../../evil.json", b'0', b"", 2, b"{}");
        assert!(matches!(
            mgr.install_from_tarball_bytes(&nested_traversal),
            Err(ExtensionError::UnsafeArchiveEntry { .. })
        ));

        // 3. Absolute path `/etc/evil`
        let abs_tar = build_raw_adversarial_tar(b"/etc/evil", b'0', b"", 2, b"{}");
        assert!(matches!(
            mgr.install_from_tarball_bytes(&abs_tar),
            Err(ExtensionError::UnsafeArchiveEntry { .. })
        ));

        // 4. Backslash traversal `..\evil.json`
        let backslash_tar = build_raw_adversarial_tar(b"..\\evil.json", b'0', b"", 2, b"{}");
        assert!(matches!(
            mgr.install_from_tarball_bytes(&backslash_tar),
            Err(ExtensionError::UnsafeArchiveEntry { .. })
        ));

        // 5. Symlink inside tar
        let symlink_tar = build_raw_adversarial_tar(b"package/link", b'2', b"/etc/passwd", 0, b"");
        assert!(matches!(
            mgr.install_from_tarball_bytes(&symlink_tar),
            Err(ExtensionError::UnsafeArchiveEntry { .. })
        ));

        // 6. Hardlink inside tar
        let hardlink_tar = build_raw_adversarial_tar(b"package/hard", b'1', b"/etc/passwd", 0, b"");
        assert!(matches!(
            mgr.install_from_tarball_bytes(&hardlink_tar),
            Err(ExtensionError::UnsafeArchiveEntry { .. })
        ));

        // 7. Decompression bomb (small gzipped stream declaring > MAX_ARCHIVE_FILE_BYTES)
        let bomb_tar = build_raw_adversarial_tar(
            b"package/huge.bin",
            b'0',
            b"",
            MAX_ARCHIVE_FILE_BYTES + 1,
            b"",
        );
        let bomb_tgz = gzip_bytes(&bomb_tar);
        assert!(matches!(
            mgr.install_from_tarball_bytes(&bomb_tgz),
            Err(ExtensionError::ArchiveLimitExceeded(_))
        ));

        // 8. Streaming cumulative limit guard via extract_tar_stream_with_limits
        let two_files_tar = build_tar_bytes(&[("a.txt", &[b'x'; 200]), ("b.txt", &[b'y'; 200])]);
        let staging = StagingDirGuard::create(&mgr.extensions_dir()).expect("staging");
        assert!(matches!(
            extract_tar_stream_with_limits(
                Cursor::new(&two_files_tar),
                staging.path(),
                500,
                300, // cumulative limit smaller than 400 bytes
                100,
            ),
            Err(ExtensionError::ArchiveLimitExceeded(_))
        ));
        drop(staging);

        // 9. Symlink inside local directory install
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let evil_dir = src.path().join("evil-dir");
            fs::create_dir_all(&evil_dir).expect("mkdir evil-dir");
            fs::write(
                evil_dir.join(PACKAGE_JSON_FILE),
                sample_manifest_json("evil-dir", None),
            )
            .expect("write manifest");
            symlink("/etc/hosts", evil_dir.join("leak")).expect("create symlink");
            assert!(matches!(
                mgr.install_from_dir(&evil_dir),
                Err(ExtensionError::UnsafeArchiveEntry { .. })
            ));
        }

        // Verify zero leftover staging directories after all failed installs
        let leftovers: Vec<_> = fs::read_dir(mgr.extensions_dir())
            .expect("read ext dir")
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty(), "leftover files after rejected installs: {leftovers:?}");
    }

    #[test]
    fn dot_slash_package_entries_duplicate_shadowing_and_manifest_whitespace_guards() {
        let cfg = TestTempDir::new("dotslash-cfg");
        let pm = PersistenceManager::open(cfg.path()).expect("open");
        let mut mgr = ExtensionManager::new(pm);

        // Tarball with explicit `./` and `./package/` directory headers + `./package/package.json`
        let manifest_str = sample_manifest_json("dot-slash-ext", Some("^6.5.0"));
        let mut builder = tar::Builder::new(Vec::new());
        let mut root_dir_hdr = tar::Header::new_gnu();
        root_dir_hdr.set_entry_type(tar::EntryType::Directory);
        root_dir_hdr.set_size(0);
        root_dir_hdr.set_mode(0o755);
        root_dir_hdr.set_cksum();
        builder
            .append_data(&mut root_dir_hdr, "./", io::empty())
            .expect("append ./ dir");

        let mut pkg_dir_hdr = tar::Header::new_gnu();
        pkg_dir_hdr.set_entry_type(tar::EntryType::Directory);
        pkg_dir_hdr.set_size(0);
        pkg_dir_hdr.set_mode(0o755);
        pkg_dir_hdr.set_cksum();
        builder
            .append_data(&mut pkg_dir_hdr, "./package/", io::empty())
            .expect("append ./package/ dir");

        let mut file_hdr = tar::Header::new_gnu();
        file_hdr.set_size(manifest_str.len() as u64);
        file_hdr.set_mode(0o644);
        file_hdr.set_cksum();
        builder
            .append_data(&mut file_hdr, "./package/package.json", manifest_str.as_bytes())
            .expect("append manifest");

        let tgz = gzip_bytes(&builder.into_inner().expect("finish tar"));
        let installed = mgr
            .install_from_tarball_bytes(&tgz)
            .expect("install ./package/ tarball");
        assert_eq!(installed.id, "dot-slash-ext");
        assert_eq!(installed.status, ExtensionStatus::Enabled);

        // Duplicate file path in tarball (shadowing attack) is rejected by create_new
        let dup_tar = build_tar_bytes(&[
            ("package.json", manifest_str.as_bytes()),
            ("package.json", b"{}"),
        ]);
        assert!(mgr.install_from_tarball_bytes(&dup_tar).is_err());

        // Manifest name with leading/trailing whitespace is rejected
        let ws_manifest = ExtensionManifest {
            name: " bad-name ".to_string(),
            version: "1.0.0".to_string(),
            description: None,
            publisher: None,
            engines: ExtensionEngines::default(),
            hooks: DeclarativeHooks::default(),
        };
        assert!(matches!(
            ws_manifest.validate(),
            Err(ExtensionError::InvalidManifest(_))
        ));

        // Internal whitespace and control characters in manifest.name are rejected
        for bad_name in [
            "foo bar",
            "foo\nbar",
            "foo\tbar",
            "foo\rbar",
            "foo\x1bbar",
            "foo\u{00A0}bar",
            "@scope/foo bar",
            "@sc\nope/pkg",
        ] {
            let bad_manifest = ExtensionManifest {
                name: bad_name.to_string(),
                version: "1.0.0".to_string(),
                description: None,
                publisher: None,
                engines: ExtensionEngines::default(),
                hooks: DeclarativeHooks::default(),
            };
            assert!(
                matches!(
                    bad_manifest.validate(),
                    Err(ExtensionError::InvalidManifest(_))
                ),
                "expected InvalidManifest for name={bad_name:?}"
            );
        }
    }

    #[test]
    fn transactional_uninstall_enable_disable_upgrade_cleanup_and_upstream_path_keys() {
        let cfg = TestTempDir::new("tx-cfg");
        let victim = TestTempDir::new("tx-victim");
        fs::write(victim.path().join("sentinel.txt"), "keep-me").expect("write sentinel");

        let pm = PersistenceManager::open(cfg.path()).expect("open");

        // 1. Upstream OpenLens v6.5.0 path-keyed lens-extensions.json fallback (both enabled & disabled)
        let custom_dir = pm.extensions_dir().join("custom-folder-name");
        fs::create_dir_all(&custom_dir).expect("mkdir custom");
        fs::write(
            custom_dir.join(PACKAGE_JSON_FILE),
            sample_manifest_json("@lensapp/manual-ext", Some("^6.5.0")),
        )
        .expect("write v1 manifest");

        let enabled_dir = pm.extensions_dir().join("legacy-enabled-folder");
        fs::create_dir_all(&enabled_dir).expect("mkdir enabled");
        fs::write(
            enabled_dir.join(PACKAGE_JSON_FILE),
            sample_manifest_json("@lensapp/enabled-ext", Some("^6.5.0")),
        )
        .expect("write enabled manifest");

        let upstream_store_json = r#"{
            "__internal__": { "migrations": { "version": "6.5.0" } },
            "extensions": [
                [
                    "/home/user/.k8slens/extensions/node_modules/@lensapp/manual-ext/package.json",
                    { "enabled": false, "name": "@lensapp/manual-ext" }
                ],
                [
                    "/home/user/.k8slens/extensions/node_modules/@lensapp/enabled-ext/package.json",
                    { "enabled": true, "name": "@lensapp/enabled-ext" }
                ]
            ]
        }"#;
        fs::write(
            pm.tier1_path(crate::persistence::EXTENSIONS_STORE_FILE),
            upstream_store_json,
        )
        .expect("write upstream extensions store");

        let mut mgr = ExtensionManager::new(pm.clone());
        let rec = mgr
            .get("@lensapp/manual-ext")
            .expect("discovered from custom folder");
        assert_eq!(
            rec.status,
            ExtensionStatus::Disabled,
            "path-keyed upstream lens-extensions.json must preserve enabled: false"
        );
        assert_eq!(
            mgr.get("@lensapp/enabled-ext")
                .expect("discovered enabled ext")
                .status,
            ExtensionStatus::Enabled,
            "path-keyed upstream lens-extensions.json must preserve enabled: true"
        );
        assert_eq!(mgr.active_hooks().commands.len(), 1);

        // Remove the second extension so only @lensapp/manual-ext remains for the 1-dir upgrade assertion,
        // then re-seed the path-keyed upstream store so upgrade also exercises path-keyed lookup.
        mgr.uninstall("@lensapp/enabled-ext")
            .expect("uninstall enabled ext");
        fs::write(
            pm.tier1_path(crate::persistence::EXTENSIONS_STORE_FILE),
            upstream_store_json,
        )
        .expect("re-write upstream extensions store");
        assert!(mgr.active_hooks().is_empty());

        // 2. Upgrading extension discovered from custom non-slug folder removes old folder
        //    and preserves Disabled state from upstream path-keyed store
        let v2_manifest = sample_manifest_json("@lensapp/manual-ext", Some("^6.5.0"))
            .replace(r#""version": "1.0.0""#, r#""version": "2.0.0""#);
        let v2_tar = build_tar_bytes(&[("package/package.json", v2_manifest.as_bytes())]);
        let upgraded = mgr
            .install_from_tarball_bytes(&gzip_bytes(&v2_tar))
            .expect("upgrade manual-ext");
        assert_eq!(upgraded.manifest.version, "2.0.0");
        assert_eq!(upgraded.status, ExtensionStatus::Disabled);
        assert!(
            !custom_dir.exists(),
            "old non-slug custom-folder-name must be removed on upgrade"
        );
        let ext_dirs: Vec<_> = fs::read_dir(pm.extensions_dir())
            .expect("read ext dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(
            ext_dirs.len(),
            1,
            "must leave strictly 1 extension dir on disk after upgrade: {ext_dirs:?}"
        );

        // Reloading deterministically finds v2.0.0
        let mut mgr = ExtensionManager::new(pm.clone());
        assert_eq!(
            mgr.get("@lensapp/manual-ext").unwrap().manifest.version,
            "2.0.0"
        );
        mgr.enable("@lensapp/manual-ext").expect("enable");
        assert_eq!(mgr.active_hooks().commands.len(), 1);

        // 3. Failed uninstall on symlinked install_dir leaves in-memory state, hooks,
        //    victim dir, and lens-extensions.json completely intact
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let install_dir = mgr
                .get("@lensapp/manual-ext")
                .unwrap()
                .install_dir
                .clone();
            let store_before = pm.load_extensions_store();
            fs::remove_dir_all(&install_dir).expect("remove real dir");
            symlink(victim.path(), &install_dir).expect("replace with symlink");

            let err = mgr
                .uninstall("@lensapp/manual-ext")
                .expect_err("refuse symlink uninstall");
            assert!(matches!(err, ExtensionError::UnsafeArchiveEntry { .. }));
            assert!(victim.path().join("sentinel.txt").exists());
            assert!(
                mgr.get("@lensapp/manual-ext").is_some(),
                "failed uninstall must keep extension in self.records"
            );
            assert_eq!(
                mgr.active_hooks().commands.len(),
                1,
                "failed uninstall must keep active hooks intact"
            );
            assert_eq!(pm.load_extensions_store(), store_before);

            // Restore real directory so subsequent persistence rollback test works cleanly
            fs::remove_file(&install_dir).expect("remove symlink");
            fs::create_dir_all(&install_dir).expect("recreate dir");
        }

        // 4. Transactional rollback of enable/disable/uninstall when persist_state() fails
        //    (replacing lens-extensions.json with a directory reliably causes rename EISDIR)
        let ext_store_path = pm.tier1_path(crate::persistence::EXTENSIONS_STORE_FILE);
        let backup_bytes = fs::read(&ext_store_path).expect("read store backup");
        fs::remove_file(&ext_store_path).expect("remove store file");
        fs::create_dir_all(&ext_store_path).expect("create dir blocker at store file path");

        assert!(mgr.disable("@lensapp/manual-ext").is_err());
        assert_eq!(
            mgr.get("@lensapp/manual-ext").unwrap().status,
            ExtensionStatus::Enabled,
            "failed disable must roll back status to Enabled"
        );

        let install_dir_before_uninstall = mgr
            .get("@lensapp/manual-ext")
            .unwrap()
            .install_dir
            .clone();
        assert!(mgr.uninstall("@lensapp/manual-ext").is_err());
        assert!(
            mgr.get("@lensapp/manual-ext").is_some(),
            "failed uninstall persist must restore record into self.records"
        );
        assert!(
            install_dir_before_uninstall.exists(),
            "failed uninstall persist must restore install_dir on disk"
        );

        // Clean up directory blocker and verify disable + rollback of enable
        fs::remove_dir_all(&ext_store_path).expect("remove dir blocker");
        fs::write(&ext_store_path, backup_bytes).expect("restore store file");
        mgr.disable("@lensapp/manual-ext").expect("disable succeeds");
        assert_eq!(
            mgr.get("@lensapp/manual-ext").unwrap().status,
            ExtensionStatus::Disabled
        );

        fs::remove_file(&ext_store_path).expect("remove store file");
        fs::create_dir_all(&ext_store_path).expect("create dir blocker");
        assert!(mgr.enable("@lensapp/manual-ext").is_err());
        assert_eq!(
            mgr.get("@lensapp/manual-ext").unwrap().status,
            ExtensionStatus::Disabled,
            "failed enable must roll back status to Disabled"
        );
        fs::remove_dir_all(&ext_store_path).expect("cleanup blocker");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_fifo_without_blocking_and_dangling_manifest_symlinks() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let cfg = TestTempDir::new("fifo-cfg");
        let src = TestTempDir::new("fifo-src");
        let pm = PersistenceManager::open(cfg.path()).expect("open");
        let mut mgr = ExtensionManager::new(pm);

        // 1. Named pipe (FIFO) passed directly to install_from_manifest must immediately
        //    fail with UnsafeArchiveEntry without opening/deadlocking on the FIFO.
        let fifo_path = src.path().join("kube-horizon-extension.json");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let err = mgr
            .install_from_manifest(&fifo_path)
            .expect_err("FIFO manifest must be rejected immediately");
        assert!(matches!(err, ExtensionError::UnsafeArchiveEntry { .. }));

        // 2. Dangling package.json symlink in load_manifest_from_dir must be rejected
        //    as UnsafeArchiveEntry even when a valid kube-horizon-extension.json coexists.
        let dangling_dir = src.path().join("dangling-manifest-dir");
        fs::create_dir_all(&dangling_dir).expect("mkdir dangling dir");
        symlink(
            src.path().join("does-not-exist.json"),
            dangling_dir.join(PACKAGE_JSON_FILE),
        )
        .expect("create dangling symlink");
        fs::write(
            dangling_dir.join(KH_MANIFEST_FILE),
            sample_manifest_json("coexist-ext", None),
        )
        .expect("write kh manifest");

        let err_dangling = load_manifest_from_dir(&dangling_dir)
            .expect_err("dangling package.json symlink must be rejected");
        assert!(matches!(
            err_dangling,
            ExtensionError::UnsafeArchiveEntry { .. }
        ));
    }

    fn assert_no_hidden_ext_dirs(ext_dir: &Path) {
        let hidden: Vec<_> = fs::read_dir(ext_dir)
            .expect("read extensions dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| {
                name.starts_with(".backup-")
                    || name.starts_with(".trash-")
                    || name.starts_with(".staging-")
            })
            .collect();
        assert!(
            hidden.is_empty(),
            "unexpected leftover hidden extension dirs: {hidden:?}"
        );
    }

    #[test]
    fn transactional_disk_and_memory_rollback_on_persist_failure_and_nondir_guards() {
        let cfg = TestTempDir::new("tx-rollback-cfg");
        let pm = PersistenceManager::open(cfg.path()).expect("open");
        let mut mgr = ExtensionManager::new(pm.clone());

        // Seed one installed extension at its canonical slug directory
        let v1_same_manifest = sample_manifest_json("@acme/same-slug", Some("^6.5.0"));
        let v1_same_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            v1_same_manifest.as_bytes(),
        )]));
        let same_rec = mgr
            .install_from_tarball_bytes(&v1_same_tgz)
            .expect("install v1 same-slug");
        let same_dir = same_rec.install_dir.clone();

        // Seed a second extension inside a custom non-slug folder and reload
        let custom_dir = pm.extensions_dir().join("my-custom-folder");
        fs::create_dir_all(&custom_dir).expect("mkdir custom");
        let v1_custom_manifest = sample_manifest_json("@acme/custom-ext", Some("^6.5.0"));
        fs::write(custom_dir.join(PACKAGE_JSON_FILE), &v1_custom_manifest)
            .expect("write custom manifest");
        let mut mgr = ExtensionManager::new(pm.clone());
        assert_eq!(
            mgr.get("@acme/custom-ext").unwrap().install_dir,
            custom_dir
        );

        let ext_store_path = pm.tier1_path(crate::persistence::EXTENSIONS_STORE_FILE);
        let store_backup = fs::read(&ext_store_path).expect("backup store");

        // Block lens-extensions.json with a directory so persist_state() fails with EISDIR
        fs::remove_file(&ext_store_path).expect("remove store file");
        fs::create_dir_all(&ext_store_path).expect("create EISDIR blocker");

        // (a) Failed fresh install must roll back BOTH memory AND disk (no ghost dir on restart)
        let fresh_manifest = sample_manifest_json("@acme/ghost-ext", Some("^6.5.0"));
        let fresh_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            fresh_manifest.as_bytes(),
        )]));
        assert!(mgr.install_from_tarball_bytes(&fresh_tgz).is_err());
        assert!(mgr.get("@acme/ghost-ext").is_none());
        let ghost_dir = pm
            .extensions_dir()
            .join(safe_install_dir_name("@acme/ghost-ext"));
        assert!(
            !ghost_dir.exists(),
            "failed fresh install must not leave ghost directory on disk"
        );
        assert_no_hidden_ext_dirs(&pm.extensions_dir());

        // (b) Failed same-slug upgrade must keep v1.0.0 in BOTH memory AND disk
        let v2_same_manifest =
            v1_same_manifest.replace(r#""version": "1.0.0""#, r#""version": "2.0.0""#);
        let v2_same_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            v2_same_manifest.as_bytes(),
        )]));
        assert!(mgr.install_from_tarball_bytes(&v2_same_tgz).is_err());
        assert_eq!(
            mgr.get("@acme/same-slug").unwrap().manifest.version,
            "1.0.0"
        );
        assert_eq!(
            load_manifest_from_dir(&same_dir).unwrap().version,
            "1.0.0",
            "failed same-slug upgrade must restore v1.0.0 on disk"
        );
        assert_no_hidden_ext_dirs(&pm.extensions_dir());

        // (c) Failed custom-folder upgrade must keep v1.0.0 at custom_dir and leave canonical slug absent
        let v2_custom_manifest =
            v1_custom_manifest.replace(r#""version": "1.0.0""#, r#""version": "2.0.0""#);
        let v2_custom_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            v2_custom_manifest.as_bytes(),
        )]));
        let custom_slug_dir = pm
            .extensions_dir()
            .join(safe_install_dir_name("@acme/custom-ext"));
        assert!(mgr.install_from_tarball_bytes(&v2_custom_tgz).is_err());
        assert_eq!(
            mgr.get("@acme/custom-ext").unwrap().manifest.version,
            "1.0.0"
        );
        assert_eq!(
            mgr.get("@acme/custom-ext").unwrap().install_dir,
            custom_dir
        );
        assert!(custom_dir.exists(), "custom_dir must be restored on disk");
        assert_eq!(load_manifest_from_dir(&custom_dir).unwrap().version, "1.0.0");
        assert!(
            !custom_slug_dir.exists(),
            "newly staged canonical slug dir must be removed on rollback"
        );
        assert_no_hidden_ext_dirs(&pm.extensions_dir());

        // (d) Failed uninstall must keep extension in memory AND intact on disk
        assert!(mgr.uninstall("@acme/same-slug").is_err());
        assert!(mgr.get("@acme/same-slug").is_some());
        assert!(same_dir.exists(), "failed uninstall must restore install_dir");
        assert_eq!(load_manifest_from_dir(&same_dir).unwrap().version, "1.0.0");
        assert_no_hidden_ext_dirs(&pm.extensions_dir());

        // Restore store file and verify simulated restart matches rolled-back state identically
        fs::remove_dir_all(&ext_store_path).expect("remove blocker");
        fs::write(&ext_store_path, &store_backup).expect("restore store");
        let reloaded = ExtensionManager::new(pm.clone());
        assert!(
            reloaded.get("@acme/ghost-ext").is_none(),
            "restart must not ghost-load rolled-back fresh install"
        );
        assert_eq!(
            reloaded.get("@acme/same-slug").unwrap().manifest.version,
            "1.0.0"
        );
        assert_eq!(
            reloaded.get("@acme/custom-ext").unwrap().manifest.version,
            "1.0.0"
        );
        assert_eq!(
            reloaded.get("@acme/custom-ext").unwrap().install_dir,
            custom_dir
        );

        // (e) Unix 0o555 read-only <config_dir> + 0o755 writable extensions/ transactional proof
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            struct ModeRestoreGuard {
                path: PathBuf,
            }
            impl Drop for ModeRestoreGuard {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o755));
                }
            }

            let ro_cfg = TestTempDir::new("tx-ro-cfg");
            let ro_pm = PersistenceManager::open(ro_cfg.path()).expect("open ro pm");
            let mut ro_mgr = ExtensionManager::new(ro_pm.clone());
            let ro_v1 = sample_manifest_json("@acme/ro-ext", Some("^6.5.0"));
            let ro_v1_tgz = gzip_bytes(&build_tar_bytes(&[(
                "package/package.json",
                ro_v1.as_bytes(),
            )]));
            let ro_rec = ro_mgr
                .install_from_tarball_bytes(&ro_v1_tgz)
                .expect("install ro-ext v1");
            let ro_dir = ro_rec.install_dir.clone();

            fs::set_permissions(ro_pm.config_dir(), fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 config_dir");
            let _restore = ModeRestoreGuard {
                path: ro_pm.config_dir().to_path_buf(),
            };

            // Only assert PermissionDenied when running as non-root (0o555 enforces read-only)
            let ro_probe_denied = fs::write(ro_pm.config_dir().join(".ro-probe"), b"x").is_err();
            if ro_probe_denied {
                let ro_ghost = sample_manifest_json("@acme/ro-ghost", Some("^6.5.0"));
                let ro_ghost_tgz = gzip_bytes(&build_tar_bytes(&[(
                    "package/package.json",
                    ro_ghost.as_bytes(),
                )]));
                assert!(ro_mgr.install_from_tarball_bytes(&ro_ghost_tgz).is_err());
                assert!(ro_mgr.get("@acme/ro-ghost").is_none());
                assert!(
                    !ro_pm
                        .extensions_dir()
                        .join(safe_install_dir_name("@acme/ro-ghost"))
                        .exists()
                );

                let ro_v2 = ro_v1.replace(r#""version": "1.0.0""#, r#""version": "2.0.0""#);
                let ro_v2_tgz = gzip_bytes(&build_tar_bytes(&[(
                    "package/package.json",
                    ro_v2.as_bytes(),
                )]));
                assert!(ro_mgr.install_from_tarball_bytes(&ro_v2_tgz).is_err());
                assert_eq!(ro_mgr.get("@acme/ro-ext").unwrap().manifest.version, "1.0.0");
                assert_eq!(load_manifest_from_dir(&ro_dir).unwrap().version, "1.0.0");

                assert!(ro_mgr.uninstall("@acme/ro-ext").is_err());
                assert!(ro_mgr.get("@acme/ro-ext").is_some());
                assert!(ro_dir.exists());
                assert_no_hidden_ext_dirs(&ro_pm.extensions_dir());

                drop(_restore);
                let restarted = ExtensionManager::new(ro_pm.clone());
                assert!(restarted.get("@acme/ro-ghost").is_none());
                assert_eq!(
                    restarted.get("@acme/ro-ext").unwrap().manifest.version,
                    "1.0.0"
                );
            }
        }

        // (f) Non-directory regular file at old_dir OR final_dir is rejected with UnsafeArchiveEntry
        //     BEFORE mutating final_dir
        let guard_cfg = TestTempDir::new("nondir-guard-cfg");
        let guard_pm = PersistenceManager::open(guard_cfg.path()).expect("open guard pm");
        let old_custom = guard_pm.extensions_dir().join("custom-file-name");
        fs::create_dir_all(&old_custom).expect("mkdir custom-file-name");
        let guard_v1 = sample_manifest_json("@acme/file-guard", Some("^6.5.0"));
        fs::write(old_custom.join(PACKAGE_JSON_FILE), &guard_v1).expect("write v1");
        let mut guard_mgr = ExtensionManager::new(guard_pm.clone());
        assert_eq!(
            guard_mgr.get("@acme/file-guard").unwrap().manifest.version,
            "1.0.0"
        );

        let guard_final = guard_pm
            .extensions_dir()
            .join(safe_install_dir_name("@acme/file-guard"));
        fs::create_dir_all(&guard_final).expect("mkdir pre-existing final_dir");
        fs::write(guard_final.join("canary.txt"), b"keep-me").expect("write canary");

        // Replace old_dir with a regular file
        fs::remove_dir_all(&old_custom).expect("remove old_custom dir");
        fs::write(&old_custom, b"i am a regular file").expect("write regular file at old_dir");

        let guard_v2 = guard_v1.replace(r#""version": "1.0.0""#, r#""version": "2.0.0""#);
        let guard_v2_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            guard_v2.as_bytes(),
        )]));
        let err_old_file = guard_mgr
            .install_from_tarball_bytes(&guard_v2_tgz)
            .expect_err("regular file at old_dir must be rejected");
        assert!(matches!(
            err_old_file,
            ExtensionError::UnsafeArchiveEntry { .. }
        ));
        assert!(
            guard_final.join("canary.txt").exists(),
            "final_dir canary must survive when old_dir is a regular file"
        );
        assert_eq!(
            guard_mgr.get("@acme/file-guard").unwrap().manifest.version,
            "1.0.0"
        );
        assert_no_hidden_ext_dirs(&guard_pm.extensions_dir());

        // Also reject uninstall when install_dir was replaced by a regular file
        let err_uninstall_file = guard_mgr
            .uninstall("@acme/file-guard")
            .expect_err("regular file install_dir on uninstall must be rejected");
        assert!(matches!(
            err_uninstall_file,
            ExtensionError::UnsafeArchiveEntry { .. }
        ));
        assert!(old_custom.is_file());

        // Also reject fresh install when final_dir is occupied by a regular file
        let blocked_final = guard_pm
            .extensions_dir()
            .join(safe_install_dir_name("@acme/blocked-final"));
        fs::write(&blocked_final, b"stray regular file").expect("write stray file at final_dir");
        let blocked_tgz = gzip_bytes(&build_tar_bytes(&[(
            "package/package.json",
            sample_manifest_json("@acme/blocked-final", Some("^6.5.0")).as_bytes(),
        )]));
        let err_final_file = guard_mgr
            .install_from_tarball_bytes(&blocked_tgz)
            .expect_err("regular file at final_dir must be rejected");
        assert!(matches!(
            err_final_file,
            ExtensionError::UnsafeArchiveEntry { .. }
        ));
        assert_eq!(fs::read(&blocked_final).unwrap(), b"stray regular file");
        assert!(guard_mgr.get("@acme/blocked-final").is_none());
        assert_no_hidden_ext_dirs(&guard_pm.extensions_dir());

        // (g) Null-tolerant ExtensionManifest.{engines, hooks} and DeclarativeHooks/hook fields
        let null_manifest: ExtensionManifest = serde_json::from_str(
            r#"{
                "name": "@acme/null-sections",
                "version": "1.0.0",
                "engines": null,
                "hooks": null
            }"#,
        )
        .expect("parse manifest with null engines and hooks");
        null_manifest.validate().expect("valid manifest");
        assert_eq!(null_manifest.engines.lens, None);
        assert!(null_manifest.hooks.is_empty());

        let null_hook_fields: ExtensionManifest = serde_json::from_str(
            r#"{
                "name": "@acme/null-hook-fields",
                "version": "1.0.0",
                "hooks": {
                    "weblinks": null,
                    "commands": [{ "id": "c1", "title": "Cmd", "scope": null, "action": "/go" }],
                    "statusBarItems": [{ "id": "s1", "label": "OK", "position": null }],
                    "sidebarItems": [{ "id": "sb1", "title": "Tab", "route": "/tab", "order": null }],
                    "yamlTemplates": null
                }
            }"#,
        )
        .expect("parse manifest with null hook subfields");
        assert!(null_hook_fields.hooks.weblinks.is_empty());
        assert!(null_hook_fields.hooks.yaml_templates.is_empty());
        assert_eq!(
            null_hook_fields.hooks.commands[0].scope,
            ExtensionCommandScope::Global
        );
        assert_eq!(
            null_hook_fields.hooks.status_bar_items[0].position,
            StatusBarPosition::Left
        );
        assert_eq!(
            null_hook_fields.hooks.sidebar_items[0].order,
            100,
            "null sidebar order must fall back to default_sidebar_order (100)"
        );
    }
}
