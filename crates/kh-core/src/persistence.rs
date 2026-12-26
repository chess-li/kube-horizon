//! Two-tier persistent JSON storage for Kube Horizon (F03).
//!
//! Implements OpenLens `v6.5.0`-compatible configuration storage rooted at `--config-dir` /
//! `KUBE_HORIZON_CONFIG_DIR` (falling back to the XDG config directory `~/.config/kube-horizon`):
//!
//! - **Tier 1 (Global JSON stores)**: `lens-user-store.json`, `lens-hotbar-store.json`,
//!   `lens-cluster-store.json`, `lens-weblink-store.json`, `lens-extensions.json`, and
//!   `window-state.json`.
//! - **Tier 2 (Per-scope local storage)**: `<config_dir>/lens-local-storage/<scope>.json`
//!   (`"app"` or `<clusterId>`) covering all 14 UI/dock persistence keys with strict scope
//!   sanitization, atomic temp-file + `sync_all` + rename writes, versioned schema envelopes,
//!   and graceful fallback on missing/empty/corrupt files.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::catalog::{CATALOG_BROWSE_TAB, ClusterModel, WebLinkModel, default_weblinks};
use crate::hotbar::HotbarStore;
use crate::theme::layout::{
    DOCK_DEFAULT, DOCK_MIN, DRAWER_DEFAULT, DRAWER_MIN, SIDEBAR_DEFAULT, SIDEBAR_MAX, SIDEBAR_MIN,
    WINDOW_DEFAULT_HEIGHT, WINDOW_DEFAULT_WIDTH, WINDOW_MIN_HEIGHT, WINDOW_MIN_WIDTH,
};
use crate::theme::typography::{
    FONT_EDITOR_DEFAULT, FONT_SIZE_EDITOR_DEFAULT, FONT_SIZE_EDITOR_MIN, FONT_SIZE_TERMINAL_DEFAULT,
    FONT_SIZE_TERMINAL_MAX, FONT_SIZE_TERMINAL_MIN, FONT_TERMINAL_DEFAULT,
};
use crate::theme::{TerminalThemePreference, ThemePreference};

/// Environment variable overriding the Kube Horizon configuration directory.
pub const CONFIG_DIR_ENV_VAR: &str = "KUBE_HORIZON_CONFIG_DIR";

/// Current Kube Horizon persistence envelope schema version.
pub const PERSISTENCE_SCHEMA_VERSION: u32 = 1;

/// Upstream OpenLens compatibility migration version written into `__internal__.migrations.version`.
pub const PERSISTENCE_MIGRATIONS_VERSION: &str = "6.5.0";

/// Tier 1 global user preferences filename.
pub const USER_STORE_FILE: &str = "lens-user-store.json";

/// Tier 1 global hotbar store filename.
pub const HOTBAR_STORE_FILE: &str = "lens-hotbar-store.json";

/// Tier 1 global cluster store filename.
pub const CLUSTER_STORE_FILE: &str = "lens-cluster-store.json";

/// Tier 1 global WebLink store filename.
pub const WEBLINK_STORE_FILE: &str = "lens-weblink-store.json";

/// Tier 1 global extension state store filename.
pub const EXTENSIONS_STORE_FILE: &str = "lens-extensions.json";

/// Tier 1 global window geometry filename.
pub const WINDOW_STATE_FILE: &str = "window-state.json";

/// Tier 2 local storage subdirectory under `<config_dir>`.
pub const LOCAL_STORAGE_DIR_NAME: &str = "lens-local-storage";

/// Standalone kubeconfigs subdirectory under `<config_dir>`.
pub const KUBECONFIGS_DIR_NAME: &str = "kubeconfigs";

/// Installed extensions subdirectory under `<config_dir>`.
pub const EXTENSIONS_DIR_NAME: &str = "extensions";

/// User YAML templates subdirectory under `<config_dir>`.
pub const TEMPLATES_DIR_NAME: &str = "templates";

/// Default application-level Tier 2 local storage scope (`app.json`).
pub const APP_STORAGE_SCOPE: &str = "app";

/// Default npm registry URL for extension installation.
pub const DEFAULT_EXTENSION_REGISTRY_URL: &str = "https://registry.npmjs.org";

/// Default Google Cloud Storage mirror URL for `kubectl` downloads.
pub const KUBECTL_MIRROR_DEFAULT_URL: &str =
    "https://storage.googleapis.com/kubernetes-release/release";

/// Azure China mirror URL for `kubectl` downloads (Linux/Windows only).
pub const KUBECTL_MIRROR_CHINA_URL: &str = "https://mirror.azure.cn/kubernetes/kubectl";

/// Maximum allowed character length for a Tier 2 local storage scope name.
pub const MAX_SCOPE_LEN: usize = 128;

/// Errors returned by persistence operations.
#[derive(Debug, Error)]
pub enum PersistenceError {
    /// Filesystem I/O failure associated with a specific path.
    #[error("persistence I/O error at '{path}': {source}")]
    Io {
        /// Path involved in the failed I/O operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON serialization or strict deserialization failure.
    #[error("persistence JSON error at '{path}': {source}")]
    Json {
        /// Path involved in the JSON operation.
        path: PathBuf,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },
    /// Tier 2 local storage scope failed sanitization (path traversal / invalid characters).
    #[error("invalid local storage scope '{0}'")]
    InvalidScope(String),
    /// Unable to resolve a default configuration directory from CLI, environment, or XDG.
    #[error("unable to determine Kube Horizon configuration directory")]
    ConfigDirUnavailable,
}

fn is_empty_or_whitespace(val: &OsStr) -> bool {
    if val.is_empty() {
        return true;
    }
    val.to_str().is_some_and(|s| s.trim().is_empty())
}

/// Resolves the configuration directory using an injectable environment lookup closure.
///
/// Precedence:
/// 1. `cli_flag` (when `Some` and non-empty/non-whitespace)
/// 2. `KUBE_HORIZON_CONFIG_DIR` (when non-empty/non-whitespace)
/// 3. `$XDG_CONFIG_HOME/kube-horizon` (when `XDG_CONFIG_HOME` is an absolute path)
/// 4. `$HOME/.config/kube-horizon` (when `HOME` is an absolute path)
///
/// Preserves arbitrary non-UTF-8 Unix `OsString` paths without using `unsafe`.
pub fn resolve_config_dir_with_env<F>(
    cli_flag: Option<&Path>,
    env_lookup: F,
) -> Result<PathBuf, PersistenceError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(path) = cli_flag
        && !is_empty_or_whitespace(path.as_os_str())
    {
        return Ok(path.to_path_buf());
    }

    if let Some(env_dir) = env_lookup(CONFIG_DIR_ENV_VAR)
        && !is_empty_or_whitespace(&env_dir)
    {
        return Ok(PathBuf::from(env_dir));
    }

    if let Some(xdg) = env_lookup("XDG_CONFIG_HOME")
        && !is_empty_or_whitespace(&xdg)
    {
        let xdg_path = PathBuf::from(xdg);
        if xdg_path.is_absolute() {
            return Ok(xdg_path.join("kube-horizon"));
        }
    }

    if let Some(home) = env_lookup("HOME")
        && !is_empty_or_whitespace(&home)
    {
        let home_path = PathBuf::from(home);
        if home_path.is_absolute() {
            return Ok(home_path.join(".config").join("kube-horizon"));
        }
    }

    Err(PersistenceError::ConfigDirUnavailable)
}

/// Resolves the Kube Horizon configuration directory from the optional CLI flag,
/// `KUBE_HORIZON_CONFIG_DIR`, or the platform XDG/standard config directory.
pub fn resolve_config_dir(cli_flag: Option<&Path>) -> Result<PathBuf, PersistenceError> {
    if let Some(path) = cli_flag
        && !is_empty_or_whitespace(path.as_os_str())
    {
        return Ok(path.to_path_buf());
    }

    if let Some(env_dir) = std::env::var_os(CONFIG_DIR_ENV_VAR)
        && !is_empty_or_whitespace(&env_dir)
    {
        return Ok(PathBuf::from(env_dir));
    }

    if let Some(project_dirs) = directories::ProjectDirs::from("", "", "kube-horizon") {
        return Ok(project_dirs.config_dir().to_path_buf());
    }

    resolve_config_dir_with_env(None, |key| std::env::var_os(key))
}

/// Validates a Tier 2 local storage scope name (`"app"` or `<clusterId>`).
///
/// Allows only non-empty ASCII `[A-Za-z0-9_-]` strings up to [`MAX_SCOPE_LEN`] bytes,
/// making path traversal (`..`, `/`, `\`, NUL) impossible.
pub fn validate_scope(scope: &str) -> Result<&str, PersistenceError> {
    if scope.is_empty()
        || scope.len() > MAX_SCOPE_LEN
        || !scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PersistenceError::InvalidScope(scope.to_string()));
    }
    Ok(scope)
}

/// Deserializes an explicit JSON `null` as `T::default()` while delegating non-null values to `T`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserializes an explicit JSON `null` as `true` while delegating non-null booleans directly.
pub(crate) fn deserialize_null_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

fn default_schema_version() -> u32 {
    PERSISTENCE_SCHEMA_VERSION
}

fn deserialize_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_schema_version))
}

fn default_migrations_version() -> String {
    PERSISTENCE_MIGRATIONS_VERSION.to_string()
}

fn deserialize_migrations_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_migrations_version))
}

/// Upstream OpenLens `conf` migration version block (`__internal__.migrations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMigrationsMeta {
    /// Migration version string (defaults to `"6.5.0"`).
    #[serde(
        default = "default_migrations_version",
        deserialize_with = "deserialize_migrations_version"
    )]
    pub version: String,
}

impl Default for StoreMigrationsMeta {
    fn default() -> Self {
        Self {
            version: default_migrations_version(),
        }
    }
}

/// Versioned envelope metadata stored under `"__internal__"` in Tier 1 JSON files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreInternalMeta {
    /// OpenLens-compatible migration metadata (`{ "version": "6.5.0" }`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub migrations: StoreMigrationsMeta,
    /// Kube Horizon integer schema version (`1`).
    #[serde(
        rename = "schemaVersion",
        alias = "schema_version",
        default = "default_schema_version",
        deserialize_with = "deserialize_schema_version"
    )]
    pub schema_version: u32,
}

impl Default for StoreInternalMeta {
    fn default() -> Self {
        Self {
            migrations: StoreMigrationsMeta::default(),
            schema_version: PERSISTENCE_SCHEMA_VERSION,
        }
    }
}

/// Versioned JSON envelope compatible with both OpenLens `__internal__` and plain JSON files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedEnvelope<T> {
    /// Envelope schema & migration metadata.
    #[serde(
        rename = "__internal__",
        alias = "internal",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub internal: StoreInternalMeta,
    /// Flattened store payload.
    #[serde(flatten)]
    pub data: T,
}

impl<T> VersionedEnvelope<T> {
    /// Wraps `data` with the current versioned envelope metadata.
    pub fn new(data: T) -> Self {
        Self {
            internal: StoreInternalMeta::default(),
            data,
        }
    }
}

// ---------------------------------------------------------------------------
// Tier 1 Store 1: lens-user-store.json (All 19 UserPreferences fields)
// ---------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

fn default_locale_timezone() -> String {
    "UTC".to_string()
}

fn default_editor_tab_size() -> u32 {
    2
}

fn deserialize_editor_tab_size<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_editor_tab_size))
}

fn default_editor_font_size() -> u32 {
    FONT_SIZE_EDITOR_DEFAULT as u32
}

fn deserialize_editor_font_size<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_editor_font_size))
}

fn default_editor_font_family() -> String {
    FONT_EDITOR_DEFAULT.to_string()
}

fn deserialize_editor_font_family<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_editor_font_family))
}

fn default_terminal_font_size() -> u32 {
    FONT_SIZE_TERMINAL_DEFAULT as u32
}

fn deserialize_terminal_font_size<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_terminal_font_size))
}

fn default_terminal_font_family() -> String {
    FONT_TERMINAL_DEFAULT.to_string()
}

fn deserialize_terminal_font_family<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_terminal_font_family))
}

fn deserialize_tolerant_theme_pref<'de, D>(deserializer: D) -> Result<ThemePreference, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(match raw {
        Some(s) => ThemePreference::from_str_or_default(&s),
        None => ThemePreference::Dark,
    })
}

fn deserialize_tolerant_terminal_theme_pref<'de, D>(
    deserializer: D,
) -> Result<TerminalThemePreference, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(match raw {
        Some(s) => TerminalThemePreference::from_str_or_default(&s),
        None => TerminalThemePreference::MatchLens,
    })
}

fn deserialize_locale_timezone<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(match raw {
        Some(s) if !s.trim().is_empty() => s,
        _ => default_locale_timezone(),
    })
}

/// Mirror used for downloading version-matched `kubectl` binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KubectlDownloadMirror {
    /// Default Google Cloud Storage mirror (`"default"`).
    #[default]
    Default,
    /// Azure China mirror (`"china"`, available on Linux & Windows only — excluded on macOS).
    China,
}

impl KubectlDownloadMirror {
    /// Parses a mirror identifier, defaulting unknown values to [`Self::Default`].
    pub fn from_str_or_default(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "china" => Self::China,
            _ => Self::Default,
        }
    }

    /// Returns the canonical mirror identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::China => "china",
        }
    }

    /// Returns the Preferences UI label matching upstream `packageMirrors`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "Default (Google)",
            Self::China => "China (Azure)",
        }
    }

    /// Returns the base download URL for this mirror.
    pub const fn url(self) -> &'static str {
        match self {
            Self::Default => KUBECTL_MIRROR_DEFAULT_URL,
            Self::China => KUBECTL_MIRROR_CHINA_URL,
        }
    }

    /// Returns the mirrors available on a given operating system string (`"linux"`, `"windows"`, `"macos"`, `"darwin"`).
    ///
    /// Excludes [`Self::China`] on macOS (`"macos"` / `"darwin"`), matching upstream `packageMirrors`.
    pub fn available_for_os(os: &str) -> Vec<Self> {
        match os.trim().to_ascii_lowercase().as_str() {
            "macos" | "darwin" => vec![Self::Default],
            _ => vec![Self::Default, Self::China],
        }
    }
}

impl<'de> Deserialize<'de> for KubectlDownloadMirror {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(match raw {
            Some(s) => Self::from_str_or_default(&s),
            None => Self::Default,
        })
    }
}

/// Application update release channel (`updateChannel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
pub enum UpdateChannel {
    /// Stable release channel (serialized as `"latest"` to match upstream OpenLens).
    #[default]
    #[serde(rename = "latest")]
    Stable,
    /// Beta release channel (`"beta"`).
    #[serde(rename = "beta")]
    Beta,
    /// Alpha release channel (`"alpha"`).
    #[serde(rename = "alpha")]
    Alpha,
}

impl UpdateChannel {
    /// Parses a channel string, falling back to [`Self::Stable`] for unknown values.
    pub fn from_str_or_default(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "beta" => Self::Beta,
            "alpha" => Self::Alpha,
            _ => Self::Stable,
        }
    }

    /// Returns the canonical OpenLens channel ID (`"latest"`, `"beta"`, or `"alpha"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "latest",
            Self::Beta => "beta",
            Self::Alpha => "alpha",
        }
    }

    /// Returns the Preferences UI display label (`"Stable"`, `"Beta"`, `"Alpha"`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Beta => "Beta",
            Self::Alpha => "Alpha",
        }
    }
}

impl<'de> Deserialize<'de> for UpdateChannel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(match raw {
            Some(s) => Self::from_str_or_default(&s),
            None => Self::Stable,
        })
    }
}

/// Side of the editor viewport where the minimap is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MinimapSide {
    /// Render minimap on the left edge.
    Left,
    /// Render minimap on the right edge (default).
    #[default]
    Right,
}

/// Editor minimap configuration (`editorConfiguration.minimap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorMinimapConfig {
    /// Whether the minimap is visible (defaults to `true`).
    #[serde(default = "default_true", deserialize_with = "deserialize_null_true")]
    pub enabled: bool,
    /// Side of the editor where the minimap is anchored (defaults to [`MinimapSide::Right`]).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub side: MinimapSide,
}

impl Default for EditorMinimapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            side: MinimapSide::Right,
        }
    }
}

/// Line numbering mode in the YAML editor (`editorConfiguration.lineNumbers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EditorLineNumbers {
    /// Show absolute line numbers (default).
    #[default]
    On,
    /// Hide line numbers.
    Off,
    /// Show relative line numbers.
    Relative,
    /// Show line numbers every 10 lines.
    Interval,
}

/// YAML editor preferences (`editorConfiguration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorConfiguration {
    /// Minimap display settings.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub minimap: EditorMinimapConfig,
    /// Line numbering mode (`"on"`, `"off"`, `"relative"`, `"interval"`).
    #[serde(
        rename = "lineNumbers",
        alias = "line_numbers",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub line_numbers: EditorLineNumbers,
    /// Indentation tab width in spaces (default `2`, minimum `1`).
    #[serde(
        rename = "tabSize",
        alias = "tab_size",
        default = "default_editor_tab_size",
        deserialize_with = "deserialize_editor_tab_size"
    )]
    pub tab_size: u32,
    /// Editor font size in pixels (default `12`, minimum `10`).
    #[serde(
        rename = "fontSize",
        alias = "font_size",
        default = "default_editor_font_size",
        deserialize_with = "deserialize_editor_font_size"
    )]
    pub font_size: u32,
    /// Editor monospace font family (default `"RobotoMono"`).
    #[serde(
        rename = "fontFamily",
        alias = "font_family",
        default = "default_editor_font_family",
        deserialize_with = "deserialize_editor_font_family"
    )]
    pub font_family: String,
}

impl Default for EditorConfiguration {
    fn default() -> Self {
        Self {
            minimap: EditorMinimapConfig::default(),
            line_numbers: EditorLineNumbers::On,
            tab_size: default_editor_tab_size(),
            font_size: default_editor_font_size(),
            font_family: default_editor_font_family(),
        }
    }
}

impl EditorConfiguration {
    /// Clamps tab size (`>= 1`), font size (`>= 10`), and ensures non-empty font family.
    pub fn normalize(&mut self) {
        self.tab_size = self.tab_size.max(1);
        self.font_size = self.font_size.max(FONT_SIZE_EDITOR_MIN as u32);
        if self.font_family.trim().is_empty() {
            self.font_family = default_editor_font_family();
        }
    }
}

/// Integrated terminal font preferences (`terminalConfig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalConfiguration {
    /// Terminal font size in pixels (default `12`, clamped `10..=50`).
    #[serde(
        rename = "fontSize",
        alias = "font_size",
        default = "default_terminal_font_size",
        deserialize_with = "deserialize_terminal_font_size"
    )]
    pub font_size: u32,
    /// Terminal monospace font family (default `"RobotoMono"`).
    #[serde(
        rename = "fontFamily",
        alias = "font_family",
        default = "default_terminal_font_family",
        deserialize_with = "deserialize_terminal_font_family"
    )]
    pub font_family: String,
}

impl Default for TerminalConfiguration {
    fn default() -> Self {
        Self {
            font_size: default_terminal_font_size(),
            font_family: default_terminal_font_family(),
        }
    }
}

impl TerminalConfiguration {
    /// Clamps terminal font size to `10..=50` and ensures non-empty font family.
    pub fn normalize(&mut self) {
        self.font_size = self.font_size.clamp(
            FONT_SIZE_TERMINAL_MIN as u32,
            FONT_SIZE_TERMINAL_MAX as u32,
        );
        if self.font_family.trim().is_empty() {
            self.font_family = default_terminal_font_family();
        }
    }
}

/// Source location strategy for the extension registry URL (`extensionRegistryUrl.location`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionRegistryLocation {
    /// Official npm registry (`https://registry.npmjs.org`).
    #[default]
    Default,
    /// Read registry URL from user `.npmrc`.
    Npmrc,
    /// Use explicit `custom_url`.
    Custom,
}

/// Extension registry configuration (`extensionRegistryUrl`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExtensionRegistryUrl {
    /// Registry selection mode (`"default"`, `"npmrc"`, or `"custom"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub location: ExtensionRegistryLocation,
    /// Custom registry URL when `location == ExtensionRegistryLocation::Custom`.
    #[serde(
        rename = "customUrl",
        alias = "custom_url",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_url: Option<String>,
}

impl ExtensionRegistryUrl {
    /// Returns the effective registry URL when statically known.
    pub fn effective_url(&self) -> Option<&str> {
        match self.location {
            ExtensionRegistryLocation::Default => Some(DEFAULT_EXTENSION_REGISTRY_URL),
            ExtensionRegistryLocation::Npmrc => None,
            ExtensionRegistryLocation::Custom => self
                .custom_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }
}

/// A file or folder entry monitored by kubeconfig synchronization (`syncKubeconfigEntries`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeconfigSyncEntry {
    /// Path to a kubeconfig file or directory (e.g. `~/.kube`).
    #[serde(rename = "filePath", alias = "file_path")]
    pub file_path: String,
}

impl KubeconfigSyncEntry {
    /// Creates a new sync entry for the given path.
    pub fn new(file_path: impl Into<String>) -> Self {
        Self {
            file_path: file_path.into(),
        }
    }
}

/// Returns the default kubeconfig sync directory (`~/.kube`) if the user home directory is known.
pub fn default_kube_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().join(".kube"))
}

fn default_sync_kubeconfig_entries() -> Vec<KubeconfigSyncEntry> {
    default_kube_dir()
        .map(|p| vec![KubeconfigSyncEntry::new(p.to_string_lossy().into_owned())])
        .unwrap_or_default()
}

/// Accepts BOTH upstream OpenLens `[[table, [col, ...]], ...]` tuple-arrays AND `{ table: [col, ...] }` maps.
fn deserialize_hidden_table_columns<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    let mut result = BTreeMap::new();
    match raw {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(items)) => {
            for entry in items {
                if let Ok((table, cols)) =
                    serde_json::from_value::<(String, Vec<String>)>(entry)
                {
                    result.insert(table, cols);
                }
            }
        }
        Some(serde_json::Value::Object(map)) => {
            for (table, val) in map {
                if let Ok(cols) = serde_json::from_value::<Vec<String>>(val) {
                    result.insert(table, cols);
                }
            }
        }
        Some(_) => {}
    }
    Ok(result)
}

/// Accepts upstream `[{ "filePath": "..." }]` array, `{ "/path": {} }` map, or `["/path"]` array.
/// Preserves explicit empty `[]`, while missing or `null` falls back to `[~/.kube]`.
fn deserialize_sync_kubeconfig_entries<'de, D>(
    deserializer: D,
) -> Result<Vec<KubeconfigSyncEntry>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    match raw {
        None | Some(serde_json::Value::Null) => Ok(default_sync_kubeconfig_entries()),
        Some(serde_json::Value::Array(items)) => {
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(path) if !path.trim().is_empty() => {
                        if !entries.iter().any(|e: &KubeconfigSyncEntry| e.file_path == path) {
                            entries.push(KubeconfigSyncEntry::new(path));
                        }
                    }
                    other => {
                        if let Ok(entry) = serde_json::from_value::<KubeconfigSyncEntry>(other)
                            && !entry.file_path.trim().is_empty()
                            && !entries.iter().any(|e| e.file_path == entry.file_path)
                        {
                            entries.push(entry);
                        }
                    }
                }
            }
            Ok(entries)
        }
        Some(serde_json::Value::Object(map)) => {
            let mut entries = Vec::with_capacity(map.len());
            for (path, _) in map {
                if !path.trim().is_empty() {
                    entries.push(KubeconfigSyncEntry::new(path));
                }
            }
            Ok(entries)
        }
        Some(_) => Ok(default_sync_kubeconfig_entries()),
    }
}

/// Complete set of all 19 upstream OpenLens `UserPreferences` fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserPreferences {
    /// 1. Global HTTPS proxy URL (`httpsProxy`).
    #[serde(
        rename = "httpsProxy",
        alias = "https_proxy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub https_proxy: Option<String>,
    /// 2. Custom shell binary override (`shell`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// 3. Application UI color theme preference (`colorTheme`).
    #[serde(
        rename = "colorTheme",
        alias = "color_theme",
        default,
        deserialize_with = "deserialize_tolerant_theme_pref"
    )]
    pub color_theme: ThemePreference,
    /// 4. Integrated terminal color theme preference (`terminalTheme`).
    #[serde(
        rename = "terminalTheme",
        alias = "terminal_theme",
        default,
        deserialize_with = "deserialize_tolerant_terminal_theme_pref"
    )]
    pub terminal_theme: TerminalThemePreference,
    /// 5. Display timezone identifier (`localeTimezone`, defaults to `"UTC"`).
    #[serde(
        rename = "localeTimezone",
        alias = "locale_timezone",
        default = "default_locale_timezone",
        deserialize_with = "deserialize_locale_timezone"
    )]
    pub locale_timezone: String,
    /// 6. Allow untrusted TLS certificate authorities (`allowUntrustedCAs`).
    #[serde(
        rename = "allowUntrustedCAs",
        alias = "allowUntrustedCas",
        alias = "allow_untrusted_cas",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub allow_untrusted_cas: bool,
    /// 7. Allow anonymized error reporting (`allowErrorReporting`, defaults to `true`).
    #[serde(
        rename = "allowErrorReporting",
        alias = "allow_error_reporting",
        default = "default_true",
        deserialize_with = "deserialize_null_true"
    )]
    pub allow_error_reporting: bool,
    /// 8. Mirror for downloading `kubectl` binaries (`downloadMirror`).
    #[serde(rename = "downloadMirror", alias = "download_mirror", default)]
    pub download_mirror: KubectlDownloadMirror,
    /// 9. Automatically download version-matched `kubectl` binaries (`downloadKubectlBinaries`, defaults to `true`).
    #[serde(
        rename = "downloadKubectlBinaries",
        alias = "download_kubectl_binaries",
        default = "default_true",
        deserialize_with = "deserialize_null_true"
    )]
    pub download_kubectl_binaries: bool,
    /// 10. Custom directory for downloaded `kubectl` binaries (`downloadBinariesPath`).
    #[serde(
        rename = "downloadBinariesPath",
        alias = "download_binaries_path",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub download_binaries_path: Option<String>,
    /// 11. Explicit path to a pre-installed `kubectl` binary (`kubectlBinariesPath`).
    #[serde(
        rename = "kubectlBinariesPath",
        alias = "kubectl_binaries_path",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub kubectl_binaries_path: Option<String>,
    /// 12. Launch application automatically at OS login (`openAtLogin`).
    #[serde(
        rename = "openAtLogin",
        alias = "open_at_login",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub open_at_login: bool,
    /// 13. Copy terminal text to clipboard automatically upon selection (`terminalCopyOnSelect`).
    #[serde(
        rename = "terminalCopyOnSelect",
        alias = "terminal_copy_on_select",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub terminal_copy_on_select: bool,
    /// 14. Hidden columns per virtualized resource table (`hiddenTableColumns`).
    #[serde(
        rename = "hiddenTableColumns",
        alias = "hidden_table_columns",
        default,
        deserialize_with = "deserialize_hidden_table_columns"
    )]
    pub hidden_table_columns: BTreeMap<String, Vec<String>>,
    /// 15. Files and directories watched by kubeconfig sync (`syncKubeconfigEntries`).
    #[serde(
        rename = "syncKubeconfigEntries",
        alias = "sync_kubeconfig_entries",
        default = "default_sync_kubeconfig_entries",
        deserialize_with = "deserialize_sync_kubeconfig_entries"
    )]
    pub sync_kubeconfig_entries: Vec<KubeconfigSyncEntry>,
    /// 16. YAML editor preferences (`editorConfiguration`).
    #[serde(
        rename = "editorConfiguration",
        alias = "editor_configuration",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub editor_configuration: EditorConfiguration,
    /// 17. Integrated terminal preferences (`terminalConfig`).
    #[serde(
        rename = "terminalConfig",
        alias = "terminal_config",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub terminal_config: TerminalConfiguration,
    /// 18. Extension registry URL settings (`extensionRegistryUrl`).
    #[serde(
        rename = "extensionRegistryUrl",
        alias = "extension_registry_url",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub extension_registry_url: ExtensionRegistryUrl,
    /// 19. Application update release channel (`updateChannel`).
    #[serde(rename = "updateChannel", alias = "update_channel", default)]
    pub update_channel: UpdateChannel,
    /// Forward-compatible container preserving unrecognized preference keys across round-trips.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            https_proxy: None,
            shell: None,
            color_theme: ThemePreference::Dark,
            terminal_theme: TerminalThemePreference::MatchLens,
            locale_timezone: default_locale_timezone(),
            allow_untrusted_cas: false,
            allow_error_reporting: true,
            download_mirror: KubectlDownloadMirror::Default,
            download_kubectl_binaries: true,
            download_binaries_path: None,
            kubectl_binaries_path: None,
            open_at_login: false,
            terminal_copy_on_select: false,
            hidden_table_columns: BTreeMap::new(),
            sync_kubeconfig_entries: default_sync_kubeconfig_entries(),
            editor_configuration: EditorConfiguration::default(),
            terminal_config: TerminalConfiguration::default(),
            extension_registry_url: ExtensionRegistryUrl::default(),
            update_channel: UpdateChannel::Stable,
            extra: BTreeMap::new(),
        }
    }
}

impl UserPreferences {
    /// Normalizes nested configuration bounds (editor/terminal font sizes, tab size, timezone).
    pub fn normalize(&mut self) {
        if self.locale_timezone.trim().is_empty() {
            self.locale_timezone = default_locale_timezone();
        }
        self.editor_configuration.normalize();
        self.terminal_config.normalize();
    }

    /// Adds a kubeconfig sync path if not already present.
    pub fn add_sync_kubeconfig_entry(&mut self, path: impl Into<String>) {
        let path = path.into();
        if !path.trim().is_empty() && !self.has_sync_kubeconfig_entry(&path) {
            self.sync_kubeconfig_entries
                .push(KubeconfigSyncEntry::new(path));
        }
    }

    /// Removes a kubeconfig sync path, returning `true` if it was present.
    pub fn remove_sync_kubeconfig_entry(&mut self, path: &str) -> bool {
        let before = self.sync_kubeconfig_entries.len();
        self.sync_kubeconfig_entries
            .retain(|entry| entry.file_path != path);
        self.sync_kubeconfig_entries.len() != before
    }

    /// Returns `true` if `path` is configured in `sync_kubeconfig_entries`.
    pub fn has_sync_kubeconfig_entry(&self, path: &str) -> bool {
        self.sync_kubeconfig_entries
            .iter()
            .any(|entry| entry.file_path == path)
    }
}

/// Top-level payload persisted in `lens-user-store.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct UserStoreState {
    /// Global user preferences across all 6 Preferences tabs.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub preferences: UserPreferences,
}

/// Alias for [`UserStoreState`].
pub type UserStoreData = UserStoreState;

// ---------------------------------------------------------------------------
// Tier 1 Stores 3, 4, 5, 6
// ---------------------------------------------------------------------------

/// Top-level payload persisted in `lens-cluster-store.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ClusterStoreState {
    /// Known cluster models keyed by deterministic MD5 [`crate::catalog::ClusterId`].
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub clusters: Vec<ClusterModel>,
}

/// Alias for [`ClusterStoreState`].
pub type ClusterStoreData = ClusterStoreState;

fn deserialize_weblinks<'de, D>(deserializer: D) -> Result<Vec<WebLinkModel>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<WebLinkModel>>::deserialize(deserializer)?.unwrap_or_else(default_weblinks))
}

/// Top-level payload persisted in `lens-weblink-store.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLinkStoreState {
    /// Persisted Web Links (defaults to the 6 pre-seeded upstream links on fresh install).
    #[serde(
        default = "default_weblinks",
        deserialize_with = "deserialize_weblinks"
    )]
    pub weblinks: Vec<WebLinkModel>,
}

impl Default for WebLinkStoreState {
    fn default() -> Self {
        Self {
            weblinks: default_weblinks(),
        }
    }
}

/// Alias for [`WebLinkStoreState`].
pub type WebLinkStoreData = WebLinkStoreState;

/// Persisted enablement and installation metadata for a single extension in `lens-extensions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedExtensionState {
    /// Whether the extension is enabled by the user.
    pub enabled: bool,
    /// Manifest package name (e.g. `"@publisher/ext-name"`).
    pub name: String,
    /// Optional installed manifest version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional relative directory name under `<config_dir>/extensions`.
    #[serde(
        rename = "installDir",
        alias = "install_dir",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub install_dir: Option<String>,
}

/// Accepts BOTH upstream OpenLens v6.5.0 tuple-arrays `[[id, state], ...]` AND object-maps `{ id: state }`.
fn deserialize_extensions_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, PersistedExtensionState>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    let mut map = BTreeMap::new();
    match raw {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(entries)) => {
            for entry in entries {
                if let Ok((id, state)) =
                    serde_json::from_value::<(String, PersistedExtensionState)>(entry)
                {
                    map.insert(id, state);
                }
            }
        }
        Some(serde_json::Value::Object(obj)) => {
            for (id, value) in obj {
                if let Ok(state) = serde_json::from_value::<PersistedExtensionState>(value) {
                    map.insert(id, state);
                }
            }
        }
        Some(_) => {}
    }
    Ok(map)
}

/// Top-level payload persisted in `lens-extensions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExtensionsStoreState {
    /// Map of extension ID -> persisted enablement/install metadata.
    #[serde(default, deserialize_with = "deserialize_extensions_map")]
    pub extensions: BTreeMap<String, PersistedExtensionState>,
}

/// Alias for [`ExtensionsStoreState`].
pub type ExtensionsStoreData = ExtensionsStoreState;

fn default_window_width() -> u32 {
    WINDOW_DEFAULT_WIDTH as u32
}

fn deserialize_window_width<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_window_width))
}

fn default_window_height() -> u32 {
    WINDOW_DEFAULT_HEIGHT as u32
}

fn deserialize_window_height<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or_else(default_window_height))
}

/// Top-level application window bounds persisted in `window-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowState {
    /// Window width in logical pixels (defaults to `1440`, clamped `>= 700` on load).
    #[serde(
        default = "default_window_width",
        deserialize_with = "deserialize_window_width"
    )]
    pub width: u32,
    /// Window height in logical pixels (defaults to `900`, clamped `>= 500` on load).
    #[serde(
        default = "default_window_height",
        deserialize_with = "deserialize_window_height"
    )]
    pub height: u32,
    /// Optional window horizontal screen position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    /// Optional window vertical screen position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    /// Whether the window is maximized.
    #[serde(
        default,
        alias = "isMaximized",
        deserialize_with = "deserialize_null_default"
    )]
    pub maximized: bool,
    /// Whether the window is in OS full-screen mode.
    #[serde(
        rename = "fullScreen",
        alias = "isFullScreen",
        alias = "full_screen",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub full_screen: bool,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            width: default_window_width(),
            height: default_window_height(),
            x: None,
            y: None,
            maximized: false,
            full_screen: false,
        }
    }
}

impl WindowState {
    /// Enforces minimum window bounds (`>= 700x500`) matching upstream OpenLens.
    pub fn normalize(&mut self) {
        self.width = self.width.max(WINDOW_MIN_WIDTH as u32);
        self.height = self.height.max(WINDOW_MIN_HEIGHT as u32);
    }
}

// ---------------------------------------------------------------------------
// Tier 2 Per-Scope Local Storage (All 14 Keys)
// ---------------------------------------------------------------------------

fn default_sidebar_width() -> f32 {
    SIDEBAR_DEFAULT
}

fn default_drawer_width() -> f32 {
    DRAWER_DEFAULT
}

fn default_dock_height() -> f32 {
    DOCK_DEFAULT
}

fn default_http_protocol() -> String {
    "http".to_string()
}

fn deserialize_http_protocol<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_http_protocol))
}

fn default_catalog_previous_active_tab() -> Option<String> {
    Some(CATALOG_BROWSE_TAB.to_string())
}

fn deserialize_f32_or_default<'de, D>(deserializer: D, default: f32) -> Result<f32, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<f32>::deserialize(deserializer)?;
    Ok(raw.filter(|v| v.is_finite()).unwrap_or(default))
}

fn deserialize_sidebar_width<'de, D>(deserializer: D) -> Result<f32, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_f32_or_default(deserializer, SIDEBAR_DEFAULT)
}

fn deserialize_drawer_width<'de, D>(deserializer: D) -> Result<f32, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_f32_or_default(deserializer, DRAWER_DEFAULT)
}

fn deserialize_dock_height<'de, D>(deserializer: D) -> Result<f32, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_f32_or_default(deserializer, DOCK_DEFAULT)
}

/// Key 1 (`"sidebar"`): Cluster sidebar width & expanded group states.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SidebarStorageState {
    /// Sidebar width in pixels (default `200.0`, clamped `150.0..=400.0`).
    #[serde(
        default = "default_sidebar_width",
        deserialize_with = "deserialize_sidebar_width"
    )]
    pub width: f32,
    /// Map of sidebar group ID -> expanded boolean.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub expanded: BTreeMap<String, bool>,
}

impl Default for SidebarStorageState {
    fn default() -> Self {
        Self {
            width: SIDEBAR_DEFAULT,
            expanded: BTreeMap::new(),
        }
    }
}

impl SidebarStorageState {
    /// Clamps `width` into `150.0..=400.0`, replacing NaN/Inf with `200.0`.
    pub fn normalize(&mut self) {
        if !self.width.is_finite() {
            self.width = SIDEBAR_DEFAULT;
        } else {
            self.width = self.width.clamp(SIDEBAR_MIN, SIDEBAR_MAX);
        }
    }
}

/// Key 2 (`"drawer"`): Slide-over details drawer width.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrawerStorageState {
    /// Drawer width in pixels (default `725.0`, minimum `300.0`).
    #[serde(
        default = "default_drawer_width",
        deserialize_with = "deserialize_drawer_width"
    )]
    pub width: f32,
}

impl Default for DrawerStorageState {
    fn default() -> Self {
        Self {
            width: DRAWER_DEFAULT,
        }
    }
}

impl DrawerStorageState {
    /// Clamps `width` to `>= 300.0`, replacing NaN/Inf with `725.0`.
    pub fn normalize(&mut self) {
        if !self.width.is_finite() {
            self.width = DRAWER_DEFAULT;
        } else {
            self.width = self.width.max(DRAWER_MIN);
        }
    }
}

/// All 6 bottom dock tab kinds matching upstream `TabKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DockTabKind {
    /// Integrated cluster/pod/node PTY terminal (`"terminal"`).
    #[default]
    Terminal,
    /// Create Kubernetes resource YAML editor (`"create-resource"`).
    CreateResource,
    /// Edit existing Kubernetes resource YAML (`"edit-resource"`).
    EditResource,
    /// Install Helm chart values editor (`"install-chart"`).
    InstallChart,
    /// Upgrade Helm release values editor (`"upgrade-chart"`).
    UpgradeChart,
    /// Streaming Pod/Workload container logs viewer (`"pod-logs"`).
    PodLogs,
}

/// Persisted descriptor for a single tab in the bottom dock (`dock.tabs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockTabRecord {
    /// Unique tab identifier.
    pub id: String,
    /// Kind of dock tab.
    pub kind: DockTabKind,
    /// Visible tab title.
    pub title: String,
    /// Whether the tab is pinned (cannot be accidentally dismissed).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub pinned: bool,
}

impl DockTabRecord {
    /// Constructs the default initial Terminal tab (`id: "terminal"`, `title: "Terminal"`).
    pub fn default_terminal() -> Self {
        Self {
            id: "terminal".to_string(),
            kind: DockTabKind::Terminal,
            title: "Terminal".to_string(),
            pinned: false,
        }
    }
}

fn default_dock_tabs() -> Vec<DockTabRecord> {
    vec![DockTabRecord::default_terminal()]
}

fn deserialize_dock_tabs<'de, D>(deserializer: D) -> Result<Vec<DockTabRecord>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<DockTabRecord>>::deserialize(deserializer)?.unwrap_or_else(default_dock_tabs))
}

fn default_dock_selected_tab_id() -> Option<String> {
    Some("terminal".to_string())
}

/// Key 3 (`"dock"`): Bottom dock height, tabs, selection, and open state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockStorageState {
    /// Dock height in pixels (default `300.0`, minimum `100.0`).
    #[serde(
        default = "default_dock_height",
        deserialize_with = "deserialize_dock_height"
    )]
    pub height: f32,
    /// Open dock tabs (defaults to a single Terminal tab).
    #[serde(
        default = "default_dock_tabs",
        deserialize_with = "deserialize_dock_tabs"
    )]
    pub tabs: Vec<DockTabRecord>,
    /// Currently selected dock tab ID (defaults to `Some("terminal")`).
    #[serde(
        rename = "selectedTabId",
        alias = "selected_tab_id",
        default = "default_dock_selected_tab_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub selected_tab_id: Option<String>,
    /// Whether the dock drawer is currently expanded (`false` by default).
    #[serde(
        rename = "isOpen",
        alias = "is_open",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub is_open: bool,
}

impl Default for DockStorageState {
    fn default() -> Self {
        Self {
            height: DOCK_DEFAULT,
            tabs: default_dock_tabs(),
            selected_tab_id: default_dock_selected_tab_id(),
            is_open: false,
        }
    }
}

impl DockStorageState {
    /// Clamps `height` to `>= 100.0`, replacing NaN/Inf with `300.0`.
    pub fn normalize(&mut self) {
        if !self.height.is_finite() {
            self.height = DOCK_DEFAULT;
        } else {
            self.height = self.height.max(DOCK_MIN);
        }
    }
}

/// Column sort direction (`"asc"` or `"desc"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    /// Ascending sort order (`"asc"`).
    #[default]
    Asc,
    /// Descending sort order (`"desc"`).
    Desc,
}

/// Sort state for a single virtualized table.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TableSortParams {
    /// Active sort column ID.
    #[serde(
        rename = "sortBy",
        alias = "sort_by",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sort_by: Option<String>,
    /// Active sort order (`asc` or `desc`).
    #[serde(
        rename = "orderBy",
        alias = "order_by",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub order_by: Option<SortOrder>,
}

/// Key 4 (`"table_settings"`): Persisted sort state per resource table ID.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TableSettingsStorage {
    /// Map of `tableId` -> sort parameters.
    #[serde(
        rename = "sortParams",
        alias = "sort_params",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub sort_params: BTreeMap<String, TableSortParams>,
}

/// Key 6 (`"item_list_layout"`): Filter bar visibility preference for resource list tables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ItemListLayoutStorage {
    /// Whether active filter pills are shown (`false` by default).
    #[serde(
        rename = "showFilters",
        alias = "show_filters",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub show_filters: bool,
}

/// Cluster Overview metric type toggle (`"cpu"` | `"memory"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverviewMetricType {
    /// CPU utilization charts (`"cpu"`).
    #[default]
    Cpu,
    /// Memory utilization charts (`"memory"`).
    Memory,
}

/// Cluster Overview node role toggle (`"worker"` | `"master"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverviewNodeRole {
    /// Worker nodes (`"worker"`).
    #[default]
    Worker,
    /// Control-plane / master nodes (`"master"`).
    Master,
}

/// Key 7 (`"cluster_overview"`): Selected metric type and node role on Cluster Overview.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterOverviewStorage {
    /// Selected chart metric (`cpu` or `memory`).
    #[serde(
        rename = "metricType",
        alias = "metric_type",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub metric_type: OverviewMetricType,
    /// Selected node role (`worker` or `master`).
    #[serde(
        rename = "metricNodeRole",
        alias = "metric_node_role",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub metric_node_role: OverviewNodeRole,
}

/// Lifecycle state of a persisted port-forward rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PortForwardStatus {
    /// Port-forward is active and auto-restarted on cluster load.
    #[default]
    #[serde(alias = "active")]
    Active,
    /// Port-forward is paused/disabled.
    #[serde(alias = "disabled")]
    Disabled,
}

/// Key 8 (`"port_forwards"`): Single persisted Pod/Service port-forward rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedPortForward {
    /// Resource kind (`"pod"` or `"service"`).
    pub kind: String,
    /// Resource namespace.
    pub namespace: String,
    /// Resource name.
    pub name: String,
    /// Target remote container/service port.
    pub port: u16,
    /// Bound local port (`0` for ephemeral assignment).
    #[serde(rename = "forwardPort", alias = "forward_port")]
    pub forward_port: u16,
    /// Scheme opened in browser (`"http"` or `"https"`, defaults to `"http"`).
    #[serde(
        default = "default_http_protocol",
        deserialize_with = "deserialize_http_protocol"
    )]
    pub protocol: String,
    /// Active or Disabled status (defaults to [`PortForwardStatus::Active`]).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status: PortForwardStatus,
}

/// Key 11 (`"edit_resource_store"`): Persisted state for an Edit Resource dock tab.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EditResourceTabData {
    /// Self-link or canonical resource path being edited.
    pub resource: String,
    /// Current unsaved YAML draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<String>,
    /// Original YAML baseline captured when the tab opened.
    #[serde(
        rename = "firstDraft",
        alias = "first_draft",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub first_draft: Option<String>,
}

/// Key 12 (`"install_charts"`): Persisted state for an Install Chart dock tab.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InstallChartTabData {
    /// Chart name.
    pub name: String,
    /// Helm repository name.
    pub repo: String,
    /// Selected chart version.
    pub version: String,
    /// User-edited `values.yaml` content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<String>,
    /// Target release name.
    #[serde(
        rename = "releaseName",
        alias = "release_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub release_name: Option<String>,
    /// Chart description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Target Kubernetes namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Whether the latest chart version was selected.
    #[serde(
        rename = "lastVersion",
        alias = "last_version",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_version: Option<bool>,
}

/// Owner reference for workload-level Pod Logs tabs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PodLogOwnerRef {
    /// Workload UID.
    pub uid: String,
    /// Workload name.
    pub name: String,
    /// Workload kind (e.g. `"Deployment"`, `"StatefulSet"`).
    pub kind: String,
}

/// Key 13 (`"pod_logs"`): Persisted state for a Pod Logs dock tab.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PodLogsTabData {
    /// Optional owning workload reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PodLogOwnerRef>,
    /// Selected Pod UID or name.
    #[serde(
        rename = "selectedPodId",
        alias = "selected_pod_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub selected_pod_id: String,
    /// Target namespace.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub namespace: String,
    /// Selected container name.
    #[serde(
        rename = "selectedContainer",
        alias = "selected_container",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub selected_container: String,
    /// Show log timestamps toggle.
    #[serde(
        rename = "showTimestamps",
        alias = "show_timestamps",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub show_timestamps: bool,
    /// Show previous terminated container logs toggle.
    #[serde(
        rename = "showPrevious",
        alias = "show_previous",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub show_previous: bool,
}

/// Key 14 (`"chart_releases"`): Persisted state for an Upgrade Chart dock tab.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpgradeChartTabData {
    /// Helm release name.
    #[serde(
        rename = "releaseName",
        alias = "release_name",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub release_name: String,
    /// Helm release namespace.
    #[serde(
        rename = "releaseNamespace",
        alias = "release_namespace",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub release_namespace: String,
    /// Optional chart name.
    #[serde(
        rename = "chartName",
        alias = "chart_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub chart_name: Option<String>,
    /// Optional target chart version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional user-edited upgrade values YAML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<String>,
}

/// Complete Tier 2 local storage document (`<config_dir>/lens-local-storage/<scope>.json`)
/// covering all 14 OpenLens UI & dock state keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalStorageData {
    /// 1. Cluster sidebar width & expanded categories (`"sidebar"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub sidebar: SidebarStorageState,
    /// 2. Details drawer width (`"drawer"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub drawer: DrawerStorageState,
    /// 3. Bottom dock geometry, tabs, and open state (`"dock"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub dock: DockStorageState,
    /// 4. Per-table sort columns and directions (`"table_settings"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub table_settings: TableSettingsStorage,
    /// 5. Active namespace filter list (`"selected_namespaces"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub selected_namespaces: Vec<String>,
    /// 6. Resource list layout options (`"item_list_layout"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub item_list_layout: ItemListLayoutStorage,
    /// 7. Cluster overview chart toggles (`"cluster_overview"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cluster_overview: ClusterOverviewStorage,
    /// 8. Persisted port-forward rules (`"port_forwards"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub port_forwards: Vec<PersistedPortForward>,
    /// 9. Last active Catalog tab (`"catalog-previous-active-tab"`, defaults to `Some("browse")`).
    #[serde(
        rename = "catalog-previous-active-tab",
        alias = "catalog_previous_active_tab",
        default = "default_catalog_previous_active_tab"
    )]
    pub catalog_previous_active_tab: Option<String>,
    /// 10. Create Resource dock tab YAML drafts (`"create_resource"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub create_resource: BTreeMap<String, String>,
    /// 11. Edit Resource dock tab states (`"edit_resource_store"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub edit_resource_store: BTreeMap<String, EditResourceTabData>,
    /// 12. Install Chart dock tab states (`"install_charts"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub install_charts: BTreeMap<String, InstallChartTabData>,
    /// 13. Pod Logs dock tab states (`"pod_logs"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub pod_logs: BTreeMap<String, PodLogsTabData>,
    /// 14. Upgrade Chart dock tab states (`"chart_releases"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub chart_releases: BTreeMap<String, UpgradeChartTabData>,
    /// Forward-compatible container preserving unrecognized keys across round-trips.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for LocalStorageData {
    fn default() -> Self {
        Self {
            sidebar: SidebarStorageState::default(),
            drawer: DrawerStorageState::default(),
            dock: DockStorageState::default(),
            table_settings: TableSettingsStorage::default(),
            selected_namespaces: Vec::new(),
            item_list_layout: ItemListLayoutStorage::default(),
            cluster_overview: ClusterOverviewStorage::default(),
            port_forwards: Vec::new(),
            catalog_previous_active_tab: default_catalog_previous_active_tab(),
            create_resource: BTreeMap::new(),
            edit_resource_store: BTreeMap::new(),
            install_charts: BTreeMap::new(),
            pod_logs: BTreeMap::new(),
            chart_releases: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl LocalStorageData {
    /// Normalizes all panel geometry bounds (clamping sidebar `150..=400`, drawer `>= 300`,
    /// dock `>= 100`, and rejecting `NaN`/`Inf` back to defaults).
    pub fn normalize(&mut self) {
        self.sidebar.normalize();
        self.drawer.normalize();
        self.dock.normalize();
    }
}

// ---------------------------------------------------------------------------
// Atomic File Writer & PersistenceManager
// ---------------------------------------------------------------------------

struct TempFileGuard {
    path: PathBuf,
    disarmed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), PersistenceError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(parent).map_err(|source| PersistenceError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let mut payload = serde_json::to_vec_pretty(value).map_err(|source| PersistenceError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    payload.push(b'\n');

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("store");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|source| PersistenceError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    file.write_all(&payload)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .map_err(|source| PersistenceError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    drop(file);

    fs::rename(&tmp_path, path).map_err(|source| PersistenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    guard.disarm();

    #[cfg(unix)]
    if let Ok(dir_handle) = fs::File::open(parent) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

/// Manages Tier 1 global JSON stores and Tier 2 per-scope local storage files under a config root.
#[derive(Debug, Clone)]
pub struct PersistenceManager {
    config_dir: PathBuf,
}

impl fmt::Display for PersistenceManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PersistenceManager({})", self.config_dir.display())
    }
}

impl PersistenceManager {
    /// Creates a [`PersistenceManager`] rooted at `config_dir` without creating directories yet.
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
        }
    }

    /// Creates a [`PersistenceManager`] and ensures the root config and Tier 2 directories exist.
    pub fn open(config_dir: impl Into<PathBuf>) -> Result<Self, PersistenceError> {
        let manager = Self::new(config_dir);
        manager.ensure_directories()?;
        Ok(manager)
    }

    /// Ensures the configuration root and standard subdirectories exist on disk.
    pub fn ensure_directories(&self) -> Result<(), PersistenceError> {
        for dir in [
            self.config_dir.clone(),
            self.local_storage_dir(),
            self.kubeconfigs_dir(),
            self.extensions_dir(),
            self.templates_dir(),
        ] {
            fs::create_dir_all(&dir).map_err(|source| PersistenceError::Io { path: dir, source })?;
        }
        Ok(())
    }

    /// Returns the root configuration directory (`<config_dir>`).
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns `<config_dir>/lens-local-storage`.
    pub fn local_storage_dir(&self) -> PathBuf {
        self.config_dir.join(LOCAL_STORAGE_DIR_NAME)
    }

    /// Returns `<config_dir>/kubeconfigs`.
    pub fn kubeconfigs_dir(&self) -> PathBuf {
        self.config_dir.join(KUBECONFIGS_DIR_NAME)
    }

    /// Returns `<config_dir>/extensions`.
    pub fn extensions_dir(&self) -> PathBuf {
        self.config_dir.join(EXTENSIONS_DIR_NAME)
    }

    /// Returns `<config_dir>/templates`.
    pub fn templates_dir(&self) -> PathBuf {
        self.config_dir.join(TEMPLATES_DIR_NAME)
    }

    /// Returns the path of a Tier 1 global store file inside `<config_dir>`.
    pub fn tier1_path(&self, filename: &str) -> PathBuf {
        self.config_dir.join(filename)
    }

    /// Returns the sanitized Tier 2 local storage path `<config_dir>/lens-local-storage/<scope>.json`.
    pub fn local_storage_path(&self, scope: &str) -> Result<PathBuf, PersistenceError> {
        let safe_scope = validate_scope(scope)?;
        Ok(self.local_storage_dir().join(format!("{safe_scope}.json")))
    }

    /// Strictly reads and parses a JSON file, returning an error if missing, unreadable, or invalid.
    pub fn load_json_strict<T: DeserializeOwned>(&self, path: &Path) -> Result<T, PersistenceError> {
        let bytes = fs::read(path).map_err(|source| PersistenceError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_slice(&bytes).map_err(|source| PersistenceError::Json {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Reads and parses a versioned Tier 1 JSON file, falling back to `T::default()` if the file
    /// is missing, empty, unreadable, or corrupt.
    fn load_tier1_or_default<T: DeserializeOwned + Default>(&self, filename: &str) -> T {
        let path = self.tier1_path(filename);
        let Ok(bytes) = fs::read(&path) else {
            return T::default();
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return T::default();
        }
        match serde_json::from_slice::<VersionedEnvelope<T>>(&bytes) {
            Ok(envelope) => envelope.data,
            Err(_) => T::default(),
        }
    }

    /// Atomically writes a versioned Tier 1 JSON store file.
    fn save_tier1<T: Serialize>(&self, filename: &str, data: &T) -> Result<(), PersistenceError> {
        let path = self.tier1_path(filename);
        let envelope = VersionedEnvelope::new(data);
        write_json_atomic(&path, &envelope)
    }

    /// Loads `lens-user-store.json` (Tier 1 #1), normalizing bounds and falling back to defaults.
    pub fn load_user_store(&self) -> UserStoreState {
        let mut store: UserStoreState = self.load_tier1_or_default(USER_STORE_FILE);
        store.preferences.normalize();
        store
    }

    /// Atomically saves `lens-user-store.json` (Tier 1 #1).
    pub fn save_user_store(&self, store: &UserStoreState) -> Result<(), PersistenceError> {
        self.save_tier1(USER_STORE_FILE, store)
    }

    /// Loads `lens-hotbar-store.json` (Tier 1 #2), normalizing 12 slots and active hotbar invariants.
    pub fn load_hotbar_store(&self) -> HotbarStore {
        let mut store: HotbarStore = self.load_tier1_or_default(HOTBAR_STORE_FILE);
        store.normalize();
        store
    }

    /// Atomically saves `lens-hotbar-store.json` (Tier 1 #2).
    pub fn save_hotbar_store(&self, store: &HotbarStore) -> Result<(), PersistenceError> {
        self.save_tier1(HOTBAR_STORE_FILE, store)
    }

    /// Loads `lens-cluster-store.json` (Tier 1 #3), falling back to an empty list on error.
    pub fn load_cluster_store(&self) -> ClusterStoreState {
        self.load_tier1_or_default(CLUSTER_STORE_FILE)
    }

    /// Atomically saves `lens-cluster-store.json` (Tier 1 #3).
    pub fn save_cluster_store(&self, store: &ClusterStoreState) -> Result<(), PersistenceError> {
        self.save_tier1(CLUSTER_STORE_FILE, store)
    }

    /// Loads `lens-weblink-store.json` (Tier 1 #4), falling back to the 6 pre-seeded links if missing/corrupt.
    pub fn load_weblink_store(&self) -> WebLinkStoreState {
        self.load_tier1_or_default(WEBLINK_STORE_FILE)
    }

    /// Atomically saves `lens-weblink-store.json` (Tier 1 #4).
    pub fn save_weblink_store(&self, store: &WebLinkStoreState) -> Result<(), PersistenceError> {
        self.save_tier1(WEBLINK_STORE_FILE, store)
    }

    /// Loads `lens-extensions.json` (Tier 1 #5), supporting both tuple-array and object-map formats.
    pub fn load_extensions_store(&self) -> ExtensionsStoreState {
        self.load_tier1_or_default(EXTENSIONS_STORE_FILE)
    }

    /// Atomically saves `lens-extensions.json` (Tier 1 #5).
    pub fn save_extensions_store(
        &self,
        store: &ExtensionsStoreState,
    ) -> Result<(), PersistenceError> {
        self.save_tier1(EXTENSIONS_STORE_FILE, store)
    }

    /// Loads `window-state.json` (Tier 1 #6), clamping width `>= 700` and height `>= 500`.
    pub fn load_window_state(&self) -> WindowState {
        let mut state: WindowState = self.load_tier1_or_default(WINDOW_STATE_FILE);
        state.normalize();
        state
    }

    /// Atomically saves `window-state.json` (Tier 1 #6).
    pub fn save_window_state(&self, state: &WindowState) -> Result<(), PersistenceError> {
        self.save_tier1(WINDOW_STATE_FILE, state)
    }

    /// Loads Tier 2 local storage for `scope` (`"app"` or `<clusterId>`).
    ///
    /// Returns [`PersistenceError::InvalidScope`] for invalid/traversal scopes. Missing, empty,
    /// or corrupt JSON files gracefully fall back to [`LocalStorageData::default`].
    pub fn load_local_storage(&self, scope: &str) -> Result<LocalStorageData, PersistenceError> {
        let path = self.local_storage_path(scope)?;
        let Ok(bytes) = fs::read(&path) else {
            return Ok(LocalStorageData::default());
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(LocalStorageData::default());
        }
        let mut data = serde_json::from_slice::<LocalStorageData>(&bytes).unwrap_or_default();
        data.normalize();
        Ok(data)
    }

    /// Atomically saves Tier 2 local storage for `scope` (`"app"` or `<clusterId>`).
    pub fn save_local_storage(
        &self,
        scope: &str,
        data: &LocalStorageData,
    ) -> Result<(), PersistenceError> {
        let path = self.local_storage_path(scope)?;
        write_json_atomic(&path, data)
    }

    /// Deletes Tier 2 local storage for `scope`, returning `true` if a file was removed.
    pub fn delete_local_storage(&self, scope: &str) -> Result<bool, PersistenceError> {
        let path = self.local_storage_path(scope)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(PersistenceError::Io { path, source }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::thread;

    use super::*;
    use crate::catalog::{ClusterDistribution, ClusterId};
    use crate::hotbar::{HOTBAR_SLOTS, HotbarItem};

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "kh-core-persistence-{label}-{}",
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

    #[test]
    fn resolve_config_dir_precedence_blank_values_and_non_utf8_unix_paths() {
        let mut env_map: HashMap<&str, OsString> = HashMap::new();
        env_map.insert(CONFIG_DIR_ENV_VAR, OsString::from("/env/kh"));
        env_map.insert("XDG_CONFIG_HOME", OsString::from("/xdg/cfg"));
        env_map.insert("HOME", OsString::from("/home/tester"));

        let lookup = |k: &str| env_map.get(k).cloned();

        // 1. CLI flag wins over env & XDG
        let resolved =
            resolve_config_dir_with_env(Some(Path::new("/cli/kh")), lookup).expect("cli");
        assert_eq!(resolved, PathBuf::from("/cli/kh"));

        // 2. Blank CLI flag falls through to KUBE_HORIZON_CONFIG_DIR
        let resolved =
            resolve_config_dir_with_env(Some(Path::new("   ")), lookup).expect("env fallback");
        assert_eq!(resolved, PathBuf::from("/env/kh"));

        // 3. Blank KUBE_HORIZON_CONFIG_DIR falls through to XDG_CONFIG_HOME/kube-horizon
        env_map.insert(CONFIG_DIR_ENV_VAR, OsString::from("  "));
        let resolved =
            resolve_config_dir_with_env(None, |k| env_map.get(k).cloned()).expect("xdg");
        assert_eq!(resolved, PathBuf::from("/xdg/cfg/kube-horizon"));

        // 4. Relative XDG_CONFIG_HOME is ignored per XDG spec -> falls back to $HOME/.config/kube-horizon
        env_map.insert("XDG_CONFIG_HOME", OsString::from("relative/path"));
        let resolved =
            resolve_config_dir_with_env(None, |k| env_map.get(k).cloned()).expect("home");
        assert_eq!(resolved, PathBuf::from("/home/tester/.config/kube-horizon"));

        // 5. Missing everything returns ConfigDirUnavailable
        let err = resolve_config_dir_with_env(None, |_| None).expect_err("unavailable");
        assert!(matches!(err, PersistenceError::ConfigDirUnavailable));

        // 6. Non-UTF-8 Unix OsString paths are preserved without unsafe
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw_bytes = b"/tmp/kh-\xff-cfg".to_vec();
            let non_utf8 = OsString::from_vec(raw_bytes.clone());
            let non_utf8_path = PathBuf::from(&non_utf8);

            let from_cli = resolve_config_dir_with_env(Some(&non_utf8_path), |_| None)
                .expect("non-utf8 cli");
            assert_eq!(from_cli, non_utf8_path);

            let from_env = resolve_config_dir_with_env(None, |k| {
                (k == CONFIG_DIR_ENV_VAR).then(|| non_utf8.clone())
            })
            .expect("non-utf8 env");
            assert_eq!(from_env, non_utf8_path);
        }
    }

    #[test]
    fn all_six_tier1_stores_atomic_round_trip() {
        let dir = TestTempDir::new("tier1-roundtrip");
        let pm = PersistenceManager::open(dir.path()).expect("open persistence");

        // 1. UserStore (all 19 preferences populated)
        let mut user_store = UserStoreState::default();
        user_store.preferences.https_proxy = Some("http://proxy.internal:8080".to_string());
        user_store.preferences.shell = Some("/bin/zsh".to_string());
        user_store.preferences.color_theme = ThemePreference::Light;
        user_store.preferences.terminal_theme = TerminalThemePreference::Dark;
        user_store.preferences.locale_timezone = "America/Los_Angeles".to_string();
        user_store.preferences.allow_untrusted_cas = true;
        user_store.preferences.allow_error_reporting = false;
        user_store.preferences.download_mirror = KubectlDownloadMirror::China;
        user_store.preferences.download_kubectl_binaries = false;
        user_store.preferences.download_binaries_path = Some("/opt/bin".to_string());
        user_store.preferences.kubectl_binaries_path = Some("/usr/local/bin/kubectl".to_string());
        user_store.preferences.open_at_login = true;
        user_store.preferences.terminal_copy_on_select = true;
        user_store
            .preferences
            .hidden_table_columns
            .insert("pods".to_string(), vec!["qos".to_string(), "node".to_string()]);
        user_store.preferences.sync_kubeconfig_entries =
            vec![KubeconfigSyncEntry::new("/custom/kube")];
        user_store.preferences.editor_configuration = EditorConfiguration {
            minimap: EditorMinimapConfig {
                enabled: false,
                side: MinimapSide::Left,
            },
            line_numbers: EditorLineNumbers::Relative,
            tab_size: 4,
            font_size: 14,
            font_family: "JetBrains Mono".to_string(),
        };
        user_store.preferences.terminal_config = TerminalConfiguration {
            font_size: 16,
            font_family: "Source Code Pro".to_string(),
        };
        user_store.preferences.extension_registry_url = ExtensionRegistryUrl {
            location: ExtensionRegistryLocation::Custom,
            custom_url: Some("https://npm.corp.example".to_string()),
        };
        user_store.preferences.update_channel = UpdateChannel::Beta;

        pm.save_user_store(&user_store).expect("save user store");
        let loaded_user = pm.load_user_store();
        assert_eq!(loaded_user, user_store);

        // Verify __internal__ envelope written on disk
        let raw_user: serde_json::Value = pm
            .load_json_strict(&pm.tier1_path(USER_STORE_FILE))
            .expect("strict read");
        assert_eq!(
            raw_user["__internal__"]["migrations"]["version"],
            PERSISTENCE_MIGRATIONS_VERSION
        );
        assert_eq!(
            raw_user["__internal__"]["schemaVersion"],
            PERSISTENCE_SCHEMA_VERSION
        );

        // 2. HotbarStore
        let mut hotbars = HotbarStore::new();
        hotbars.add_hotbar("Work", true).expect("add hotbar");
        hotbars
            .add_item(HotbarItem::new("c1", "Cluster 1", Some("local".into())), None)
            .expect("pin item");
        pm.save_hotbar_store(&hotbars).expect("save hotbar");
        let loaded_hotbars = pm.load_hotbar_store();
        assert_eq!(loaded_hotbars, hotbars);
        assert!(loaded_hotbars
            .hotbars
            .iter()
            .all(|h| h.items.len() == HOTBAR_SLOTS));

        // 3. ClusterStore
        let mut cluster = ClusterModel::new("/home/dev/.kube/config", "staging");
        cluster.metadata.distribution = ClusterDistribution::K3s;
        cluster.preferences.terminal_cwd = Some("/src".to_string());
        let clusters = ClusterStoreState {
            clusters: vec![cluster],
        };
        pm.save_cluster_store(&clusters).expect("save clusters");
        assert_eq!(pm.load_cluster_store(), clusters);

        // 4. WebLinkStore (explicit empty list round-trips as empty, NOT overwritten by defaults!)
        let empty_links = WebLinkStoreState {
            weblinks: Vec::new(),
        };
        pm.save_weblink_store(&empty_links).expect("save weblinks");
        assert!(pm.load_weblink_store().weblinks.is_empty());

        let populated_links = WebLinkStoreState {
            weblinks: vec![WebLinkModel::with_id("custom-1", "Portal", "https://portal.local")],
        };
        pm.save_weblink_store(&populated_links)
            .expect("save custom weblinks");
        assert_eq!(pm.load_weblink_store(), populated_links);

        // 5. ExtensionsStore
        let mut exts = ExtensionsStoreState::default();
        exts.extensions.insert(
            "@acme/sample".to_string(),
            PersistedExtensionState {
                enabled: true,
                name: "@acme/sample".to_string(),
                version: Some("1.2.3".to_string()),
                install_dir: Some("acme-sample-1234567890ab".to_string()),
            },
        );
        pm.save_extensions_store(&exts).expect("save extensions");
        assert_eq!(pm.load_extensions_store(), exts);

        // 6. WindowState
        let win = WindowState {
            width: 1920,
            height: 1080,
            x: Some(100),
            y: Some(50),
            maximized: true,
            full_screen: false,
        };
        pm.save_window_state(&win).expect("save window state");
        assert_eq!(pm.load_window_state(), win);
    }

    #[test]
    fn upstream_tuple_arrays_maps_tolerant_enums_and_window_clamping() {
        let dir = TestTempDir::new("upstream-compat");
        let pm = PersistenceManager::open(dir.path()).expect("open");

        // Upstream v6.5.0 lens-user-store.json with tuple-array hiddenTableColumns,
        // unknown theme/mirror/channel, partial editor/terminal configs, explicit [] sync entries
        let user_json = r#"{
            "__internal__": { "migrations": { "version": "6.5.0" } },
            "preferences": {
                "colorTheme": "removed-legacy-theme",
                "terminalTheme": "unknown-term-theme",
                "downloadMirror": "invalid-mirror",
                "updateChannel": "canary-nonexistent",
                "hiddenTableColumns": [
                    ["pods", ["qos", "cpu"]],
                    ["nodes", ["taints"]]
                ],
                "syncKubeconfigEntries": [],
                "editorConfiguration": { "tabSize": 0, "fontSize": 6 },
                "terminalConfig": { "fontSize": 999 }
            }
        }"#;
        fs::write(pm.tier1_path(USER_STORE_FILE), user_json).expect("write user json");
        let loaded = pm.load_user_store();
        assert_eq!(loaded.preferences.color_theme, ThemePreference::Dark);
        assert_eq!(
            loaded.preferences.terminal_theme,
            TerminalThemePreference::MatchLens
        );
        assert_eq!(
            loaded.preferences.download_mirror,
            KubectlDownloadMirror::Default
        );
        assert_eq!(loaded.preferences.update_channel, UpdateChannel::Stable);
        assert_eq!(
            loaded.preferences.hidden_table_columns.get("pods"),
            Some(&vec!["qos".to_string(), "cpu".to_string()])
        );
        assert_eq!(
            loaded.preferences.hidden_table_columns.get("nodes"),
            Some(&vec!["taints".to_string()])
        );
        assert!(loaded.preferences.sync_kubeconfig_entries.is_empty());
        // Partial configs merge over defaults & clamp bounds
        assert_eq!(loaded.preferences.editor_configuration.tab_size, 1);
        assert_eq!(loaded.preferences.editor_configuration.font_size, 10);
        assert_eq!(
            loaded.preferences.editor_configuration.font_family,
            FONT_EDITOR_DEFAULT
        );
        assert!(loaded.preferences.editor_configuration.minimap.enabled);
        assert_eq!(loaded.preferences.terminal_config.font_size, 50);
        assert_eq!(
            loaded.preferences.terminal_config.font_family,
            FONT_TERMINAL_DEFAULT
        );

        // Also test object-map hiddenTableColumns and object-map syncKubeconfigEntries
        let map_json = r#"{
            "preferences": {
                "hiddenTableColumns": { "deployments": ["age"] },
                "syncKubeconfigEntries": { "/etc/rancher/k3s/k3s.yaml": {} }
            }
        }"#;
        fs::write(pm.tier1_path(USER_STORE_FILE), map_json).expect("write map json");
        let loaded_map = pm.load_user_store();
        assert_eq!(
            loaded_map.preferences.hidden_table_columns.get("deployments"),
            Some(&vec!["age".to_string()])
        );
        assert!(loaded_map
            .preferences
            .has_sync_kubeconfig_entry("/etc/rancher/k3s/k3s.yaml"));

        // Mirror OS filtering (EC#15: China excluded on macOS)
        assert_eq!(
            KubectlDownloadMirror::available_for_os("macos"),
            vec![KubectlDownloadMirror::Default]
        );
        assert_eq!(
            KubectlDownloadMirror::available_for_os("linux"),
            vec![KubectlDownloadMirror::Default, KubectlDownloadMirror::China]
        );

        // Upstream v6.5.0 tuple-array lens-extensions.json
        let ext_tuple_json = r#"{
            "__internal__": { "migrations": { "version": "6.5.0" } },
            "extensions": [
                ["@lensapp/demo", { "enabled": true, "name": "@lensapp/demo" }],
                ["bad-entry-ignored", { "wrong": 123 }]
            ]
        }"#;
        fs::write(pm.tier1_path(EXTENSIONS_STORE_FILE), ext_tuple_json).expect("write ext tuples");
        let loaded_exts = pm.load_extensions_store();
        assert_eq!(loaded_exts.extensions.len(), 1);
        assert!(loaded_exts.extensions["@lensapp/demo"].enabled);

        // WindowState defaults & min clamping (700x500)
        let default_win = pm.load_window_state();
        assert_eq!(default_win.width, 1440);
        assert_eq!(default_win.height, 900);

        fs::write(
            pm.tier1_path(WINDOW_STATE_FILE),
            r#"{"width": 320, "height": 200, "isMaximized": true, "isFullScreen": true}"#,
        )
        .expect("write small window");
        let clamped = pm.load_window_state();
        assert_eq!(clamped.width, 700);
        assert_eq!(clamped.height, 500);
        assert!(clamped.maximized);
        assert!(clamped.full_screen);
    }

    #[test]
    fn tier2_local_storage_all_14_keys_clamping_and_scope_sanitization() {
        let dir = TestTempDir::new("tier2-local");
        let pm = PersistenceManager::open(dir.path()).expect("open");

        let cluster_scope = ClusterId::from_path_and_context("/etc/kube", "dev");

        // Build complete LocalStorageData covering all 14 keys
        let mut data = LocalStorageData::default();
        data.sidebar.width = 280.0;
        data.sidebar.expanded.insert("workloads".to_string(), true);
        data.drawer.width = 820.0;
        data.dock.height = 360.0;
        data.dock.is_open = true;
        data.dock.tabs.push(DockTabRecord {
            id: "logs-1".to_string(),
            kind: DockTabKind::PodLogs,
            title: "Pod nginx".to_string(),
            pinned: true,
        });
        data.dock.selected_tab_id = Some("logs-1".to_string());
        data.table_settings.sort_params.insert(
            "pods".to_string(),
            TableSortParams {
                sort_by: Some("age".to_string()),
                order_by: Some(SortOrder::Desc),
            },
        );
        data.selected_namespaces = vec!["default".to_string(), "kube-system".to_string()];
        data.item_list_layout.show_filters = true;
        data.cluster_overview = ClusterOverviewStorage {
            metric_type: OverviewMetricType::Memory,
            metric_node_role: OverviewNodeRole::Master,
        };
        data.port_forwards.push(PersistedPortForward {
            kind: "service".to_string(),
            namespace: "default".to_string(),
            name: "web".to_string(),
            port: 80,
            forward_port: 8080,
            protocol: "https".to_string(),
            status: PortForwardStatus::Active,
        });
        data.catalog_previous_active_tab = Some("entity.k8slens.dev/KubernetesCluster".to_string());
        data.create_resource
            .insert("tab-create".to_string(), "apiVersion: v1\nkind: Pod".to_string());
        data.edit_resource_store.insert(
            "tab-edit".to_string(),
            EditResourceTabData {
                resource: "/api/v1/namespaces/default/pods/demo".to_string(),
                draft: Some("kind: Pod\n".to_string()),
                first_draft: Some("kind: Pod\n".to_string()),
            },
        );
        data.install_charts.insert(
            "tab-install".to_string(),
            InstallChartTabData {
                name: "nginx".to_string(),
                repo: "bitnami".to_string(),
                version: "15.0.0".to_string(),
                values: Some("replicaCount: 2\n".to_string()),
                release_name: Some("my-nginx".to_string()),
                description: Some("Web server".to_string()),
                namespace: Some("web".to_string()),
                last_version: Some(true),
            },
        );
        data.pod_logs.insert(
            "logs-1".to_string(),
            PodLogsTabData {
                owner: Some(PodLogOwnerRef {
                    uid: "dep-1".to_string(),
                    name: "nginx".to_string(),
                    kind: "Deployment".to_string(),
                }),
                selected_pod_id: "nginx-abc".to_string(),
                namespace: "default".to_string(),
                selected_container: "nginx".to_string(),
                show_timestamps: true,
                show_previous: false,
            },
        );
        data.chart_releases.insert(
            "tab-upgrade".to_string(),
            UpgradeChartTabData {
                release_name: "my-nginx".to_string(),
                release_namespace: "web".to_string(),
                chart_name: Some("nginx".to_string()),
                version: Some("16.0.0".to_string()),
                values: Some("replicaCount: 3\n".to_string()),
            },
        );

        pm.save_local_storage(cluster_scope.as_str(), &data)
            .expect("save cluster local storage");
        let loaded = pm
            .load_local_storage(cluster_scope.as_str())
            .expect("load cluster local storage");
        assert_eq!(loaded, data);

        // Verify hyphenated JSON key "catalog-previous-active-tab" on disk
        let raw: serde_json::Value = pm
            .load_json_strict(&pm.local_storage_path(cluster_scope.as_str()).unwrap())
            .expect("strict local json");
        assert_eq!(
            raw["catalog-previous-active-tab"],
            "entity.k8slens.dev/KubernetesCluster"
        );

        // App scope defaults cleanly when missing
        let app_default = pm
            .load_local_storage(APP_STORAGE_SCOPE)
            .expect("app default");
        assert_eq!(
            app_default.catalog_previous_active_tab.as_deref(),
            Some(CATALOG_BROWSE_TAB)
        );
        assert_eq!(
            app_default.catalog_previous_active_tab.as_deref(),
            Some("browse")
        );
        assert_eq!(app_default.sidebar.width, SIDEBAR_DEFAULT);
        assert_eq!(app_default.drawer.width, DRAWER_DEFAULT);
        assert_eq!(app_default.dock.height, DOCK_DEFAULT);

        // NaN/Inf/out-of-range clamping
        let mut extreme = LocalStorageData::default();
        extreme.sidebar.width = f32::NAN;
        extreme.drawer.width = f32::INFINITY;
        extreme.dock.height = f32::NEG_INFINITY;
        extreme.normalize();
        assert_eq!(extreme.sidebar.width, SIDEBAR_DEFAULT);
        assert_eq!(extreme.drawer.width, DRAWER_DEFAULT);
        assert_eq!(extreme.dock.height, DOCK_DEFAULT);

        extreme.sidebar.width = 50.0;
        extreme.drawer.width = 10.0;
        extreme.dock.height = 5.0;
        extreme.normalize();
        assert_eq!(extreme.sidebar.width, SIDEBAR_MIN);
        assert_eq!(extreme.drawer.width, DRAWER_MIN);
        assert_eq!(extreme.dock.height, DOCK_MIN);

        extreme.sidebar.width = 999.0;
        extreme.normalize();
        assert_eq!(extreme.sidebar.width, SIDEBAR_MAX);

        // Scope path-traversal rejection
        for bad_scope in [
            "",
            " ",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "app.json",
            "foo\0bar",
            &"a".repeat(MAX_SCOPE_LEN + 1),
        ] {
            assert!(
                matches!(
                    pm.load_local_storage(bad_scope),
                    Err(PersistenceError::InvalidScope(_))
                ),
                "expected InvalidScope for load({bad_scope:?})"
            );
            assert!(
                matches!(
                    pm.save_local_storage(bad_scope, &data),
                    Err(PersistenceError::InvalidScope(_))
                ),
                "expected InvalidScope for save({bad_scope:?})"
            );
            assert!(
                matches!(
                    pm.delete_local_storage(bad_scope),
                    Err(PersistenceError::InvalidScope(_))
                ),
                "expected InvalidScope for delete({bad_scope:?})"
            );
        }

        // Delete removes existing local storage cleanly
        assert!(pm.delete_local_storage(cluster_scope.as_str()).unwrap());
        assert!(!pm.delete_local_storage(cluster_scope.as_str()).unwrap());
    }

    #[test]
    fn corrupt_empty_missing_fallback_and_concurrent_atomic_saves() {
        let dir = TestTempDir::new("corrupt-concurrent");
        let pm = PersistenceManager::open(dir.path()).expect("open");

        // Missing weblinks store returns 6 pre-seeded links
        assert_eq!(pm.load_weblink_store().weblinks.len(), 6);

        // Corrupt JSON gracefully falls back to defaults without panicking
        fs::write(pm.tier1_path(USER_STORE_FILE), "{not valid json!!!").expect("write corrupt");
        let user = pm.load_user_store();
        assert_eq!(user.preferences.color_theme, ThemePreference::Dark);

        // Empty file falls back gracefully
        fs::write(pm.tier1_path(HOTBAR_STORE_FILE), "   \n").expect("write empty");
        let hotbar = pm.load_hotbar_store();
        assert_eq!(hotbar.hotbars.len(), 1);
        assert_eq!(hotbar.active_hotbar().items.len(), HOTBAR_SLOTS);

        // Corrupt Tier 2 file falls back cleanly
        let app_path = pm.local_storage_path(APP_STORAGE_SCOPE).unwrap();
        fs::write(&app_path, "{{corrupt").expect("write corrupt tier2");
        let local = pm.load_local_storage(APP_STORAGE_SCOPE).unwrap();
        assert_eq!(local.sidebar.width, SIDEBAR_DEFAULT);

        // Concurrent atomic saves never collide or produce torn JSON
        let handles: Vec<_> = (0..8)
            .map(|idx| {
                let pm_clone = pm.clone();
                thread::spawn(move || {
                    for iter in 0..10 {
                        let state = WindowState {
                            width: 1000 + idx * 10 + iter,
                            height: 700 + idx * 10 + iter,
                            x: Some(idx as i32),
                            y: Some(iter as i32),
                            maximized: iter % 2 == 0,
                            full_screen: false,
                        };
                        pm_clone.save_window_state(&state).expect("concurrent save");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread join");
        }

        // Strict parse confirms final file is completely valid JSON and no temp files remain
        let final_envelope: VersionedEnvelope<WindowState> = pm
            .load_json_strict(&pm.tier1_path(WINDOW_STATE_FILE))
            .expect("final window-state strictly valid");
        assert!(final_envelope.data.width >= 1000);

        let leftover_tmps: Vec<_> = fs::read_dir(pm.config_dir())
            .expect("read config dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftover_tmps.is_empty(), "leftover tmp files: {leftover_tmps:?}");
    }

    #[test]
    fn save_auto_creates_missing_nested_directories() {
        let dir = TestTempDir::new("auto-mkdir");
        let nested_root = dir.path().join("deep").join("nested").join("config");
        let pm = PersistenceManager::new(&nested_root);

        let win = WindowState {
            width: 1280,
            height: 800,
            ..Default::default()
        };
        pm.save_window_state(&win).expect("auto-create tier1 dir");
        assert_eq!(pm.load_window_state(), win);

        let mut local = LocalStorageData::default();
        local.sidebar.width = 240.0;
        pm.save_local_storage(APP_STORAGE_SCOPE, &local)
            .expect("auto-create tier2 dir");
        assert_eq!(
            pm.load_local_storage(APP_STORAGE_SCOPE).unwrap().sidebar.width,
            240.0
        );
    }

    #[test]
    fn explicit_json_nulls_preserve_sibling_data_across_tier1_and_tier2_stores() {
        let dir = TestTempDir::new("json-nulls");
        let pm = PersistenceManager::open(dir.path()).expect("open");

        // 1. HotbarStore with explicit activeHotbarId: null, items: null, params: null preserves user hotbars
        let hotbar_json = r#"{
            "__internal__": null,
            "activeHotbarId": null,
            "hotbars": [
                {
                    "id": "hb-user",
                    "name": "Production",
                    "items": [
                        { "entity": { "uid": "c1", "name": "Prod" }, "params": null }
                    ]
                },
                {
                    "id": "hb-empty-items",
                    "name": "Empty",
                    "items": null
                }
            ]
        }"#;
        fs::write(pm.tier1_path(HOTBAR_STORE_FILE), hotbar_json).expect("write hotbar json");
        let loaded_hb = pm.load_hotbar_store();
        assert_eq!(loaded_hb.hotbars.len(), 2);
        assert_eq!(loaded_hb.hotbars[0].id, "hb-user");
        assert_eq!(loaded_hb.hotbars[0].name, "Production");
        assert_eq!(loaded_hb.active_hotbar_id, "hb-user");
        assert!(loaded_hb.hotbars[0].has_entity("c1"));
        assert_eq!(loaded_hb.hotbars[1].items.len(), HOTBAR_SLOTS);

        // 2. ClusterStore with explicit null preferences/hiddenMetrics/metadata/labels preserves cluster
        let cluster_json = r#"{
            "clusters": [
                {
                    "id": "abc123",
                    "kubeConfigPath": "/etc/kube/config",
                    "contextName": "prod-ctx",
                    "preferences": {
                        "clusterName": "Prod Cluster",
                        "hiddenMetrics": null,
                        "nodeShellImage": null
                    },
                    "metadata": null,
                    "accessibleNamespaces": null,
                    "labels": null
                },
                {
                    "id": "def456",
                    "kubeConfigPath": "/etc/kube/dev",
                    "contextName": "dev-ctx",
                    "preferences": null
                }
            ]
        }"#;
        fs::write(pm.tier1_path(CLUSTER_STORE_FILE), cluster_json).expect("write cluster json");
        let loaded_clusters = pm.load_cluster_store();
        assert_eq!(loaded_clusters.clusters.len(), 2);
        assert_eq!(loaded_clusters.clusters[0].display_name(), "Prod Cluster");
        assert!(loaded_clusters.clusters[0].preferences.hidden_metrics.is_empty());
        assert_eq!(loaded_clusters.clusters[1].display_name(), "dev-ctx");

        // 3. UserStore with explicit null fields preserves sibling preferences without wiping
        let user_json = r#"{
            "preferences": {
                "httpsProxy": "http://proxy.corp:8080",
                "colorTheme": null,
                "terminalTheme": null,
                "localeTimezone": null,
                "allowUntrustedCAs": null,
                "allowErrorReporting": null,
                "downloadMirror": null,
                "downloadKubectlBinaries": null,
                "openAtLogin": null,
                "terminalCopyOnSelect": null,
                "hiddenTableColumns": null,
                "syncKubeconfigEntries": null,
                "editorConfiguration": {
                    "minimap": null,
                    "lineNumbers": null,
                    "tabSize": null,
                    "fontSize": null,
                    "fontFamily": null
                },
                "terminalConfig": null,
                "extensionRegistryUrl": null,
                "updateChannel": null
            }
        }"#;
        fs::write(pm.tier1_path(USER_STORE_FILE), user_json).expect("write user json");
        let loaded_user = pm.load_user_store();
        assert_eq!(
            loaded_user.preferences.https_proxy.as_deref(),
            Some("http://proxy.corp:8080")
        );
        assert!(loaded_user.preferences.allow_error_reporting);
        assert!(loaded_user.preferences.download_kubectl_binaries);
        assert!(!loaded_user.preferences.allow_untrusted_cas);
        assert_eq!(loaded_user.preferences.locale_timezone, "UTC");
        assert_eq!(loaded_user.preferences.editor_configuration.tab_size, 2);

        // 4. Tier 2 LocalStorageData with port_forwards: null preserves sibling sidebar.width
        let app_path = pm.local_storage_path(APP_STORAGE_SCOPE).unwrap();
        let tier2_json = r#"{
            "sidebar": { "width": 260, "expanded": null },
            "drawer": null,
            "dock": { "height": null, "tabs": null, "isOpen": null },
            "table_settings": { "sortParams": null },
            "selected_namespaces": null,
            "item_list_layout": null,
            "cluster_overview": null,
            "port_forwards": null,
            "create_resource": null,
            "edit_resource_store": null,
            "install_charts": null,
            "pod_logs": null,
            "chart_releases": null
        }"#;
        fs::write(&app_path, tier2_json).expect("write tier2 json");
        let loaded_tier2 = pm.load_local_storage(APP_STORAGE_SCOPE).expect("load tier2");
        assert_eq!(loaded_tier2.sidebar.width, 260.0);
        assert_eq!(loaded_tier2.drawer.width, DRAWER_DEFAULT);
        assert_eq!(loaded_tier2.dock.height, DOCK_DEFAULT);
        assert_eq!(loaded_tier2.dock.tabs.len(), 1);
        assert!(loaded_tier2.port_forwards.is_empty());
        assert_eq!(
            loaded_tier2.catalog_previous_active_tab.as_deref(),
            Some("browse")
        );

        // 5. WebLinkStoreState defaults consistently to 6 pre-seeded links on omitted '{}' and explicit null,
        //    while preserving an explicit empty array '[]' (user deleted all links).
        let default_wl = WebLinkStoreState::default();
        assert_eq!(default_wl.weblinks.len(), 6);

        let wl_omitted: WebLinkStoreState =
            serde_json::from_str("{}").expect("parse omitted weblinks");
        assert_eq!(wl_omitted, default_wl);
        assert_eq!(wl_omitted.weblinks.len(), 6);

        let wl_null: WebLinkStoreState =
            serde_json::from_str(r#"{"weblinks": null}"#).expect("parse null weblinks");
        assert_eq!(wl_null, default_wl);
        assert_eq!(wl_null.weblinks.len(), 6);

        let wl_empty: WebLinkStoreState =
            serde_json::from_str(r#"{"weblinks": []}"#).expect("parse empty weblinks");
        assert!(wl_empty.weblinks.is_empty());

        let wl_path = pm.tier1_path(WEBLINK_STORE_FILE);
        fs::write(&wl_path, "{}").expect("write empty obj weblinks");
        assert_eq!(pm.load_weblink_store(), default_wl);

        fs::write(&wl_path, r#"{"weblinks": null}"#).expect("write null weblinks");
        assert_eq!(pm.load_weblink_store(), default_wl);

        fs::write(&wl_path, r#"{"weblinks": []}"#).expect("write empty array weblinks");
        assert!(pm.load_weblink_store().weblinks.is_empty());
    }
}
