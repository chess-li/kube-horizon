//! Catalog entity, category, registry, and Kubernetes cluster / WebLink domain models (F04).
//!
//! Mirrors upstream OpenLens `v6.5.0` catalog entities (`entity.k8slens.dev/v1alpha1`),
//! catalog categories (`catalog.k8slens.dev/v1alpha1`), deterministic `md5(path:context)`
//! cluster identity, 19-distribution detection, cluster preferences/metadata/state, and
//! pre-seeded Web Links.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persistence::{deserialize_null_default, deserialize_null_true};

/// Upstream OpenLens entity API version (`entity.k8slens.dev/v1alpha1`).
pub const ENTITY_API_VERSION: &str = "entity.k8slens.dev/v1alpha1";

/// Upstream OpenLens catalog category API version (`catalog.k8slens.dev/v1alpha1`).
pub const CATALOG_CATEGORY_API_VERSION: &str = "catalog.k8slens.dev/v1alpha1";

/// Wildcard category ID representing the "Browse All" view.
pub const BROWSE_ALL_CATEGORY_ID: &str = "*";

/// Upstream OpenLens browse tab identifier (`browseCatalogTab`).
pub const CATALOG_BROWSE_TAB: &str = "browse";

/// Built-in Web Links category ID (`entity.k8slens.dev/WebLink`).
pub const CATEGORY_WEB_LINKS: &str = "entity.k8slens.dev/WebLink";

/// Built-in Kubernetes Clusters category ID (`entity.k8slens.dev/KubernetesCluster`).
pub const CATEGORY_KUBERNETES_CLUSTERS: &str = "entity.k8slens.dev/KubernetesCluster";

/// Built-in General category ID (`entity.k8slens.dev/General`).
pub const CATEGORY_GENERAL: &str = "entity.k8slens.dev/General";

/// Built-in Catalog entity UID (`catalog-entity`).
pub const CATALOG_ENTITY_UID: &str = "catalog-entity";

/// Built-in Welcome Page entity UID (`welcome-page-entity`).
pub const WELCOME_PAGE_ENTITY_UID: &str = "welcome-page-entity";

/// Built-in Preferences entity UID (`preferences-entity`).
pub const PREFERENCES_ENTITY_UID: &str = "preferences-entity";

/// Default node shell container image (`initialNodeShellImage` in upstream `cluster-types.ts`).
pub const DEFAULT_NODE_SHELL_IMAGE: &str = "docker.io/alpine:3.13";

/// Number of named upstream Kubernetes distributions detected by [`ClusterDistribution`].
pub const BUILTIN_DISTRIBUTION_COUNT: usize = 19;

fn default_entity_api_version() -> String {
    ENTITY_API_VERSION.to_string()
}

fn deserialize_entity_api_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_entity_api_version))
}

fn default_category_api_version() -> String {
    CATALOG_CATEGORY_API_VERSION.to_string()
}

fn deserialize_category_api_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_category_api_version))
}

fn default_category_kind() -> String {
    "CatalogCategory".to_string()
}

fn deserialize_category_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_category_kind))
}

fn default_unknown_source() -> String {
    "unknown".to_string()
}

fn deserialize_unknown_source<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_unknown_source))
}

fn default_true() -> bool {
    true
}

fn default_column_priority() -> i32 {
    50
}

fn deserialize_column_priority<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i32>::deserialize(deserializer)?.unwrap_or_else(default_column_priority))
}

fn default_node_shell_image() -> String {
    DEFAULT_NODE_SHELL_IMAGE.to_string()
}

fn deserialize_node_shell_image<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Ok(default_node_shell_image()),
    }
}

/// Deterministic cluster identifier (`md5("${kubeConfigPath}:${contextName}")`, lowercase 32-char hex).
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ClusterId(pub String);

impl ClusterId {
    /// Creates a [`ClusterId`] from an existing identifier string.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Computes the deterministic OpenLens cluster ID: lowercase 32-char hex `md5("${path}:${context}")`.
    ///
    /// Pure and free of filesystem I/O, matching upstream `generate-new-id-for.ts` and
    /// `compute-diff.injectable.ts`.
    pub fn from_path_and_context(path: impl AsRef<Path>, context: &str) -> Self {
        let path_str = path.as_ref().to_string_lossy();
        let mut ctx = md5::Context::new();
        ctx.consume(path_str.as_bytes());
        ctx.consume(b":");
        ctx.consume(context.as_bytes());
        Self(format!("{:x}", ctx.finalize()))
    }

    /// Computes a [`ClusterId`] after attempting to canonicalize `path` on disk, falling back to
    /// the raw path if `path` does not exist or cannot be canonicalized.
    pub fn from_canonical_path_and_context(path: impl AsRef<Path>, context: &str) -> Self {
        match std::fs::canonicalize(path.as_ref()) {
            Ok(canonical) => Self::from_path_and_context(canonical, context),
            Err(_) => Self::from_path_and_context(path, context),
        }
    }

    /// Returns the underlying string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the identifier is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ClusterId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ClusterId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ClusterId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

/// Built-in catalog entity kinds matching OpenLens `entity.k8slens.dev/v1alpha1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CatalogEntityKind {
    /// Kubernetes cluster (`entity.k8slens.dev/KubernetesCluster`).
    KubernetesCluster,
    /// Bookmark / web link (`entity.k8slens.dev/WebLink`).
    WebLink,
    /// Built-in application page (`entity.k8slens.dev/General`).
    General,
}

impl CatalogEntityKind {
    /// Returns the canonical OpenLens entity kind string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KubernetesCluster => "KubernetesCluster",
            Self::WebLink => "WebLink",
            Self::General => "General",
        }
    }

    /// Returns the built-in category ID (`${group}/${kind}`) for this entity kind.
    pub const fn category_id(self) -> &'static str {
        match self {
            Self::KubernetesCluster => CATEGORY_KUBERNETES_CLUSTERS,
            Self::WebLink => CATEGORY_WEB_LINKS,
            Self::General => CATEGORY_GENERAL,
        }
    }

    /// Returns the entity API version (`entity.k8slens.dev/v1alpha1`).
    pub const fn api_version(self) -> &'static str {
        ENTITY_API_VERSION
    }
}

impl fmt::Display for CatalogEntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata shared by all catalog entities (`CatalogEntityMetadata`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntityMetadata {
    /// Unique stable identifier for the entity.
    pub uid: String,
    /// Display name shown in Catalog tables and Hotbar tooltips.
    pub name: String,
    /// Optional explicit short name / monogram override for avatars.
    #[serde(
        rename = "shortName",
        alias = "short_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub short_name: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Origin of this entity (e.g. `"local"`, `"app"`, `"kubeconfig"`, or `"unknown"`).
    #[serde(
        default = "default_unknown_source",
        deserialize_with = "deserialize_unknown_source"
    )]
    pub source: String,
    /// Deterministic key-value labels (e.g. `file` for external kubeconfigs).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub labels: BTreeMap<String, String>,
    /// Optional Kubernetes distribution tag shown in the Clusters `Distro` column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    /// Optional Kubernetes server version shown in the Clusters `Version` column.
    #[serde(
        rename = "kubeVersion",
        alias = "kube_version",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub kube_version: Option<String>,
}

impl CatalogEntityMetadata {
    /// Creates metadata with required `uid`, `name`, and `source` fields.
    pub fn new(
        uid: impl Into<String>,
        name: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Self {
            uid: uid.into(),
            name: name.into(),
            short_name: None,
            description: None,
            source: source.into(),
            labels: BTreeMap::new(),
            distro: None,
            kube_version: None,
        }
    }
}

/// Runtime status block for a catalog entity (`CatalogEntityStatus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntityStatus {
    /// Current lifecycle phase (`"connected"`, `"connecting"`, `"disconnected"`, `"available"`, `"active"`, etc.).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub phase: String,
    /// Optional machine-readable status reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional human-readable status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Whether the entity is enabled and actionable (defaults to `true`).
    #[serde(default = "default_true", deserialize_with = "deserialize_null_true")]
    pub enabled: bool,
    /// Optional active flag (e.g., reachable WebLink or connected cluster).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

impl Default for CatalogEntityStatus {
    fn default() -> Self {
        Self {
            phase: String::new(),
            reason: None,
            message: None,
            enabled: true,
            active: None,
        }
    }
}

/// Optional icon descriptor for a catalog entity (`spec.icon`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CatalogEntityIcon {
    /// Data URI or image asset source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// Material icon identifier (e.g. `"view_list"`, `"home"`, `"settings"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material: Option<String>,
    /// CSS hex background color (e.g. `"#3d90ce"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<String>,
}

/// Typed `spec` payload for [`CatalogEntityKind::KubernetesCluster`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KubernetesClusterEntitySpec {
    /// Path to the kubeconfig file containing this cluster context.
    #[serde(
        rename = "kubeconfigPath",
        alias = "kubeConfigPath",
        alias = "kubeconfig_path"
    )]
    pub kubeconfig_path: String,
    /// Kubeconfig context name.
    #[serde(rename = "kubeconfigContext", alias = "kubeconfig_context")]
    pub kubeconfig_context: String,
    /// Optional custom icon or avatar background color.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<CatalogEntityIcon>,
    /// Explicitly configured accessible namespaces.
    #[serde(
        rename = "accessibleNamespaces",
        alias = "accessible_namespaces",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub accessible_namespaces: Vec<String>,
    /// Optional metrics source identifier.
    #[serde(
        rename = "metricsSource",
        alias = "metrics_source",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub metrics_source: Option<String>,
}

/// Strongly typed entity `spec` payload with forward-compatible JSON fallback.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CatalogEntitySpec {
    /// Specification for a Kubernetes cluster entity.
    KubernetesCluster(KubernetesClusterEntitySpec),
    /// Specification for a WebLink entity.
    WebLink {
        /// Target URL opened when the WebLink is activated.
        url: String,
    },
    /// Specification for a built-in General application entity.
    General {
        /// In-app route path (e.g. `"/catalog"`, `"/welcome"`, `"/preferences"`).
        path: String,
        /// Optional Material icon and background color.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<CatalogEntityIcon>,
    },
    /// Arbitrary JSON specification for extension-defined entities.
    Custom(serde_json::Value),
}

/// A catalog entity representing a Kubernetes cluster, WebLink, or built-in General page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogEntity {
    /// Entity API version (`entity.k8slens.dev/v1alpha1`).
    #[serde(
        rename = "apiVersion",
        alias = "api_version",
        default = "default_entity_api_version",
        deserialize_with = "deserialize_entity_api_version"
    )]
    pub api_version: String,
    /// Entity kind (`KubernetesCluster`, `WebLink`, or `General`).
    pub kind: CatalogEntityKind,
    /// Entity metadata (UID, name, labels, source, cluster columns).
    pub metadata: CatalogEntityMetadata,
    /// Entity status (phase, enabled, active).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status: CatalogEntityStatus,
    /// Kind-specific entity specification.
    pub spec: CatalogEntitySpec,
}

impl CatalogEntity {
    /// Constructs the built-in `catalog-entity` (`Catalog`, `/catalog`).
    pub fn catalog_page_entity() -> Self {
        Self {
            api_version: ENTITY_API_VERSION.to_string(),
            kind: CatalogEntityKind::General,
            metadata: CatalogEntityMetadata::new(CATALOG_ENTITY_UID, "Catalog", "app"),
            status: CatalogEntityStatus {
                phase: "active".to_string(),
                enabled: true,
                ..Default::default()
            },
            spec: CatalogEntitySpec::General {
                path: "/catalog".to_string(),
                icon: Some(CatalogEntityIcon {
                    src: None,
                    material: Some("view_list".to_string()),
                    background: Some("#3d90ce".to_string()),
                }),
            },
        }
    }

    /// Constructs the built-in `welcome-page-entity` (`Welcome Page`, `/welcome`).
    pub fn welcome_page_entity() -> Self {
        Self {
            api_version: ENTITY_API_VERSION.to_string(),
            kind: CatalogEntityKind::General,
            metadata: CatalogEntityMetadata::new(WELCOME_PAGE_ENTITY_UID, "Welcome Page", "app"),
            status: CatalogEntityStatus {
                phase: "active".to_string(),
                enabled: true,
                ..Default::default()
            },
            spec: CatalogEntitySpec::General {
                path: "/welcome".to_string(),
                icon: Some(CatalogEntityIcon {
                    src: None,
                    material: Some("home".to_string()),
                    background: Some("#3d90ce".to_string()),
                }),
            },
        }
    }

    /// Constructs the built-in `preferences-entity` (`Preferences`, `/preferences`).
    pub fn preferences_entity() -> Self {
        Self {
            api_version: ENTITY_API_VERSION.to_string(),
            kind: CatalogEntityKind::General,
            metadata: CatalogEntityMetadata::new(PREFERENCES_ENTITY_UID, "Preferences", "app"),
            status: CatalogEntityStatus {
                phase: "active".to_string(),
                enabled: true,
                ..Default::default()
            },
            spec: CatalogEntitySpec::General {
                path: "/preferences".to_string(),
                icon: Some(CatalogEntityIcon {
                    src: None,
                    material: Some("settings".to_string()),
                    background: Some("#3d90ce".to_string()),
                }),
            },
        }
    }

    /// Projects a persisted [`ClusterModel`] and optional live [`ClusterState`] into a [`CatalogEntity`].
    pub fn from_cluster(model: &ClusterModel, state: Option<&ClusterState>) -> Self {
        let icon = model
            .preferences
            .icon
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                if raw.starts_with("data:") {
                    CatalogEntityIcon {
                        src: Some(raw.to_string()),
                        material: None,
                        background: None,
                    }
                } else {
                    CatalogEntityIcon {
                        src: None,
                        material: None,
                        background: Some(raw.to_string()),
                    }
                }
            });

        let phase = state
            .map(|s| {
                if s.phase == ClusterStatusPhase::Deleting {
                    ClusterStatusPhase::Deleting
                } else {
                    let derived = s.derive_phase(false);
                    if derived != ClusterStatusPhase::Disconnected {
                        derived
                    } else {
                        s.phase
                    }
                }
            })
            .unwrap_or(ClusterStatusPhase::Disconnected);
        let enabled = phase != ClusterStatusPhase::Deleting;
        let active = state.map(|s| enabled && s.is_available());

        let mut metadata =
            CatalogEntityMetadata::new(model.id.as_str(), model.display_name(), "local");
        metadata.labels = model.labels.clone();
        metadata.distro = Some(model.metadata.distribution.as_str().to_string());
        metadata.kube_version = model.metadata.version.clone();

        Self {
            api_version: ENTITY_API_VERSION.to_string(),
            kind: CatalogEntityKind::KubernetesCluster,
            metadata,
            status: CatalogEntityStatus {
                phase: phase.as_str().to_string(),
                reason: None,
                message: None,
                enabled,
                active,
            },
            spec: CatalogEntitySpec::KubernetesCluster(KubernetesClusterEntitySpec {
                kubeconfig_path: model.kube_config_path.clone(),
                kubeconfig_context: model.context_name.clone(),
                icon,
                accessible_namespaces: model.accessible_namespaces.clone(),
                metrics_source: model
                    .preferences
                    .prometheus_provider
                    .as_ref()
                    .map(|p| p.provider_type.clone()),
            }),
        }
    }

    /// Projects a [`WebLinkModel`] into a [`CatalogEntity`] with the given `source`.
    pub fn from_weblink(model: &WebLinkModel, source: impl Into<String>) -> Self {
        Self {
            api_version: ENTITY_API_VERSION.to_string(),
            kind: CatalogEntityKind::WebLink,
            metadata: CatalogEntityMetadata::new(&model.id, &model.name, source),
            status: CatalogEntityStatus {
                phase: "available".to_string(),
                reason: None,
                message: None,
                enabled: true,
                active: Some(true),
            },
            spec: CatalogEntitySpec::WebLink {
                url: model.url.clone(),
            },
        }
    }

    /// Returns the entity UID (`metadata.uid`).
    pub fn uid(&self) -> &str {
        &self.metadata.uid
    }

    /// Returns the entity display name (`metadata.name`).
    pub fn name(&self) -> &str {
        &self.metadata.name
    }

    /// Returns the entity source (`metadata.source`).
    pub fn source(&self) -> &str {
        &self.metadata.source
    }

    /// Returns the entity status phase (`status.phase`).
    pub fn phase(&self) -> &str {
        &self.status.phase
    }

    /// Returns `true` if the entity is enabled.
    pub fn is_enabled(&self) -> bool {
        self.status.enabled
    }

    /// Returns `true` if this entity originates from `"local"` user configuration.
    pub fn is_local(&self) -> bool {
        self.metadata.source == "local"
    }

    /// Returns the category ID (`${group}/${kind}`) for this entity.
    pub const fn category_id(&self) -> &'static str {
        self.kind.category_id()
    }

    /// Returns the distribution value for table display, hiding missing, blank, or `"unknown"` values.
    pub fn display_distro(&self) -> Option<&str> {
        self.metadata
            .distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
    }

    /// Returns the Kubernetes version value for table display, hiding missing, blank, or `"unknown"` values.
    pub fn display_kube_version(&self) -> Option<&str> {
        self.metadata
            .kube_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
    }
}

/// Custom display column metadata attached to a [`CatalogCategory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCategoryColumn {
    /// Stable column identifier (e.g. `"distro"`, `"version"`).
    pub id: String,
    /// Human-readable column header title (e.g. `"Distro"`, `"Version"`).
    pub title: String,
    /// Ordering priority (lower renders earlier; default `50`).
    #[serde(
        default = "default_column_priority",
        deserialize_with = "deserialize_column_priority"
    )]
    pub priority: i32,
    /// Whether the column supports sorting.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub sortable: bool,
}

/// Metadata block of a [`CatalogCategory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCategoryMetadata {
    /// Category display label shown in the Catalog left navigation.
    pub name: String,
    /// Icon identifier (Material icon name or SVG asset key).
    pub icon: String,
}

/// Naming descriptor inside [`CatalogCategorySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCategoryNames {
    /// Entity kind name (e.g. `"WebLink"`, `"KubernetesCluster"`, `"General"`).
    pub kind: String,
}

/// Specification block of a [`CatalogCategory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCategorySpec {
    /// API group (e.g. `"entity.k8slens.dev"`).
    pub group: String,
    /// Supported schema versions (e.g. `["v1alpha1"]`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub versions: Vec<String>,
    /// Entity kind naming descriptor.
    pub names: CatalogCategoryNames,
    /// Optional category-specific extra display columns.
    #[serde(
        rename = "displayColumns",
        alias = "display_columns",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub display_columns: Vec<CatalogCategoryColumn>,
}

impl CatalogCategorySpec {
    /// Returns the category's entity kind name (`spec.names.kind`).
    pub fn kind(&self) -> &str {
        &self.names.kind
    }
}

/// Catalog category descriptor (`catalog.k8slens.dev/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCategory {
    /// Category API version (`catalog.k8slens.dev/v1alpha1`).
    #[serde(
        rename = "apiVersion",
        alias = "api_version",
        default = "default_category_api_version",
        deserialize_with = "deserialize_category_api_version"
    )]
    pub api_version: String,
    /// Always `"CatalogCategory"`.
    #[serde(
        default = "default_category_kind",
        deserialize_with = "deserialize_category_kind"
    )]
    pub kind: String,
    /// Display name and icon metadata.
    pub metadata: CatalogCategoryMetadata,
    /// Group, versions, kind name, and custom columns.
    pub spec: CatalogCategorySpec,
}

impl CatalogCategory {
    /// Returns the canonical category identifier `${group}/${kind}`.
    pub fn id(&self) -> String {
        format!("{}/{}", self.spec.group, self.spec.names.kind)
    }

    /// Built-in Web Links category (`entity.k8slens.dev/WebLink`).
    pub fn web_links() -> Self {
        Self {
            api_version: CATALOG_CATEGORY_API_VERSION.to_string(),
            kind: default_category_kind(),
            metadata: CatalogCategoryMetadata {
                name: "Web Links".to_string(),
                icon: "public".to_string(),
            },
            spec: CatalogCategorySpec {
                group: "entity.k8slens.dev".to_string(),
                versions: vec!["v1alpha1".to_string()],
                names: CatalogCategoryNames {
                    kind: "WebLink".to_string(),
                },
                display_columns: Vec::new(),
            },
        }
    }

    /// Built-in Kubernetes Clusters category (`entity.k8slens.dev/KubernetesCluster`).
    pub fn kubernetes_clusters() -> Self {
        Self {
            api_version: CATALOG_CATEGORY_API_VERSION.to_string(),
            kind: default_category_kind(),
            metadata: CatalogCategoryMetadata {
                name: "Clusters".to_string(),
                icon: "kubernetes".to_string(),
            },
            spec: CatalogCategorySpec {
                group: "entity.k8slens.dev".to_string(),
                versions: vec!["v1alpha1".to_string()],
                names: CatalogCategoryNames {
                    kind: "KubernetesCluster".to_string(),
                },
                display_columns: vec![
                    CatalogCategoryColumn {
                        id: "distro".to_string(),
                        title: "Distro".to_string(),
                        priority: 30,
                        sortable: true,
                    },
                    CatalogCategoryColumn {
                        id: "version".to_string(),
                        title: "Version".to_string(),
                        priority: 30,
                        sortable: true,
                    },
                ],
            },
        }
    }

    /// Built-in General category (`entity.k8slens.dev/General`).
    pub fn general() -> Self {
        Self {
            api_version: CATALOG_CATEGORY_API_VERSION.to_string(),
            kind: default_category_kind(),
            metadata: CatalogCategoryMetadata {
                name: "General".to_string(),
                icon: "settings".to_string(),
            },
            spec: CatalogCategorySpec {
                group: "entity.k8slens.dev".to_string(),
                versions: vec!["v1alpha1".to_string()],
                names: CatalogCategoryNames {
                    kind: "General".to_string(),
                },
                display_columns: Vec::new(),
            },
        }
    }
}

/// Persisted WebLink model stored in `lens-weblink-store.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLinkModel {
    /// Stable unique identifier (slug for built-ins, UUID v4 for user links).
    pub id: String,
    /// Display title (defaults to `url` when created with a blank name).
    pub name: String,
    /// Target URL.
    pub url: String,
}

impl WebLinkModel {
    /// Creates a new user WebLink with a fresh UUID v4 `id`.
    ///
    /// If `name` is empty or whitespace-only, `name` defaults to `url` (matching OpenLens
    /// `WeblinkAddCommand` Step 2).
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        let url = url.into();
        let raw_name = name.into();
        let name = if raw_name.trim().is_empty() {
            url.clone()
        } else {
            raw_name
        };
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            url,
        }
    }

    /// Creates a [`WebLinkModel`] with an explicit identifier.
    pub fn with_id(
        id: impl Into<String>,
        name: impl Into<String>,
        url: impl Into<String>,
    ) -> Self {
        let url = url.into();
        let raw_name = name.into();
        let name = if raw_name.trim().is_empty() {
            url.clone()
        } else {
            raw_name
        };
        Self {
            id: id.into(),
            name,
            url,
        }
    }
}

/// Returns all 6 verbatim upstream OpenLens pre-seeded Web Links.
///
/// Matches `packages/core/src/features/weblinks/main/{links.ts,5.4.5-beta.1,currentVersion}`.
pub fn default_weblinks() -> Vec<WebLinkModel> {
    vec![
        WebLinkModel::with_id("lens-website-link", "Lens Website", "https://k8slens.dev"),
        WebLinkModel::with_id(
            "lens-documentation-link",
            "Lens Documentation",
            "https://docs.k8slens.dev",
        ),
        WebLinkModel::with_id(
            "lens-forums-link",
            "Lens Forums",
            "https://forums.k8slens.dev",
        ),
        WebLinkModel::with_id(
            "lens-twitter-link",
            "Lens on Twitter",
            "https://twitter.com/k8slens",
        ),
        WebLinkModel::with_id(
            "lens-blog-link",
            "Lens Official Blog",
            "https://medium.com/k8slens",
        ),
        WebLinkModel::with_id(
            "kubernetes-documentation-link",
            "Kubernetes Documentation",
            "https://kubernetes.io/docs/home/",
        ),
    ]
}

/// In-memory registry of [`CatalogCategory`] definitions and [`CatalogEntity`] items.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogRegistry {
    categories: Vec<CatalogCategory>,
    entities: Vec<CatalogEntity>,
}

impl Default for CatalogRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl CatalogRegistry {
    /// Creates a new registry pre-seeded with built-in categories, Web Links, and General entities.
    pub fn new() -> Self {
        Self::with_builtins()
    }

    /// Creates an empty registry with no pre-seeded categories or entities.
    pub fn empty() -> Self {
        Self {
            categories: Vec::new(),
            entities: Vec::new(),
        }
    }

    /// Creates a registry seeded with all 3 built-in categories, 6 pre-seeded Web Links, and
    /// 2 built-in General entities (`catalog-entity`, `welcome-page-entity`).
    pub fn with_builtins() -> Self {
        let mut registry = Self::empty();
        registry.register_category(CatalogCategory::web_links());
        registry.register_category(CatalogCategory::kubernetes_clusters());
        registry.register_category(CatalogCategory::general());

        for link in default_weblinks() {
            registry.upsert_entity(CatalogEntity::from_weblink(&link, "local"));
        }

        registry.upsert_entity(CatalogEntity::catalog_page_entity());
        registry.upsert_entity(CatalogEntity::welcome_page_entity());

        registry
    }

    /// Returns all registered catalog categories in registration order.
    pub fn categories(&self) -> &[CatalogCategory] {
        &self.categories
    }

    /// Looks up a category by its canonical ID (`${group}/${kind}`).
    pub fn category_by_id(&self, id: &str) -> Option<&CatalogCategory> {
        self.categories.iter().find(|cat| cat.id() == id)
    }

    /// Registers a category, replacing an existing category with the same canonical ID in place.
    pub fn register_category(&mut self, category: CatalogCategory) {
        let id = category.id();
        if let Some(existing) = self.categories.iter_mut().find(|cat| cat.id() == id) {
            *existing = category;
        } else {
            self.categories.push(category);
        }
    }

    /// Returns all registered entities.
    pub fn entities(&self) -> &[CatalogEntity] {
        &self.entities
    }

    /// Inserts an entity or replaces an existing entity with the same `metadata.uid`.
    pub fn upsert_entity(&mut self, entity: CatalogEntity) {
        if let Some(existing) = self
            .entities
            .iter_mut()
            .find(|item| item.metadata.uid == entity.metadata.uid)
        {
            *existing = entity;
        } else {
            self.entities.push(entity);
        }
    }

    /// Removes and returns the entity with the given UID, if present.
    pub fn remove_entity(&mut self, uid: &str) -> Option<CatalogEntity> {
        let idx = self
            .entities
            .iter()
            .position(|item| item.metadata.uid == uid)?;
        Some(self.entities.remove(idx))
    }

    /// Looks up an entity by UID (`metadata.uid`).
    pub fn get_by_uid(&self, uid: &str) -> Option<&CatalogEntity> {
        self.entities.iter().find(|item| item.metadata.uid == uid)
    }

    /// Alias for [`Self::get_by_uid`].
    pub fn get_by_id(&self, uid: &str) -> Option<&CatalogEntity> {
        self.get_by_uid(uid)
    }

    /// Filters entities by category ID. Passing `"*"` or `"browse"` returns all entities.
    pub fn by_category(&self, category_id: &str) -> Vec<&CatalogEntity> {
        if category_id == BROWSE_ALL_CATEGORY_ID || category_id == CATALOG_BROWSE_TAB {
            return self.entities.iter().collect();
        }
        self.entities
            .iter()
            .filter(|entity| entity.category_id() == category_id)
            .collect()
    }

    /// Filters entities by [`CatalogEntityKind`].
    pub fn by_kind(&self, kind: CatalogEntityKind) -> Vec<&CatalogEntity> {
        self.entities
            .iter()
            .filter(|entity| entity.kind == kind)
            .collect()
    }

    /// Searches across all entities using case-insensitive whitespace-tokenized AND semantics.
    ///
    /// Supports `source=<src>`, `<label_key>=<label_val>`, label keys/values, entity name,
    /// short name, status phase, kind, distribution, Kubernetes version, and WebLink URLs.
    pub fn search(&self, query: &str) -> Vec<&CatalogEntity> {
        self.search_in_category(None, query)
    }

    /// Searches entities optionally scoped to `category_id` (`None`, `"*"`, or `"browse"` searches all).
    pub fn search_in_category(
        &self,
        category_id: Option<&str>,
        query: &str,
    ) -> Vec<&CatalogEntity> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();

        let candidates: Vec<&CatalogEntity> = match category_id {
            None | Some(BROWSE_ALL_CATEGORY_ID) | Some(CATALOG_BROWSE_TAB) => {
                self.entities.iter().collect()
            }
            Some(id) => self.by_category(id),
        };

        if tokens.is_empty() {
            return candidates;
        }

        candidates
            .into_iter()
            .filter(|entity| tokens.iter().all(|token| entity_matches_token(entity, token)))
            .collect()
    }
}

fn entity_matches_token(entity: &CatalogEntity, token: &str) -> bool {
    if let Some(src_query) = token.strip_prefix("source=") {
        return entity.metadata.source.to_lowercase().contains(src_query);
    }

    if let Some((key_query, val_query)) = token.split_once('=')
        && entity.metadata.labels.iter().any(|(k, v)| {
            k.to_lowercase() == key_query && v.to_lowercase().contains(val_query)
        })
    {
        return true;
    }

    if entity.metadata.name.to_lowercase().contains(token) {
        return true;
    }
    if entity
        .metadata
        .short_name
        .as_deref()
        .is_some_and(|s| s.to_lowercase().contains(token))
    {
        return true;
    }
    if entity
        .metadata
        .description
        .as_deref()
        .is_some_and(|s| s.to_lowercase().contains(token))
    {
        return true;
    }
    if entity.metadata.source.to_lowercase().contains(token) {
        return true;
    }
    if entity.status.phase.to_lowercase().contains(token) {
        return true;
    }
    if entity.kind.as_str().to_lowercase().contains(token) {
        return true;
    }
    if entity
        .display_distro()
        .is_some_and(|d| d.to_lowercase().contains(token))
    {
        return true;
    }
    if entity
        .display_kube_version()
        .is_some_and(|v| v.to_lowercase().contains(token))
    {
        return true;
    }
    if entity.metadata.labels.iter().any(|(k, v)| {
        k.to_lowercase().contains(token)
            || v.to_lowercase().contains(token)
            || format!("{k}={v}").to_lowercase().contains(token)
    }) {
        return true;
    }

    match &entity.spec {
        CatalogEntitySpec::WebLink { url } => url.to_lowercase().contains(token),
        CatalogEntitySpec::KubernetesCluster(spec) => {
            spec.kubeconfig_context.to_lowercase().contains(token)
                || spec.kubeconfig_path.to_lowercase().contains(token)
        }
        CatalogEntitySpec::General { path, .. } => path.to_lowercase().contains(token),
        CatalogEntitySpec::Custom(_) => false,
    }
}

/// All 19 named upstream OpenLens Kubernetes distributions plus `Custom` and `Unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum ClusterDistribution {
    /// Rancher Kubernetes Engine (`"rke"`).
    Rke,
    /// Rancher Desktop (`"rancher-desktop"`).
    RancherDesktop,
    /// Lightweight Kubernetes (`"k3s"`).
    K3s,
    /// Google Kubernetes Engine (`"gke"`).
    Gke,
    /// Amazon Elastic Kubernetes Service (`"eks"`).
    Eks,
    /// IBM Cloud Kubernetes Service (`"iks"`).
    Iks,
    /// Azure Kubernetes Service (`"aks"`).
    Aks,
    /// DigitalOcean Kubernetes (`"digitalocean"`).
    DigitalOcean,
    /// k0s (`"k0s"`).
    K0s,
    /// VMware Tanzu (`"vmware"`).
    Vmware,
    /// Mirantis Kubernetes Engine (`"mirantis"`).
    Mirantis,
    /// Alibaba Cloud ACK (`"alibaba"`).
    Alibaba,
    /// Huawei Cloud CCE (`"huawei"`).
    Huawei,
    /// Tencent Cloud TKE (`"tencent"`).
    Tencent,
    /// Minikube (`"minikube"`).
    Minikube,
    /// MicroK8s (`"microk8s"`).
    Microk8s,
    /// Kubernetes in Docker (`"kind"`).
    Kind,
    /// Docker Desktop (`"docker-desktop"`).
    DockerDesktop,
    /// Red Hat OpenShift (`"openshift"`).
    Openshift,
    /// Custom or third-party distribution string (`"custom"` or unrecognized identifier).
    Custom(String),
    /// Unknown distribution (`"unknown"`).
    #[default]
    Unknown,
}

impl ClusterDistribution {
    /// All 19 named built-in distribution variants in upstream detection order.
    pub const ALL_BUILTIN: [ClusterDistribution; BUILTIN_DISTRIBUTION_COUNT] = [
        Self::Rke,
        Self::RancherDesktop,
        Self::K3s,
        Self::Gke,
        Self::Eks,
        Self::Iks,
        Self::Aks,
        Self::DigitalOcean,
        Self::K0s,
        Self::Vmware,
        Self::Mirantis,
        Self::Alibaba,
        Self::Huawei,
        Self::Tencent,
        Self::Minikube,
        Self::Microk8s,
        Self::Kind,
        Self::DockerDesktop,
        Self::Openshift,
    ];

    /// Returns the canonical OpenLens lowercase distribution identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Rke => "rke",
            Self::RancherDesktop => "rancher-desktop",
            Self::K3s => "k3s",
            Self::Gke => "gke",
            Self::Eks => "eks",
            Self::Iks => "iks",
            Self::Aks => "aks",
            Self::DigitalOcean => "digitalocean",
            Self::K0s => "k0s",
            Self::Vmware => "vmware",
            Self::Mirantis => "mirantis",
            Self::Alibaba => "alibaba",
            Self::Huawei => "huawei",
            Self::Tencent => "tencent",
            Self::Minikube => "minikube",
            Self::Microk8s => "microk8s",
            Self::Kind => "kind",
            Self::DockerDesktop => "docker-desktop",
            Self::Openshift => "openshift",
            Self::Custom(name) => {
                if name.trim().is_empty() {
                    "custom"
                } else {
                    name.as_str()
                }
            }
            Self::Unknown => "unknown",
        }
    }

    /// Returns `true` if this distribution is [`Self::Unknown`].
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Parses a distribution string case-insensitively, mapping blank/`"unknown"` to [`Self::Unknown`]
    /// and any unrecognized identifier to [`Self::Custom`].
    pub fn from_str_lossy(value: &str) -> Self {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Self::Unknown;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "rke" => Self::Rke,
            "rancher-desktop" => Self::RancherDesktop,
            "k3s" => Self::K3s,
            "gke" => Self::Gke,
            "eks" => Self::Eks,
            "iks" => Self::Iks,
            "aks" => Self::Aks,
            "digitalocean" => Self::DigitalOcean,
            "k0s" => Self::K0s,
            "vmware" => Self::Vmware,
            "mirantis" => Self::Mirantis,
            "alibaba" => Self::Alibaba,
            "huawei" => Self::Huawei,
            "tencent" => Self::Tencent,
            "minikube" => Self::Minikube,
            "microk8s" => Self::Microk8s,
            "kind" => Self::Kind,
            "docker-desktop" => Self::DockerDesktop,
            "openshift" => Self::Openshift,
            "unknown" => Self::Unknown,
            "custom" => Self::Custom("custom".to_string()),
            _ => Self::Custom(trimmed.to_string()),
        }
    }

    /// Pure implementation of upstream OpenLens's `cluster-distribution-detector.injectable.ts`.
    ///
    /// Evaluates all 19 named distribution predicates plus `"custom"` and `"unknown"` in exact
    /// upstream top-to-bottom precedence order, returning `(distribution, accuracy)`.
    pub fn detect(
        version: &str,
        context_name: &str,
        api_hostname: &str,
        has_openshift_api: bool,
    ) -> (Self, u16) {
        if version.contains("-rancher") {
            return (Self::Rke, 80);
        }
        if context_name == "rancher-desktop" {
            return (Self::RancherDesktop, 80);
        }
        if version.contains("+k3s") {
            return (Self::K3s, 80);
        }
        if version.contains("gke") {
            return (Self::Gke, 80);
        }
        if version.contains("eks") {
            return (Self::Eks, 80);
        }
        if version.contains("IKS") {
            return (Self::Iks, 80);
        }
        if api_hostname.contains("azmk8s.io") {
            return (Self::Aks, 80);
        }
        if api_hostname.ends_with("k8s.ondigitalocean.com") {
            return (Self::DigitalOcean, 90);
        }
        if version.contains("-k0s") || version.contains("+k0s") {
            return (Self::K0s, 80);
        }
        if version.contains("+vmware") {
            return (Self::Vmware, 90);
        }
        if version.contains("-mirantis-") || version.contains("-docker-") {
            return (Self::Mirantis, 90);
        }
        if version.contains("-aliyun") {
            return (Self::Alibaba, 90);
        }
        if version.contains("-CCE") {
            return (Self::Huawei, 90);
        }
        if version.contains("-tke.") {
            return (Self::Tencent, 90);
        }
        if context_name.starts_with("minikube") {
            return (Self::Minikube, 80);
        }
        if context_name.starts_with("microk8s") {
            return (Self::Microk8s, 80);
        }
        if context_name.starts_with("kubernetes-admin@kind-") {
            return (Self::Kind, 70);
        }
        if context_name == "docker-desktop" {
            return (Self::DockerDesktop, 80);
        }
        if version.contains('+') {
            if has_openshift_api {
                return (Self::Openshift, 90);
            }
            return (Self::Custom("custom".to_string()), 10);
        }
        (Self::Unknown, 10)
    }
}

impl fmt::Display for ClusterDistribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ClusterDistribution {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ClusterDistribution {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(match raw {
            Some(s) => Self::from_str_lossy(&s),
            None => Self::Unknown,
        })
    }
}

/// All 12 metric-enabled Kubernetes resource types (`ClusterMetricsResourceType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ClusterMetricsResourceType {
    /// Cluster-wide overview metrics.
    Cluster,
    /// Node metrics.
    Node,
    /// Pod metrics.
    Pod,
    /// Deployment metrics.
    Deployment,
    /// StatefulSet metrics.
    StatefulSet,
    /// Container metrics.
    Container,
    /// Ingress metrics.
    Ingress,
    /// PersistentVolumeClaim metrics.
    PersistentVolumeClaim,
    /// ReplicaSet metrics.
    ReplicaSet,
    /// DaemonSet metrics.
    DaemonSet,
    /// Job metrics.
    Job,
    /// Namespace metrics.
    Namespace,
}

impl ClusterMetricsResourceType {
    /// All 12 metric-enabled resource types in upstream enum order.
    pub const ALL: [Self; 12] = [
        Self::Cluster,
        Self::Node,
        Self::Pod,
        Self::Deployment,
        Self::StatefulSet,
        Self::Container,
        Self::Ingress,
        Self::PersistentVolumeClaim,
        Self::ReplicaSet,
        Self::DaemonSet,
        Self::Job,
        Self::Namespace,
    ];

    /// Returns the exact upstream OpenLens resource type identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cluster => "Cluster",
            Self::Node => "Node",
            Self::Pod => "Pod",
            Self::Deployment => "Deployment",
            Self::StatefulSet => "StatefulSet",
            Self::Container => "Container",
            Self::Ingress => "Ingress",
            Self::PersistentVolumeClaim => "PersistentVolumeClaim",
            Self::ReplicaSet => "ReplicaSet",
            Self::DaemonSet => "DaemonSet",
            Self::Job => "Job",
            Self::Namespace => "Namespace",
        }
    }
}

impl fmt::Display for ClusterMetricsResourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Manual Prometheus service proxy configuration (`ClusterPrometheusPreferences.prometheus`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterPrometheusPreferences {
    /// Namespace hosting the Prometheus service.
    pub namespace: String,
    /// Kubernetes Service name for Prometheus.
    pub service: String,
    /// Service port number.
    pub port: u16,
    /// Optional HTTP path prefix (without leading slash or empty).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub prefix: String,
}

impl ClusterPrometheusPreferences {
    /// Parses OpenLens's `"<namespace>/<service>:<port>[/<prefix>]"` address format.
    pub fn parse_address(address: &str) -> Option<Self> {
        let trimmed = address.trim();
        let (namespace, rest) = trimmed.split_once('/')?;
        if namespace.is_empty()
            || matches!(namespace, "." | "..")
            || namespace
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == ':')
        {
            return None;
        }
        let (service, port_and_prefix) = rest.split_once(':')?;
        if service.is_empty()
            || matches!(service, "." | "..")
            || service.contains('/')
            || service
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == ':')
        {
            return None;
        }
        let (port_str, prefix) = match port_and_prefix.split_once('/') {
            Some((p, pref)) => {
                if pref
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
                {
                    return None;
                }
                let cleaned = pref.trim_start_matches('/');
                if cleaned
                    .split('/')
                    .any(|seg| matches!(seg, "." | ".."))
                {
                    return None;
                }
                (p, cleaned.to_string())
            }
            None => (port_and_prefix, String::new()),
        };
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(Self {
            namespace: namespace.to_string(),
            service: service.to_string(),
            port,
            prefix,
        })
    }

    /// Formats this target as `"<namespace>/<service>:<port>[/<prefix>]"`.
    pub fn to_address(&self) -> String {
        let clean_prefix = self.prefix.trim().trim_start_matches('/');
        if clean_prefix.is_empty() {
            format!("{}/{}:{}", self.namespace, self.service, self.port)
        } else {
            format!(
                "{}/{}:{}/{}",
                self.namespace, self.service, self.port, clean_prefix
            )
        }
    }
}

/// Selected Prometheus provider override (`ClusterPrometheusPreferences.prometheusProvider`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterPrometheusProvider {
    /// Provider identifier (`"lens"`, `"helm"`, `"helm14"`, `"operator"`, `"stacklight"`, or `""` for auto-detect).
    #[serde(
        rename = "type",
        alias = "provider_type",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub provider_type: String,
}

/// Detected Prometheus metadata stored under `ClusterMetadata.prometheus`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterPrometheusMetadata {
    /// Detected or configured provider name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Whether the provider was auto-detected.
    #[serde(
        rename = "autoDetected",
        alias = "auto_detected",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub auto_detected: Option<bool>,
    /// Whether the most recent Prometheus probe succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
}

/// Per-cluster user preferences spanning all 6 Cluster Settings tabs (11 upstream fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPreferences {
    /// Custom cluster display name override (General tab).
    #[serde(
        rename = "clusterName",
        alias = "cluster_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cluster_name: Option<String>,
    /// Custom avatar data URI (`"data:..."`) or background color (General tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Optional legacy icon ordering index.
    #[serde(
        rename = "iconOrder",
        alias = "icon_order",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub icon_order: Option<i32>,
    /// Per-cluster HTTPS proxy URL override (Proxy tab).
    #[serde(
        rename = "httpsProxy",
        alias = "https_proxy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub https_proxy: Option<String>,
    /// Starting working directory for integrated cluster terminals (Terminal tab).
    #[serde(
        rename = "terminalCWD",
        alias = "terminalCwd",
        alias = "terminal_cwd",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_cwd: Option<String>,
    /// Default namespace selected for cluster terminal & views (Terminal tab).
    #[serde(
        rename = "defaultNamespace",
        alias = "default_namespace",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_namespace: Option<String>,
    /// Explicit Prometheus service address override (Metrics tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prometheus: Option<ClusterPrometheusPreferences>,
    /// Explicit Prometheus provider type override (Metrics tab).
    #[serde(
        rename = "prometheusProvider",
        alias = "prometheus_provider",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub prometheus_provider: Option<ClusterPrometheusProvider>,
    /// Resource types whose metric charts are hidden (Metrics tab).
    #[serde(
        rename = "hiddenMetrics",
        alias = "hidden_metrics",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hidden_metrics: Vec<String>,
    /// Container image used for Node Shell sessions (Node Shell tab; defaults to `docker.io/alpine:3.13`).
    #[serde(
        rename = "nodeShellImage",
        alias = "node_shell_image",
        default = "default_node_shell_image",
        deserialize_with = "deserialize_node_shell_image"
    )]
    pub node_shell_image: String,
    /// Optional image pull secret for Node Shell pods (Node Shell tab).
    #[serde(
        rename = "imagePullSecret",
        alias = "image_pull_secret",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub image_pull_secret: Option<String>,
}

impl Default for ClusterPreferences {
    fn default() -> Self {
        Self {
            cluster_name: None,
            icon: None,
            icon_order: None,
            https_proxy: None,
            terminal_cwd: None,
            default_namespace: None,
            prometheus: None,
            prometheus_provider: None,
            hidden_metrics: Vec::new(),
            node_shell_image: default_node_shell_image(),
            image_pull_secret: None,
        }
    }
}

impl ClusterPreferences {
    /// Returns `true` if metrics for the given resource type are hidden.
    pub fn is_metric_hidden(&self, resource: ClusterMetricsResourceType) -> bool {
        self.hidden_metrics
            .iter()
            .any(|item| item.eq_ignore_ascii_case(resource.as_str()))
    }
}

/// Detected metadata persisted alongside a [`ClusterModel`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ClusterMetadata {
    /// Detected Kubernetes server `gitVersion` (e.g. `"v1.31.2+k3s1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Detected cluster fingerprint (`SHA-256(default namespace UID)`).
    #[serde(
        rename = "id",
        alias = "clusterId",
        alias = "cluster_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cluster_id: Option<String>,
    /// Detected Kubernetes distribution.
    #[serde(default, alias = "distro")]
    pub distribution: ClusterDistribution,
    /// Last observed node count.
    #[serde(
        rename = "nodes",
        alias = "nodesCount",
        alias = "nodes_count",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub nodes_count: Option<u32>,
    /// ISO-8601 UTC timestamp when the cluster was last successfully contacted.
    #[serde(
        rename = "lastSeen",
        alias = "last_seen",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_seen: Option<String>,
    /// Detected Prometheus integration status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prometheus: Option<ClusterPrometheusMetadata>,
    /// Additional detector or extension metadata preserved across round-trips.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Persisted Kubernetes cluster model stored in `lens-cluster-store.json`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ClusterModel {
    /// Deterministic MD5 cluster ID (`md5("${kubeConfigPath}:${contextName}")`).
    pub id: ClusterId,
    /// Path to the kubeconfig file containing this context.
    #[serde(
        rename = "kubeConfigPath",
        alias = "kubeconfigPath",
        alias = "kube_config_path"
    )]
    pub kube_config_path: String,
    /// Kubeconfig context name.
    #[serde(rename = "contextName", alias = "context_name")]
    pub context_name: String,
    /// User-configured cluster preferences (all 6 Cluster Settings tabs).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub preferences: ClusterPreferences,
    /// Detected cluster metadata.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ClusterMetadata,
    /// Explicitly configured accessible namespaces (Namespace tab).
    #[serde(
        rename = "accessibleNamespaces",
        alias = "accessible_namespaces",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub accessible_namespaces: Vec<String>,
    /// Arbitrary cluster catalog labels.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub labels: BTreeMap<String, String>,
}

impl ClusterModel {
    /// Constructs a new [`ClusterModel`] deriving its [`ClusterId`] from `kube_config_path` and `context_name`.
    pub fn new(
        kube_config_path: impl Into<String>,
        context_name: impl Into<String>,
    ) -> Self {
        let kube_config_path = kube_config_path.into();
        let context_name = context_name.into();
        let id = ClusterId::from_path_and_context(&kube_config_path, &context_name);
        Self {
            id,
            kube_config_path,
            context_name,
            preferences: ClusterPreferences::default(),
            metadata: ClusterMetadata::default(),
            accessible_namespaces: Vec::new(),
            labels: BTreeMap::new(),
        }
    }

    /// Returns the effective display name (`preferences.cluster_name` if non-empty, else `context_name`).
    pub fn display_name(&self) -> &str {
        self.preferences
            .cluster_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&self.context_name)
    }
}

/// Connection lifecycle phase for a Kubernetes cluster entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterStatusPhase {
    /// Cluster API is reachable and authorized.
    Connected,
    /// Connection handshake / RBAC discovery is in progress.
    Connecting,
    /// Cluster is disconnected (default).
    #[default]
    Disconnected,
    /// Cluster removal is in progress.
    Deleting,
}

impl ClusterStatusPhase {
    /// Returns the exact lowercase OpenLens status phase string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Connecting => "connecting",
            Self::Disconnected => "disconnected",
            Self::Deleting => "deleting",
        }
    }
}

impl fmt::Display for ClusterStatusPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live runtime connection and RBAC state of a Kubernetes cluster (`ClusterState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterState {
    /// Whether the Kubernetes API server responded to health checks.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub online: bool,
    /// Whether initial cluster readiness and discovery completed.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ready: bool,
    /// Whether the cluster is currently disconnected (defaults to `true`).
    #[serde(default = "default_true", deserialize_with = "deserialize_null_true")]
    pub disconnected: bool,
    /// Whether the user has sufficient permissions to access the cluster.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub accessible: bool,
    /// Whether `SelfSubjectAccessReview` confirmed cluster-admin privileges.
    #[serde(
        rename = "isAdmin",
        alias = "is_admin",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub is_admin: bool,
    /// Namespaces accessible to the authenticated user.
    #[serde(
        rename = "allowedNamespaces",
        alias = "allowed_namespaces",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub allowed_namespaces: Vec<String>,
    /// Resource keys permitted by RBAC for sidebar visibility (`"group.name"` or `"name"`).
    #[serde(
        rename = "resourcesToShow",
        alias = "resources_to_show",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub resources_to_show: Vec<String>,
    /// Whether cluster-wide watches are authorized.
    #[serde(
        rename = "isGlobalWatchEnabled",
        alias = "is_global_watch_enabled",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub is_global_watch_enabled: bool,
    /// Derived high-level status phase (defaults to [`ClusterStatusPhase::Disconnected`]).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub phase: ClusterStatusPhase,
}

impl Default for ClusterState {
    fn default() -> Self {
        Self {
            online: false,
            ready: false,
            disconnected: true,
            accessible: false,
            is_admin: false,
            allowed_namespaces: Vec::new(),
            resources_to_show: Vec::new(),
            is_global_watch_enabled: false,
            phase: ClusterStatusPhase::Disconnected,
        }
    }
}

impl ClusterState {
    /// Derives [`ClusterStatusPhase`] using upstream `ClusterManager` precedence:
    /// `deleting` -> `accessible => Connected` -> `!disconnected => Connecting` -> `Disconnected`.
    pub const fn derive_phase(&self, deleting: bool) -> ClusterStatusPhase {
        if deleting {
            ClusterStatusPhase::Deleting
        } else if self.accessible {
            ClusterStatusPhase::Connected
        } else if !self.disconnected {
            ClusterStatusPhase::Connecting
        } else {
            ClusterStatusPhase::Disconnected
        }
    }

    /// Returns `true` when the cluster is accessible and not disconnected (`cluster.available`).
    pub const fn is_available(&self) -> bool {
        self.accessible && !self.disconnected
    }
}

/// Convenience constructor for the built-in `catalog-entity` (`Catalog`, `/catalog`).
pub fn catalog_entity() -> CatalogEntity {
    CatalogEntity::catalog_page_entity()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_id_matches_exact_md5_test_vectors() {
        // Known MD5 of "/home/user/.kube/config:minikube"
        let id = ClusterId::from_path_and_context("/home/user/.kube/config", "minikube");
        assert_eq!(id.as_str().len(), 32);
        assert!(id
            .as_str()
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let expected = format!(
            "{:x}",
            md5::compute(b"/home/user/.kube/config:minikube")
        );
        assert_eq!(id.as_str(), expected);
        // Cross-check against system `md5sum` digest of "/home/user/.kube/config:minikube".
        assert_eq!(id.as_str(), "9dae1105bb959f424176faaac05244ff");

        // Standard vector sanity: md5(":") == 853ae90f0351324bd73ea615e6487517
        let colon_only = ClusterId::from_path_and_context("", "");
        assert_eq!(colon_only.as_str(), "853ae90f0351324bd73ea615e6487517");

        // Deterministic & context-sensitive
        let other = ClusterId::from_path_and_context("/home/user/.kube/config", "prod");
        assert_ne!(id, other);

        // Transparent serde round-trip
        let json = serde_json::to_string(&id).expect("serialize ClusterId");
        assert_eq!(json, "\"9dae1105bb959f424176faaac05244ff\"");
        let parsed: ClusterId = serde_json::from_str(&json).expect("deserialize ClusterId");
        assert_eq!(parsed, id);
    }

    #[test]
    fn registry_builtins_have_three_categories_six_weblinks_and_two_general_entities() {
        let registry = CatalogRegistry::with_builtins();

        // 3 built-in categories
        assert_eq!(registry.categories().len(), 3);
        let weblinks_cat = registry
            .category_by_id(CATEGORY_WEB_LINKS)
            .expect("Web Links category");
        assert_eq!(weblinks_cat.metadata.name, "Web Links");
        assert_eq!(weblinks_cat.metadata.icon, "public");
        assert_eq!(weblinks_cat.spec.kind(), "WebLink");

        let clusters_cat = registry
            .category_by_id(CATEGORY_KUBERNETES_CLUSTERS)
            .expect("Clusters category");
        assert_eq!(clusters_cat.metadata.name, "Clusters");
        assert_eq!(clusters_cat.metadata.icon, "kubernetes");
        assert_eq!(clusters_cat.spec.display_columns.len(), 2);
        assert_eq!(clusters_cat.spec.display_columns[0].id, "distro");
        assert_eq!(clusters_cat.spec.display_columns[0].title, "Distro");
        assert_eq!(clusters_cat.spec.display_columns[0].priority, 30);
        assert_eq!(clusters_cat.spec.display_columns[1].id, "version");
        assert_eq!(clusters_cat.spec.display_columns[1].title, "Version");
        assert_eq!(clusters_cat.spec.display_columns[1].priority, 30);

        let general_cat = registry
            .category_by_id(CATEGORY_GENERAL)
            .expect("General category");
        assert_eq!(general_cat.metadata.name, "General");
        assert_eq!(general_cat.metadata.icon, "settings");

        // 6 verbatim pre-seeded Web Links
        let weblinks = registry.by_kind(CatalogEntityKind::WebLink);
        assert_eq!(weblinks.len(), 6);
        let expected_links = [
            ("lens-website-link", "Lens Website", "https://k8slens.dev"),
            (
                "lens-documentation-link",
                "Lens Documentation",
                "https://docs.k8slens.dev",
            ),
            (
                "lens-forums-link",
                "Lens Forums",
                "https://forums.k8slens.dev",
            ),
            (
                "lens-twitter-link",
                "Lens on Twitter",
                "https://twitter.com/k8slens",
            ),
            (
                "lens-blog-link",
                "Lens Official Blog",
                "https://medium.com/k8slens",
            ),
            (
                "kubernetes-documentation-link",
                "Kubernetes Documentation",
                "https://kubernetes.io/docs/home/",
            ),
        ];
        for (entity, (id, name, url)) in weblinks.iter().zip(expected_links.iter()) {
            assert_eq!(entity.uid(), *id);
            assert_eq!(entity.name(), *name);
            assert_eq!(entity.source(), "local");
            assert_eq!(entity.phase(), "available");
            assert!(entity.is_enabled());
            assert_eq!(entity.status.active, Some(true));
            assert_eq!(
                entity.spec,
                CatalogEntitySpec::WebLink {
                    url: (*url).to_string()
                }
            );
        }

        // 2 built-in General entities
        let general = registry.by_kind(CatalogEntityKind::General);
        assert_eq!(general.len(), 2);
        let catalog = registry
            .get_by_uid(CATALOG_ENTITY_UID)
            .expect("catalog-entity");
        assert_eq!(catalog.name(), "Catalog");
        assert_eq!(catalog.source(), "app");
        assert_eq!(catalog.phase(), "active");
        let welcome = registry
            .get_by_uid(WELCOME_PAGE_ENTITY_UID)
            .expect("welcome-page-entity");
        assert_eq!(welcome.name(), "Welcome Page");
        assert_eq!(welcome.source(), "app");
        assert_eq!(welcome.phase(), "active");

        // Preferences constructor is also available
        let prefs = CatalogEntity::preferences_entity();
        assert_eq!(prefs.uid(), PREFERENCES_ENTITY_UID);
        assert_eq!(prefs.name(), "Preferences");

        // Wildcard and browse return all entities
        assert_eq!(registry.by_category(BROWSE_ALL_CATEGORY_ID).len(), 8);
        assert_eq!(registry.by_category(CATALOG_BROWSE_TAB).len(), 8);
    }

    #[test]
    fn registry_crud_and_search_semantics() {
        let mut registry = CatalogRegistry::with_builtins();

        let mut cluster = ClusterModel::new("/etc/kube/prod.yaml", "prod-eu");
        cluster.preferences.cluster_name = Some("Production EU".to_string());
        cluster.metadata.distribution = ClusterDistribution::Eks;
        cluster.metadata.version = Some("v1.31.1-eks-1".to_string());
        cluster
            .labels
            .insert("env".to_string(), "production".to_string());
        cluster
            .labels
            .insert("region".to_string(), "eu-west-1".to_string());

        let state = ClusterState {
            online: true,
            ready: true,
            disconnected: false,
            accessible: true,
            phase: ClusterStatusPhase::Connected,
            ..Default::default()
        };
        let entity = CatalogEntity::from_cluster(&cluster, Some(&state));
        assert_eq!(entity.display_distro(), Some("eks"));
        assert_eq!(entity.display_kube_version(), Some("v1.31.1-eks-1"));

        let cluster_uid = entity.uid().to_string();
        registry.upsert_entity(entity);

        assert_eq!(registry.by_category(CATEGORY_KUBERNETES_CLUSTERS).len(), 1);
        assert_eq!(registry.search("production connected").len(), 1);
        assert_eq!(registry.search("env=prod").len(), 1);
        assert_eq!(registry.search("env=staging").len(), 0);
        assert_eq!(registry.search("source=app").len(), 2);
        assert_eq!(registry.search("source=app welcome").len(), 1);
        assert_eq!(registry.search("docs.k8slens.dev").len(), 1);
        assert_eq!(
            registry
                .search_in_category(Some(CATEGORY_WEB_LINKS), "documentation")
                .len(),
            2
        );
        assert_eq!(
            registry
                .search_in_category(Some(CATEGORY_KUBERNETES_CLUSTERS), "eks")
                .len(),
            1
        );

        // Upsert updates existing entity without duplicating
        let mut updated = registry.get_by_uid(&cluster_uid).expect("exists").clone();
        updated.metadata.distro = Some("unknown".to_string());
        updated.metadata.kube_version = Some("unknown".to_string());
        assert_eq!(updated.display_distro(), None);
        assert_eq!(updated.display_kube_version(), None);
        registry.upsert_entity(updated);
        assert_eq!(registry.by_category(CATEGORY_KUBERNETES_CLUSTERS).len(), 1);

        // Remove returns entity and drops it
        let removed = registry.remove_entity(&cluster_uid);
        assert!(removed.is_some());
        assert!(registry.get_by_uid(&cluster_uid).is_none());
    }

    #[test]
    fn all_19_distributions_round_trip_and_detect_precedence() {
        assert_eq!(
            ClusterDistribution::ALL_BUILTIN.len(),
            BUILTIN_DISTRIBUTION_COUNT
        );

        for distro in ClusterDistribution::ALL_BUILTIN {
            let serialized = serde_json::to_string(&distro).expect("serialize distro");
            let deserialized: ClusterDistribution =
                serde_json::from_str(&serialized).expect("deserialize distro");
            assert_eq!(deserialized, distro);
            assert_eq!(ClusterDistribution::from_str_lossy(distro.as_str()), distro);
            assert_eq!(
                ClusterDistribution::from_str_lossy(&distro.as_str().to_ascii_uppercase()),
                distro
            );
            assert!(!distro.is_unknown());
        }

        // Custom & Unknown serde
        let custom = ClusterDistribution::Custom("talos".to_string());
        assert_eq!(serde_json::to_string(&custom).unwrap(), "\"talos\"");
        assert_eq!(
            serde_json::from_str::<ClusterDistribution>("\"talos\"").unwrap(),
            custom
        );
        assert_eq!(
            serde_json::from_str::<ClusterDistribution>("\"unknown\"").unwrap(),
            ClusterDistribution::Unknown
        );
        assert_eq!(
            serde_json::from_str::<ClusterDistribution>("null").unwrap(),
            ClusterDistribution::Unknown
        );

        // Detection precedence across all 19 named distros + custom + unknown
        let cases: &[(&str, &str, &str, bool, ClusterDistribution, u16)] = &[
            ("v1.28.0-rancher1", "rancher-desktop", "", false, ClusterDistribution::Rke, 80),
            ("v1.28.0+k3s1", "rancher-desktop", "", false, ClusterDistribution::RancherDesktop, 80),
            ("v1.29.1+k3s1", "default", "", false, ClusterDistribution::K3s, 80),
            ("v1.29.0-gke.1200", "ctx", "", false, ClusterDistribution::Gke, 80),
            ("v1.29.0-eks-1234", "ctx", "", false, ClusterDistribution::Eks, 80),
            ("v1.29.0+IKS", "ctx", "", false, ClusterDistribution::Iks, 80),
            ("v1.29.0", "ctx", "mycluster.hcp.eastus.azmk8s.io", false, ClusterDistribution::Aks, 80),
            ("v1.29.0", "ctx", "abc.k8s.ondigitalocean.com", false, ClusterDistribution::DigitalOcean, 90),
            ("v1.29.0+k0s.0", "ctx", "", false, ClusterDistribution::K0s, 80),
            ("v1.29.0+vmware.1", "ctx", "", false, ClusterDistribution::Vmware, 90),
            ("v1.29.0-mirantis-1", "ctx", "", false, ClusterDistribution::Mirantis, 90),
            ("v1.29.0-aliyun.1", "ctx", "", false, ClusterDistribution::Alibaba, 90),
            ("v1.29.0-CCE.1", "ctx", "", false, ClusterDistribution::Huawei, 90),
            ("v1.29.0-tke.1", "ctx", "", false, ClusterDistribution::Tencent, 90),
            ("v1.29.0", "minikube-dev", "", false, ClusterDistribution::Minikube, 80),
            ("v1.29.0", "microk8s", "", false, ClusterDistribution::Microk8s, 80),
            ("v1.29.0", "kubernetes-admin@kind-dev", "", false, ClusterDistribution::Kind, 70),
            ("v1.29.0", "docker-desktop", "", false, ClusterDistribution::DockerDesktop, 80),
            ("v1.29.0+abcdef", "ctx", "", true, ClusterDistribution::Openshift, 90),
            ("v1.29.0+abcdef", "ctx", "", false, ClusterDistribution::Custom("custom".into()), 10),
            ("v1.29.0", "ctx", "127.0.0.1", false, ClusterDistribution::Unknown, 10),
        ];

        for (ver, ctx, host, ocp, expected_distro, expected_acc) in cases {
            let (detected, acc) = ClusterDistribution::detect(ver, ctx, host, *ocp);
            assert_eq!(detected, *expected_distro, "failed for ({ver}, {ctx}, {host}, {ocp})");
            assert_eq!(acc, *expected_acc, "accuracy mismatch for ({ver}, {ctx}, {host})");
        }
    }

    #[test]
    fn cluster_preferences_node_shell_image_defaults_on_missing_null_and_empty() {
        let default_prefs = ClusterPreferences::default();
        assert_eq!(default_prefs.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);

        let from_empty_obj: ClusterPreferences = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty_obj.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);

        let from_null: ClusterPreferences =
            serde_json::from_str(r#"{"nodeShellImage": null}"#).unwrap();
        assert_eq!(from_null.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);

        let from_blank: ClusterPreferences =
            serde_json::from_str(r#"{"nodeShellImage": "   "}"#).unwrap();
        assert_eq!(from_blank.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);

        let from_custom: ClusterPreferences =
            serde_json::from_str(r#"{"nodeShellImage": "busybox:1.36", "terminalCWD": "/work"}"#)
                .unwrap();
        assert_eq!(from_custom.node_shell_image, "busybox:1.36");
        assert_eq!(from_custom.terminal_cwd.as_deref(), Some("/work"));

        // Prometheus address parse/format
        let prom = ClusterPrometheusPreferences::parse_address("monitoring/prom-svc:9090/prom")
            .expect("valid prom address");
        assert_eq!(prom.namespace, "monitoring");
        assert_eq!(prom.service, "prom-svc");
        assert_eq!(prom.port, 9090);
        assert_eq!(prom.prefix, "prom");
        assert_eq!(prom.to_address(), "monitoring/prom-svc:9090/prom");
        assert!(ClusterPrometheusPreferences::parse_address("bad-address").is_none());
        assert!(ClusterPrometheusPreferences::parse_address("ns/svc:0").is_none());
    }

    #[test]
    fn cluster_state_defaults_and_phase_derivation() {
        let mut state = ClusterState::default();
        assert!(state.disconnected);
        assert!(!state.online);
        assert!(!state.accessible);
        assert_eq!(state.phase, ClusterStatusPhase::Disconnected);
        assert_eq!(state.derive_phase(false), ClusterStatusPhase::Disconnected);
        assert_eq!(state.derive_phase(true), ClusterStatusPhase::Deleting);
        assert!(!state.is_available());

        state.disconnected = false;
        assert_eq!(state.derive_phase(false), ClusterStatusPhase::Connecting);

        state.accessible = true;
        assert_eq!(state.derive_phase(false), ClusterStatusPhase::Connected);
        assert!(state.is_available());
        // Deleting always wins
        assert_eq!(state.derive_phase(true), ClusterStatusPhase::Deleting);
    }

    #[test]
    fn weblink_model_defaults_blank_name_to_url() {
        let link = WebLinkModel::new("   ", "https://example.org/docs");
        assert!(!link.id.is_empty());
        assert_eq!(link.name, "https://example.org/docs");
        assert_eq!(link.url, "https://example.org/docs");

        let named = WebLinkModel::new("Example", "https://example.org");
        assert_eq!(named.name, "Example");
        assert_ne!(link.id, named.id);
    }

    #[test]
    fn catalog_entity_serde_round_trip_and_cluster_icon_mapping() {
        // General entity round-trip
        let catalog_ent = catalog_entity();
        let json = serde_json::to_string(&catalog_ent).expect("serialize general");
        let parsed: CatalogEntity = serde_json::from_str(&json).expect("deserialize general");
        assert_eq!(parsed, catalog_ent);

        // WebLink entity round-trip
        let link_ent = CatalogEntity::from_weblink(&default_weblinks()[0], "local");
        let link_json = serde_json::to_string(&link_ent).expect("serialize weblink");
        let parsed_link: CatalogEntity =
            serde_json::from_str(&link_json).expect("deserialize weblink");
        assert_eq!(parsed_link, link_ent);

        // Cluster entity with data-URI icon vs background color icon
        let mut cluster = ClusterModel::new("/etc/kube/config", "dev");
        cluster.preferences.icon = Some("data:image/png;base64,AAAA".to_string());
        let data_icon_ent = CatalogEntity::from_cluster(&cluster, None);
        if let CatalogEntitySpec::KubernetesCluster(ref spec) = data_icon_ent.spec {
            assert_eq!(
                spec.icon.as_ref().and_then(|i| i.src.as_deref()),
                Some("data:image/png;base64,AAAA")
            );
            assert_eq!(spec.icon.as_ref().and_then(|i| i.background.as_deref()), None);
        } else {
            panic!("expected KubernetesCluster spec");
        }
        let cluster_json = serde_json::to_string(&data_icon_ent).expect("serialize cluster");
        let parsed_cluster: CatalogEntity =
            serde_json::from_str(&cluster_json).expect("deserialize cluster");
        assert_eq!(parsed_cluster, data_icon_ent);

        cluster.preferences.icon = Some("#3d90ce".to_string());
        let bg_icon_ent = CatalogEntity::from_cluster(&cluster, None);
        if let CatalogEntitySpec::KubernetesCluster(ref spec) = bg_icon_ent.spec {
            assert_eq!(
                spec.icon.as_ref().and_then(|i| i.background.as_deref()),
                Some("#3d90ce")
            );
            assert_eq!(spec.icon.as_ref().and_then(|i| i.src.as_deref()), None);
        } else {
            panic!("expected KubernetesCluster spec");
        }

        // Canonical path fallback on nonexistent file matches pure from_path_and_context
        let missing = Path::new("/nonexistent/kh-core-test/kubeconfig");
        assert_eq!(
            ClusterId::from_canonical_path_and_context(missing, "ctx"),
            ClusterId::from_path_and_context(missing, "ctx")
        );
    }

    #[test]
    fn from_cluster_derives_phase_on_upstream_state_deleting_precedence_and_blank_icon() {
        let mut model = ClusterModel::new("/etc/kube/config", "prod-ctx");
        model.preferences.icon = Some("   ".to_string());

        // 1. Upstream ClusterState JSON has no `phase` key -> derives Connected & active=Some(true)
        let upstream_connected_json = r#"{
            "online": true,
            "disconnected": false,
            "accessible": true,
            "ready": true,
            "isAdmin": true,
            "allowedNamespaces": ["default"],
            "resourcesToShow": ["pods"],
            "isGlobalWatchEnabled": true
        }"#;
        let connected_state: ClusterState =
            serde_json::from_str(upstream_connected_json).expect("parse upstream state");
        let ent_connected = CatalogEntity::from_cluster(&model, Some(&connected_state));
        assert_eq!(ent_connected.status.phase, "connected");
        assert!(ent_connected.status.enabled);
        assert_eq!(ent_connected.status.active, Some(true));
        if let CatalogEntitySpec::KubernetesCluster(ref spec) = ent_connected.spec {
            assert_eq!(spec.icon, None, "whitespace-only icon must normalize to None");
        } else {
            panic!("expected KubernetesCluster spec");
        }

        // 2. Upstream connecting JSON (`disconnected: false, accessible: false`, no `phase`)
        let connecting_state: ClusterState =
            serde_json::from_str(r#"{"disconnected": false, "accessible": false}"#)
                .expect("parse connecting state");
        let ent_connecting = CatalogEntity::from_cluster(&model, Some(&connecting_state));
        assert_eq!(ent_connecting.status.phase, "connecting");
        assert!(ent_connecting.status.enabled);
        assert_eq!(ent_connecting.status.active, Some(false));

        // 3. Deleting precedence wins over accessible/disconnected and forces enabled=false, active=Some(false)
        let deleting_state = ClusterState {
            accessible: true,
            disconnected: false,
            phase: ClusterStatusPhase::Deleting,
            ..Default::default()
        };
        let ent_deleting = CatalogEntity::from_cluster(&model, Some(&deleting_state));
        assert_eq!(ent_deleting.status.phase, "deleting");
        assert!(!ent_deleting.status.enabled);
        assert_eq!(ent_deleting.status.active, Some(false));

        // 4. Explicit manual phase with default disconnected=true preserves Connecting
        let manual_connecting = ClusterState {
            phase: ClusterStatusPhase::Connecting,
            ..Default::default()
        };
        let ent_manual = CatalogEntity::from_cluster(&model, Some(&manual_connecting));
        assert_eq!(ent_manual.status.phase, "connecting");
        assert!(ent_manual.status.enabled);
        assert_eq!(ent_manual.status.active, Some(false));
    }

    #[test]
    fn explicit_json_nulls_strict_prometheus_address_and_custom_distro_whitespace() {
        // 1. Explicit JSON nulls on ClusterPreferences & ClusterModel & ClusterState
        let prefs: ClusterPreferences = serde_json::from_str(
            r#"{"hiddenMetrics": null, "nodeShellImage": null, "prometheus": {"namespace": "mon", "service": "prom", "port": 9090, "prefix": null}}"#,
        )
        .expect("parse prefs with nulls");
        assert!(prefs.hidden_metrics.is_empty());
        assert_eq!(prefs.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);
        assert_eq!(prefs.prometheus.unwrap().prefix, "");

        let model: ClusterModel = serde_json::from_str(
            r#"{
                "id": "id1",
                "kubeConfigPath": "/etc/kube",
                "contextName": "ctx",
                "preferences": null,
                "metadata": null,
                "accessibleNamespaces": null,
                "labels": null
            }"#,
        )
        .expect("parse cluster model with nulls");
        assert_eq!(model.preferences.node_shell_image, DEFAULT_NODE_SHELL_IMAGE);
        assert!(model.accessible_namespaces.is_empty());
        assert!(model.labels.is_empty());

        let state: ClusterState = serde_json::from_str(
            r#"{"disconnected": null, "allowedNamespaces": null, "resourcesToShow": null, "phase": null}"#,
        )
        .expect("parse cluster state with nulls");
        assert!(state.disconnected);
        assert_eq!(state.phase, ClusterStatusPhase::Disconnected);

        // 2. Strict Prometheus address validation rejects +9090, internal whitespace, ':' in namespace,
        //    control characters, dot/dot-dot traversal segments, and whitespace inside prefix
        for bad in [
            "monitoring/prom:+9090",
            "monitoring/prom:-9090",
            "mon itoring/prom svc:9090",
            "monitoring/prom svc:9090",
            "http:ns/svc:9090",
            "monitoring/prom:9090:80",
            "monitoring/prom: 9090",
            "mon\0itoring/prom:9090",
            "monitoring/prom\x07:9090",
            "monitoring/prom:9090/foo\0bar",
            "../prom:9090",
            "./prom:9090",
            "monitoring/..:9090",
            "monitoring/.:9090",
            "monitoring/prom:9090/../../secrets",
            "monitoring/prom:9090/a/./b",
            "monitoring/prom:9090/bad path",
            "monitoring/prom:9090/ leading",
        ] {
            assert_eq!(
                ClusterPrometheusPreferences::parse_address(bad),
                None,
                "expected parse_address({bad:?}) to return None"
            );
        }
        let valid = ClusterPrometheusPreferences::parse_address("  monitoring/prom:9090/metrics  ")
            .expect("valid outer-trimmed address");
        assert_eq!(valid.namespace, "monitoring");
        assert_eq!(valid.service, "prom");
        assert_eq!(valid.port, 9090);
        assert_eq!(valid.prefix, "metrics");

        let valid_basic =
            ClusterPrometheusPreferences::parse_address("monitoring/prometheus-k8s:9090")
                .expect("valid basic address");
        assert_eq!(valid_basic.namespace, "monitoring");
        assert_eq!(valid_basic.service, "prometheus-k8s");
        assert_eq!(valid_basic.port, 9090);
        assert_eq!(valid_basic.prefix, "");

        let valid_nested =
            ClusterPrometheusPreferences::parse_address("monitoring/prom:9090/a/b/c")
                .expect("valid nested prefix address");
        assert_eq!(valid_nested.prefix, "a/b/c");

        // 3. ClusterDistribution::Custom("   ") normalizes to "custom" and round-trips identically to Custom("")
        let blank_custom = ClusterDistribution::Custom("   ".to_string());
        let empty_custom = ClusterDistribution::Custom(String::new());
        assert_eq!(blank_custom.as_str(), "custom");
        assert_eq!(blank_custom.as_str(), empty_custom.as_str());
        let rt: ClusterDistribution =
            serde_json::from_str(&serde_json::to_string(&blank_custom).unwrap()).unwrap();
        assert_eq!(rt, ClusterDistribution::Custom("custom".to_string()));
    }

    #[test]
    fn search_supports_equals_in_urls_names_prefixed_labels_and_full_unicode_casefold() {
        let mut registry = CatalogRegistry::empty();

        // WebLink with query parameters containing '='
        let grafana = WebLinkModel::with_id(
            "grafana-link",
            "Grafana Dashboard",
            "https://grafana.internal/d/abc?orgId=1&var-env=prod",
        );
        registry.upsert_entity(CatalogEntity::from_weblink(&grafana, "local"));

        // Cluster whose name contains '=', has a prefixed K8s label, and Unicode text
        let mut cluster = ClusterModel::new("/etc/kube/eu.yaml", "eu-ctx");
        cluster.preferences.cluster_name = Some("env=staging-cluster München Übersicht Москва".to_string());
        cluster.labels.insert(
            "app.kubernetes.io/part-of".to_string(),
            "kube-horizon".to_string(),
        );
        cluster.labels.insert("env".to_string(), "production".to_string());
        registry.upsert_entity(CatalogEntity::from_cluster(&cluster, None));

        // 1. WebLink URL query params containing '='
        assert_eq!(registry.search("orgId=1").len(), 1);
        assert_eq!(
            registry
                .search("https://grafana.internal/d/abc?orgId=1&var-env=prod")
                .len(),
            1
        );

        // 2. Entity name containing '='
        assert_eq!(registry.search("env=staging-cluster").len(), 1);

        // 3. Prefixed K8s label substring with '='
        assert_eq!(registry.search("part-of=kube-horizon").len(), 1);

        // 4. Non-matching '=' query still returns 0
        assert_eq!(registry.search("env=qa-nonexistent").len(), 0);

        // 5. Non-ASCII Unicode case-insensitive search (German umlauts + Cyrillic)
        assert_eq!(registry.search("münchen").len(), 1);
        assert_eq!(registry.search("MÜNCHEN").len(), 1);
        assert_eq!(registry.search("übersicht").len(), 1);
        assert_eq!(registry.search("ÜBERSICHT").len(), 1);
        assert_eq!(registry.search("москва").len(), 1);
        assert_eq!(registry.search("МОСКВА").len(), 1);
    }
}
