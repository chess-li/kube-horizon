//! Helm release lifecycle (`helm ls`, `get values/notes/manifest`, `history`,
//! `install`, `upgrade`, `rollback`, `uninstall`), manifest resource extraction,
//! and StatefulSet PVC uninstall warning detection.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use kh_core::{SemVer, TemplateError, parse_k8s_yaml_documents};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::env::{
    DEFAULT_MAX_OUTPUT_BYTES, HelmConfig, TempValuesFile, collect_config_url_secrets, exec_helm,
    validate_chart_ref, validate_existing_release_name, validate_namespace, validate_path_arg,
    validate_release_name, validate_repo_name, validate_version,
};
use crate::error::{
    HelmError, extract_single_url_secrets, has_scheme_prefix, redact_literal_secrets,
    redact_single_url, redact_urls_and_secrets,
};
use crate::repos::best_effort_repo_secrets;

/// Kubernetes Secret `type` used by Helm v3 storage driver for release metadata.
pub const HELM_RELEASE_SECRET_TYPE: &str = "helm.sh/release.v1";

/// Verbatim OpenLens warning displayed when uninstalling a Helm release containing a `StatefulSet`.
pub const STATEFULSET_PVC_UNINSTALL_WARNING: &str =
    "Note: StatefulSet Volumes won't be deleted automatically";

/// Maximum concurrent per-namespace `helm ls` subprocesses (matching upstream OpenLens).
const MAX_CONCURRENT_NAMESPACE_LISTS: usize = 5;

/// Maximum recursive flattening depth for Kubernetes `List` manifests.
const MAX_LIST_FLATTEN_DEPTH: usize = 8;

/// Returns `true` iff `secret_type` is a Helm v3 release storage Secret type
/// (`"helm.sh/release.v1"`).
///
/// Upstream OpenLens watches cluster `Secret` resources matching Helm release secrets to
/// reactively refresh the Helm Releases table. Exact comparison against
/// [`HELM_RELEASE_SECRET_TYPE`] avoids false positives on arbitrary secret types.
#[must_use]
pub fn is_helm_release_secret(secret_type: &str) -> bool {
    secret_type == HELM_RELEASE_SECRET_TYPE
}

/// All 9 Helm v3 release status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelmReleaseStatus {
    /// Release is deployed and healthy.
    Deployed,
    /// Release has been uninstalled (retained with `--keep-history`).
    Uninstalled,
    /// Historical revision superseded by a newer revision.
    Superseded,
    /// Last install/upgrade/rollback failed.
    Failed,
    /// Release is currently being uninstalled.
    Uninstalling,
    /// Release install is in progress.
    PendingInstall,
    /// Release upgrade is in progress.
    PendingUpgrade,
    /// Release rollback is in progress.
    PendingRollback,
    /// Unknown or unrecognized status string.
    Unknown,
}

impl HelmReleaseStatus {
    /// Parses a Helm status string case-insensitively, mapping unrecognized values to [`Self::Unknown`].
    #[must_use]
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "deployed" => Self::Deployed,
            "uninstalled" => Self::Uninstalled,
            "superseded" => Self::Superseded,
            "failed" => Self::Failed,
            "uninstalling" => Self::Uninstalling,
            "pending-install" => Self::PendingInstall,
            "pending-upgrade" => Self::PendingUpgrade,
            "pending-rollback" => Self::PendingRollback,
            _ => Self::Unknown,
        }
    }

    /// Returns the canonical lowercase Helm CLI / JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployed => "deployed",
            Self::Uninstalled => "uninstalled",
            Self::Superseded => "superseded",
            Self::Failed => "failed",
            Self::Uninstalling => "uninstalling",
            Self::PendingInstall => "pending-install",
            Self::PendingUpgrade => "pending-upgrade",
            Self::PendingRollback => "pending-rollback",
            Self::Unknown => "unknown",
        }
    }

    /// Returns the capitalized OpenLens UI display label for this release status.
    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Deployed => "Deployed",
            Self::Uninstalled => "Uninstalled",
            Self::Superseded => "Superseded",
            Self::Failed => "Failed",
            Self::Uninstalling => "Uninstalling",
            Self::PendingInstall => "Pending-install",
            Self::PendingUpgrade => "Pending-upgrade",
            Self::PendingRollback => "Pending-rollback",
            Self::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for HelmReleaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HelmReleaseStatus {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_str_lossy(s))
    }
}

impl<'de> Deserialize<'de> for HelmReleaseStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        Ok(opt
            .as_deref()
            .map_or(Self::Unknown, Self::from_str_lossy))
    }
}

/// Summary row for a single installed Helm release (`helm ls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmReleaseSummary {
    /// Release name.
    pub name: String,
    /// Release namespace.
    pub namespace: String,
    /// Current revision number.
    pub revision: u32,
    /// Last updated timestamp string emitted by Helm.
    pub updated: String,
    /// Current release lifecycle status.
    pub status: HelmReleaseStatus,
    /// Raw Helm chart identifier (e.g. `"kube-prometheus-stack-56.0.0"`).
    pub chart: String,
    /// Extracted chart name (e.g. `"kube-prometheus-stack"`).
    pub chart_name: String,
    /// Extracted chart version (e.g. `"56.0.0"`).
    pub chart_version: String,
    /// Upstream application version.
    pub app_version: String,
}

/// Kubernetes resource managed by a Helm release, extracted from `helm get manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKubeResource {
    /// Resource `apiVersion` (e.g. `"apps/v1"`, `"v1"`).
    pub api_version: String,
    /// Resource `kind` (e.g. `"Deployment"`, `"StatefulSet"`, `"ClusterRole"`).
    pub kind: String,
    /// Resource `metadata.name`.
    pub name: String,
    /// Effective namespace (`None` for cluster-scoped kinds without explicit namespace).
    pub namespace: Option<String>,
}

/// Full details of a Helm release (`helm get values`, `notes`, `manifest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmReleaseDetails {
    /// Release name.
    pub name: String,
    /// Release namespace.
    pub namespace: String,
    /// YAML values (user-supplied overrides only, or merged computed values when `!user_supplied_only`).
    pub values_yaml: String,
    /// Whether `values_yaml` contains only user-supplied values (`true`) or all computed values (`false`).
    pub user_supplied_only: bool,
    /// Release `NOTES.txt` output (with optional leading `NOTES:\n` header stripped).
    pub notes: String,
    /// Raw multi-document YAML manifest returned by `helm get manifest`.
    pub manifest: String,
    /// Deduplicated flat list of managed Kubernetes resources extracted from `manifest`.
    pub resources: Vec<ManagedKubeResource>,
    /// Managed Kubernetes resources grouped by `kind` for Details Drawer links.
    pub grouped_resources: BTreeMap<String, Vec<ManagedKubeResource>>,
    /// `true` if any managed resource has `kind == "StatefulSet"` (triggers [`STATEFULSET_PVC_UNINSTALL_WARNING`]).
    pub has_stateful_set: bool,
}

/// Historical revision entry from `helm history` (returned newest-first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmReleaseRevision {
    /// Monotonically increasing revision number.
    pub revision: u32,
    /// Revision timestamp string.
    pub updated: String,
    /// Status of this revision.
    pub status: HelmReleaseStatus,
    /// Raw Helm chart identifier (e.g. `"nginx-15.1.0"`).
    pub chart: String,
    /// Extracted chart name.
    pub chart_name: String,
    /// Extracted chart version.
    pub chart_version: String,
    /// Upstream application version.
    pub app_version: String,
    /// Helm revision description (e.g. `"Install complete"`, `"Rollback to 1"`).
    pub description: String,
}

/// Request payload for installing a Helm chart (`helm install`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallChartReq {
    /// Chart reference (`"repo/chart"`, OCI URL, HTTPS URL, local dir, or `.tgz` path).
    pub chart: String,
    /// Optional release name (validated <= 50 chars). When `None`, passes `--generate-name`.
    pub name: Option<String>,
    /// Target Kubernetes namespace.
    pub namespace: String,
    /// Optional chart version (`--version`).
    pub version: Option<String>,
    /// Optional YAML values written to an isolated `0o600` temp file (`--values`).
    pub values_yaml: Option<String>,
    /// Create target namespace if it does not exist (`--create-namespace`).
    pub create_namespace: bool,
}

impl fmt::Debug for InstallChartReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallChartReq")
            .field("chart", &redact_single_url(&self.chart))
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .field("version", &self.version)
            .field("values_yaml", &self.values_yaml)
            .field("create_namespace", &self.create_namespace)
            .finish()
    }
}

/// Parsed output from `helm install`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmInstallResult {
    /// Installed (or auto-generated) release name.
    pub release_name: String,
    /// Namespace where the release was installed.
    pub namespace: String,
    /// Initial revision number if reported in stdout.
    pub revision: Option<u32>,
    /// Reported release status if present in stdout.
    pub status: Option<HelmReleaseStatus>,
    /// Extracted `NOTES:` section text.
    pub notes: String,
    /// Complete raw stdout from `helm install` (for `"Show Notes"` log dialog parity).
    pub raw_output: String,
}

/// Request payload for upgrading a Helm release or saving inline YAML values (`helm upgrade`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReleaseReq {
    /// Existing release name.
    pub release_name: String,
    /// Namespace containing the release.
    pub namespace: String,
    /// Chart reference (`"repo/chart"`, local dir, `.tgz`, or `oci://...`).
    ///
    /// When `None` (inline Values save from the Release Details drawer),
    /// [`crate::HelmService::upgrade_release`] automatically resolves `"<repo>/<chart_name>"`
    /// and the current chart version from `list_releases` + configured repository indexes.
    pub chart: Option<String>,
    /// Optional target chart version (`--version`).
    pub version: Option<String>,
    /// Optional YAML values written to an isolated `0o600` temp file (`--values`).
    pub values_yaml: Option<String>,
    /// Pass `--reuse-values` (mutually exclusive with `reset_values`).
    pub reuse_values: bool,
    /// Pass `--reset-values` (mutually exclusive with `reuse_values`).
    pub reset_values: bool,
}

impl fmt::Debug for UpgradeReleaseReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_chart = self.chart.as_deref().map(redact_single_url);
        f.debug_struct("UpgradeReleaseReq")
            .field("release_name", &self.release_name)
            .field("namespace", &self.namespace)
            .field("chart", &redacted_chart)
            .field("version", &self.version)
            .field("values_yaml", &self.values_yaml)
            .field("reuse_values", &self.reuse_values)
            .field("reset_values", &self.reset_values)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Chart Name / Version Splitting & Cluster-Scoped Kind Rules
// ---------------------------------------------------------------------------

/// Splits a combined Helm `chart` string (e.g. `"kube-prometheus-stack-56.0.0"`,
/// `"cert-manager-v1.14.2"`, `"my-chart-1.0.0-alpha.1+build.123"`, `"app-v1beta1-1.2.3-beta.1"`)
/// into `(chart_name, chart_version)`.
#[must_use]
pub fn split_chart_name_and_version(chart: &str) -> (String, String) {
    if chart.is_empty() {
        return (String::new(), String::new());
    }

    // Pass 1: Rightmost hyphen followed by strict SemVer 2.0.0 (`[vV]?MAJOR.MINOR.PATCH[-pre][+build]`).
    for (idx, _) in chart.rmatch_indices('-') {
        if idx == 0 {
            continue;
        }
        let candidate = &chart[idx + 1..];
        if SemVer::parse(candidate).is_some() {
            return (chart[..idx].to_string(), candidate.to_string());
        }
    }

    // Pass 1b: Rightmost hyphen followed by strict 3-part numeric core (no leading zeros in
    // MAJOR/MINOR/PATCH) with lenient prerelease/build (handles leading-zero numeric prereleases
    // like `my-chart-1.0.0-2024.01.01` and `my-chart-1.0.0-01`).
    for (idx, _) in chart.rmatch_indices('-') {
        if idx == 0 {
            continue;
        }
        let candidate = &chart[idx + 1..];
        if is_dotted_numeric_version(candidate, 3, true) {
            return (chart[..idx].to_string(), candidate.to_string());
        }
    }

    // Pass 1c: Rightmost hyphen followed by lenient 3-part version (allowing leading zeros in core,
    // e.g. `my-chart-01.02.03`).
    for (idx, _) in chart.rmatch_indices('-') {
        if idx == 0 {
            continue;
        }
        let candidate = &chart[idx + 1..];
        if is_dotted_numeric_version(candidate, 3, false) {
            return (chart[..idx].to_string(), candidate.to_string());
        }
    }

    // Pass 2: Rightmost hyphen followed by 2-part version (`[vV]?MAJOR.MINOR[-pre][+build]`).
    for (idx, _) in chart.rmatch_indices('-') {
        if idx == 0 {
            continue;
        }
        let candidate = &chart[idx + 1..];
        if is_dotted_numeric_version(candidate, 2, false) {
            return (chart[..idx].to_string(), candidate.to_string());
        }
    }

    // Pass 3: Tightened fallback matching `[vV]?\d+[0-9A-Za-z.+]*` ONLY when the token contains
    // NO `-` (so versionless `my-v1beta1-operator` stays intact, while `my-chart-1a` splits).
    for (idx, _) in chart.rmatch_indices('-') {
        if idx == 0 {
            continue;
        }
        let candidate = &chart[idx + 1..];
        if is_fallback_version_token(candidate) {
            return (chart[..idx].to_string(), candidate.to_string());
        }
    }

    (chart.to_string(), String::new())
}

fn is_dotted_numeric_version(s: &str, expected_parts: usize, strict_core: bool) -> bool {
    let stripped = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    if stripped.is_empty() {
        return false;
    }

    let (without_build, build) = match stripped.split_once('+') {
        Some((head, b)) => (head, Some(b)),
        None => (stripped, None),
    };
    if let Some(b) = build
        && (b.is_empty()
            || !b
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.'))
    {
        return false;
    }

    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    if let Some(p) = pre
        && (p.is_empty()
            || !p
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.'))
    {
        return false;
    }

    let mut count = 0usize;
    for part in core.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if strict_core && part.len() > 1 && part.starts_with('0') {
            return false;
        }
        count += 1;
    }
    count == expected_parts
}

fn is_fallback_version_token(s: &str) -> bool {
    let stripped = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    let bytes = stripped.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+'))
}

/// Returns `true` for canonical cluster-scoped Kubernetes resource `Kind` names.
///
/// Cluster-scoped resources do not inherit the Helm release's namespace when
/// `metadata.namespace` is omitted in rendered manifests.
#[must_use]
pub fn is_cluster_scoped_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Namespace"
            | "Node"
            | "PersistentVolume"
            | "ComponentStatus"
            | "ClusterRole"
            | "ClusterRoleBinding"
            | "StorageClass"
            | "CSIDriver"
            | "CSINode"
            | "VolumeAttachment"
            | "IngressClass"
            | "ClusterCIDR"
            | "PriorityClass"
            | "RuntimeClass"
            | "MutatingWebhookConfiguration"
            | "ValidatingWebhookConfiguration"
            | "ValidatingAdmissionPolicy"
            | "ValidatingAdmissionPolicyBinding"
            | "CustomResourceDefinition"
            | "APIService"
            | "FlowSchema"
            | "PriorityLevelConfiguration"
            | "PodSecurityPolicy"
            | "CertificateSigningRequest"
            | "ClusterTrustBundle"
    )
}

// ---------------------------------------------------------------------------
// Manifest Resource Extraction (`kh_core::parse_k8s_yaml_documents` + `List` flattening)
// ---------------------------------------------------------------------------

fn manifest_fallback_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_documents: 2_048,
            max_nodes: 500_000,
            max_events: 2_000_000,
            max_anchors: 10_000,
            max_aliases: 20_000,
            max_total_scalar_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_merge_keys: 5_000,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 250_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        strict_booleans: true,
        with_snippet: false,
    }
}

/// Extracts deduplicated [`ManagedKubeResource`] entries from a Helm release manifest.
///
/// Uses [`kh_core::parse_k8s_yaml_documents`] as the primary parser, flattens Kubernetes
/// `kind: List` / `*List` `items` arrays, handles Helm-specific empty/null docs, metadata-less
/// `List` manifests, and >2 MiB manifests cleanly, while rejecting malformed YAML syntax with
/// [`HelmError::ManifestParse`].
pub fn extract_manifest_resources(
    manifest: &str,
    release_namespace: &str,
) -> Result<Vec<ManagedKubeResource>, HelmError> {
    if manifest.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut resources = Vec::new();
    let mut seen: HashSet<(String, String, Option<String>, String)> = HashSet::new();

    match parse_k8s_yaml_documents(manifest) {
        Ok(docs) => {
            for doc in docs {
                collect_resources_from_value(
                    &doc.value,
                    release_namespace,
                    &mut resources,
                    &mut seen,
                    0,
                )?;
            }
            Ok(resources)
        }
        Err(TemplateError::EmptyManifest) => Ok(Vec::new()),
        Err(
            TemplateError::YamlParse(_)
            | TemplateError::NonMappingDocument { .. }
            | TemplateError::MissingField { .. }
            | TemplateError::InvalidField { .. }
            | TemplateError::InputTooLarge { .. },
        ) => {
            if manifest.len() > DEFAULT_MAX_OUTPUT_BYTES {
                return Err(HelmError::ManifestParse(format!(
                    "manifest length {} exceeds limit of {DEFAULT_MAX_OUTPUT_BYTES} bytes",
                    manifest.len()
                )));
            }

            let values: Vec<Value> =
                serde_saphyr::from_multiple_with_options(manifest, manifest_fallback_options())
                    .map_err(|err| HelmError::ManifestParse(err.without_snippet().to_string()))?;

            for val in values {
                if val.is_null() {
                    continue;
                }
                if !val.is_object() {
                    return Err(HelmError::ManifestParse(
                        "manifest document must be a YAML mapping/object".to_string(),
                    ));
                }
                collect_resources_from_value(&val, release_namespace, &mut resources, &mut seen, 0)?;
            }

            Ok(resources)
        }
    }
}

fn collect_resources_from_value(
    value: &Value,
    release_namespace: &str,
    out: &mut Vec<ManagedKubeResource>,
    seen: &mut HashSet<(String, String, Option<String>, String)>,
    depth: usize,
) -> Result<(), HelmError> {
    if depth > MAX_LIST_FLATTEN_DEPTH {
        return Err(HelmError::ManifestParse(
            "nested Kubernetes List depth exceeded maximum limit".to_string(),
        ));
    }

    let Some(obj) = value.as_object() else {
        return Ok(());
    };

    let kind_opt = obj
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Flatten Kubernetes `kind: List` / `*List` wrappers (including `items: null` or omitted `items`).
    let is_list_wrapper = match kind_opt {
        Some("List") => true,
        Some(k) if k.ends_with("List") && obj.contains_key("items") => true,
        None => obj.get("items").and_then(Value::as_array).is_some(),
        _ => false,
    };

    if is_list_wrapper {
        if let Some(items) = obj.get("items").and_then(Value::as_array) {
            for item in items {
                collect_resources_from_value(item, release_namespace, out, seen, depth + 1)?;
            }
        }
        return Ok(());
    }

    let Some(kind) = kind_opt else {
        return Ok(());
    };

    let Some(meta) = obj.get("metadata").and_then(Value::as_object) else {
        return Ok(());
    };

    let Some(name) = meta
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };

    let api_version = obj
        .get("apiVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let explicit_ns = meta
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let effective_ns = if explicit_ns.is_some() {
        explicit_ns
    } else if is_cluster_scoped_kind(kind) || release_namespace.is_empty() {
        None
    } else {
        Some(release_namespace.to_string())
    };

    let dedup_key = (
        api_version.clone(),
        kind.to_string(),
        effective_ns.clone(),
        name.to_string(),
    );
    if seen.insert(dedup_key) {
        out.push(ManagedKubeResource {
            api_version,
            kind: kind.to_string(),
            name: name.to_string(),
            namespace: effective_ns,
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Subprocess Operations (`helm ls`, `get`, `history`, `install`, `upgrade`, `rollback`, `uninstall`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RawHelmListEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    namespace: String,
    #[serde(default, deserialize_with = "deserialize_u32_flexible")]
    revision: u32,
    #[serde(default)]
    updated: String,
    #[serde(default = "default_unknown_status")]
    status: HelmReleaseStatus,
    #[serde(default)]
    chart: String,
    #[serde(default)]
    app_version: String,
}

#[derive(Debug, Deserialize)]
struct RawHelmHistoryEntry {
    #[serde(default, deserialize_with = "deserialize_u32_flexible")]
    revision: u32,
    #[serde(default)]
    updated: String,
    #[serde(default = "default_unknown_status")]
    status: HelmReleaseStatus,
    #[serde(default)]
    chart: String,
    #[serde(default)]
    app_version: String,
    #[serde(default)]
    description: String,
}

const fn default_unknown_status() -> HelmReleaseStatus {
    HelmReleaseStatus::Unknown
}

fn deserialize_u32_flexible<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    struct FlexibleU32Visitor;

    impl Visitor<'_> for FlexibleU32Visitor {
        type Value = u32;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a u32 integer or decimal string")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            u32::try_from(v).map_err(|_| E::custom(format!("revision {v} overflows u32")))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            u32::try_from(v).map_err(|_| E::custom(format!("revision {v} out of u32 range")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            trimmed
                .parse::<u32>()
                .map_err(|_| E::custom(format!("invalid revision string `{v}`")))
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }
    }

    deserializer.deserialize_any(FlexibleU32Visitor)
}

fn parse_helm_ls_json(stdout: &str) -> Result<Vec<HelmReleaseSummary>, HelmError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let raw_list: Vec<RawHelmListEntry> = serde_json::from_str(trimmed)
        .map_err(|err| HelmError::JsonParse(format!("invalid `helm ls` JSON: {err}")))?;

    Ok(raw_list
        .into_iter()
        .map(|entry| {
            let (chart_name, chart_version) = split_chart_name_and_version(&entry.chart);
            HelmReleaseSummary {
                name: entry.name,
                namespace: entry.namespace,
                revision: entry.revision,
                updated: entry.updated,
                status: entry.status,
                chart: entry.chart,
                chart_name,
                chart_version,
                app_version: entry.app_version,
            }
        })
        .collect())
}

pub(crate) async fn list_releases_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    namespaces: &[String],
) -> Result<Vec<HelmReleaseSummary>, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;

    let mut merged: Vec<HelmReleaseSummary> = if namespaces.is_empty() {
        let args = vec![
            "ls".to_string(),
            "--all".to_string(),
            "--max".to_string(),
            "9999".to_string(),
            "--output".to_string(),
            "json".to_string(),
            "--all-namespaces".to_string(),
            "--kubeconfig".to_string(),
            kc_str,
        ];
        let stdout = exec_helm(config, &args, Some(kubeconfig), &[]).await?;
        parse_helm_ls_json(&stdout)?
    } else {
        // Deduplicate & validate namespaces before spawning subprocesses.
        let mut unique_ns = Vec::new();
        let mut seen_ns = HashSet::new();
        for ns in namespaces {
            validate_namespace(ns)?;
            if seen_ns.insert(ns.as_str()) {
                unique_ns.push(ns.clone());
            }
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NAMESPACE_LISTS));
        let mut join_set: JoinSet<Result<Vec<HelmReleaseSummary>, HelmError>> = JoinSet::new();

        for ns in unique_ns {
            let permit_sem = Arc::clone(&semaphore);
            let cfg = config.clone();
            let kc_path: PathBuf = kubeconfig.to_path_buf();
            let kc_arg = kc_str.clone();

            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await.map_err(|_| {
                    HelmError::InvalidInput("namespace list semaphore closed".to_string())
                })?;
                let args = vec![
                    "ls".to_string(),
                    "--all".to_string(),
                    "--max".to_string(),
                    "9999".to_string(),
                    "--output".to_string(),
                    "json".to_string(),
                    "--namespace".to_string(),
                    ns,
                    "--kubeconfig".to_string(),
                    kc_arg,
                ];
                let stdout = exec_helm(&cfg, &args, Some(&kc_path), &[]).await?;
                parse_helm_ls_json(&stdout)
            });
        }

        let mut acc = Vec::new();
        while let Some(res) = join_set.join_next().await {
            let batch = res.map_err(|err| {
                HelmError::InvalidInput(format!("list releases task failed: {err}"))
            })??;
            acc.extend(batch);
        }
        acc
    };

    // Deduplicate by (namespace, name) and sort deterministically.
    let mut seen_rel = HashSet::new();
    merged.retain(|r| seen_rel.insert((r.namespace.clone(), r.name.clone())));
    merged.sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.name.cmp(&b.name)));

    Ok(merged)
}

pub(crate) async fn release_details_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    ns: &str,
    name: &str,
    user_supplied_only: bool,
) -> Result<HelmReleaseDetails, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_namespace(ns)?;
    validate_existing_release_name(name)?;

    let mut values_args = vec!["get".to_string(), "values".to_string(), name.to_string()];
    if !user_supplied_only {
        values_args.push("--all".to_string());
    }
    values_args.extend([
        "--output".to_string(),
        "yaml".to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str.clone(),
    ]);

    let notes_args = vec![
        "get".to_string(),
        "notes".to_string(),
        name.to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str.clone(),
    ];

    let manifest_args = vec![
        "get".to_string(),
        "manifest".to_string(),
        name.to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str,
    ];

    let (raw_values, raw_notes, manifest) = tokio::try_join!(
        exec_helm(config, &values_args, Some(kubeconfig), &[]),
        exec_helm(config, &notes_args, Some(kubeconfig), &[]),
        exec_helm(config, &manifest_args, Some(kubeconfig), &[]),
    )?;

    let values_yaml = normalize_helm_values_yaml(&raw_values);
    let notes = strip_notes_header(&raw_notes);
    let resources = extract_manifest_resources(&manifest, ns)?;

    let mut grouped_resources: BTreeMap<String, Vec<ManagedKubeResource>> = BTreeMap::new();
    for res in &resources {
        grouped_resources
            .entry(res.kind.clone())
            .or_default()
            .push(res.clone());
    }
    let has_stateful_set = resources.iter().any(|r| r.kind == "StatefulSet");

    Ok(HelmReleaseDetails {
        name: name.to_string(),
        namespace: ns.to_string(),
        values_yaml,
        user_supplied_only,
        notes,
        manifest,
        resources,
        grouped_resources,
        has_stateful_set,
    })
}

fn normalize_helm_values_yaml(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "~" {
        String::new()
    } else {
        raw.to_string()
    }
}

fn normalize_crlf(text: &str) -> String {
    if !text.contains("\r\n") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(nl) = rest.find('\n') {
        out.push_str(rest[..nl].trim_end_matches('\r'));
        out.push('\n');
        rest = &rest[nl + 1..];
    }
    out.push_str(rest);
    out
}

fn normalize_crlf_owned(text: String) -> String {
    if text.contains("\r\n") {
        normalize_crlf(&text)
    } else {
        text
    }
}

fn strip_notes_header(raw: &str) -> String {
    let body = if let Some(rest) = raw.strip_prefix("NOTES:") {
        let after_cr = rest.trim_start_matches('\r');
        if after_cr.is_empty() {
            ""
        } else if let Some(after_nl) = after_cr.strip_prefix('\n') {
            after_nl
        } else {
            raw
        }
    } else {
        raw
    };
    normalize_crlf(body)
}

pub(crate) async fn release_history_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    ns: &str,
    name: &str,
) -> Result<Vec<HelmReleaseRevision>, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_namespace(ns)?;
    validate_existing_release_name(name)?;

    let args = vec![
        "history".to_string(),
        name.to_string(),
        "--output".to_string(),
        "json".to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str,
    ];

    let stdout = exec_helm(config, &args, Some(kubeconfig), &[]).await?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let raw_entries: Vec<RawHelmHistoryEntry> = serde_json::from_str(trimmed)
        .map_err(|err| HelmError::JsonParse(format!("invalid `helm history` JSON: {err}")))?;

    let mut revisions: Vec<HelmReleaseRevision> = raw_entries
        .into_iter()
        .map(|entry| {
            let (chart_name, chart_version) = split_chart_name_and_version(&entry.chart);
            HelmReleaseRevision {
                revision: entry.revision,
                updated: entry.updated,
                status: entry.status,
                chart: entry.chart,
                chart_name,
                chart_version,
                app_version: entry.app_version,
                description: entry.description,
            }
        })
        .collect();

    // Helm returns history ascending; sort strictly descending by revision for rollback UI.
    revisions.sort_by_key(|a| std::cmp::Reverse(a.revision));
    Ok(revisions)
}

/// Finds the byte offset of the first line starting with `"NOTES:"` in `helm install` /
/// `helm upgrade` stdout, matching [`parse_install_stdout`]'s `NOTES:` section boundary.
fn find_notes_section_start(stdout: &str) -> Option<usize> {
    if stdout.starts_with("NOTES:") {
        return Some(0);
    }
    let mut search_from = 0usize;
    while let Some(rel_nl) = stdout[search_from..].find('\n') {
        let next_line = search_from + rel_nl + 1;
        if stdout[next_line..].starts_with("NOTES:") {
            return Some(next_line);
        }
        search_from = next_line;
    }
    None
}

/// Scrubs `helm install` / `helm upgrade` `Ok(stdout)` while preserving chart-authored `NOTES.txt`
/// fidelity:
/// - Preamble (everything before the first line starting with `"NOTES:"`, or full stdout when no
///   `NOTES:` section exists) is scrubbed with [`redact_urls_and_secrets`] (URL creds + known
///   concrete secrets, never touching `--password` / `--kube-token`).
/// - `NOTES:` body (`[notes_start..]`) is scrubbed ONLY for concrete known `extra_secrets` via
///   [`redact_literal_secrets`] so chart `NOTES.txt` instructions stay byte-for-byte identical to
///   `release_details().notes` (`helm get notes`).
pub(crate) fn redact_release_output_with_notes(stdout: &str, extra_secrets: &[&str]) -> String {
    let scrubbed = match find_notes_section_start(stdout) {
        Some(notes_start) => {
            let preamble = redact_urls_and_secrets(&stdout[..notes_start], extra_secrets);
            let notes = redact_literal_secrets(&stdout[notes_start..], extra_secrets);
            format!("{preamble}{notes}")
        }
        None => redact_urls_and_secrets(stdout, extra_secrets),
    };
    normalize_crlf_owned(scrubbed)
}

fn repo_name_from_chart_ref(chart_ref: &str) -> Option<&str> {
    if has_scheme_prefix(chart_ref) || chart_ref.starts_with('/') || chart_ref.starts_with('.') {
        return None;
    }
    let (repo, chart) = chart_ref.split_once('/')?;
    if chart.is_empty() || chart.contains('/') {
        return None;
    }
    validate_repo_name(repo).ok()?;
    Some(repo)
}

pub(crate) async fn install_chart_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    req: &InstallChartReq,
) -> Result<HelmInstallResult, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_namespace(&req.namespace)?;
    validate_chart_ref(&req.chart)?;

    let explicit_name = req.name.as_deref().filter(|s| !s.is_empty());
    if let Some(name) = explicit_name {
        validate_release_name(name)?;
    }

    let version = req.version.as_deref().filter(|s| !s.is_empty());
    if let Some(ver) = version {
        validate_version(ver)?;
    }

    let temp_values = match &req.values_yaml {
        Some(yaml) => Some(TempValuesFile::create(yaml)?),
        None => None,
    };

    let mut args = vec!["install".to_string()];
    if let Some(name) = explicit_name {
        args.push(name.to_string());
    }
    args.push(req.chart.clone());

    if let Some(ver) = version {
        args.push("--version".to_string());
        args.push(ver.to_string());
    }
    if let Some(ref guard) = temp_values {
        let tmp_str = validate_path_arg(guard.path(), "values_file")?;
        args.push("--values".to_string());
        args.push(tmp_str);
    }
    args.push("--namespace".to_string());
    args.push(req.namespace.clone());

    if req.create_namespace {
        args.push("--create-namespace".to_string());
    }
    if explicit_name.is_none() {
        args.push("--generate-name".to_string());
    }
    args.push("--kubeconfig".to_string());
    args.push(kc_str);

    let mut owned_secrets = collect_config_url_secrets(config);
    owned_secrets.extend(extract_single_url_secrets(&req.chart));
    let repo_secrets = match repo_name_from_chart_ref(&req.chart) {
        Some(repo) => best_effort_repo_secrets(config, Some(repo)).await,
        None => Vec::new(),
    };
    let exec_secrets: Vec<&str> = owned_secrets
        .iter()
        .chain(repo_secrets.iter())
        .map(String::as_str)
        .collect();
    let stdout_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();

    let stdout = exec_helm(config, &args, Some(kubeconfig), &exec_secrets).await?;
    drop(temp_values);

    let redacted_stdout = redact_release_output_with_notes(&stdout, &stdout_secrets);
    Ok(parse_install_stdout(
        &redacted_stdout,
        explicit_name,
        &req.namespace,
    ))
}

pub(crate) fn parse_install_stdout(
    stdout: &str,
    requested_name: Option<&str>,
    requested_namespace: &str,
) -> HelmInstallResult {
    let mut release_name: Option<String> = None;
    let mut namespace: Option<String> = None;
    let mut revision: Option<u32> = None;
    let mut status: Option<HelmReleaseStatus> = None;
    let mut in_notes = false;
    let mut notes_lines: Vec<&str> = Vec::new();

    for line in stdout.lines() {
        if in_notes {
            notes_lines.push(line.trim_end_matches('\r'));
            continue;
        }

        if let Some(rest) = line.strip_prefix("NOTES:") {
            in_notes = true;
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                notes_lines.push(trimmed);
            }
        } else if let Some(val) = line.strip_prefix("NAME:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                release_name = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("NAMESPACE:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                namespace = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("REVISION:") {
            revision = val.trim().parse::<u32>().ok();
        } else if let Some(val) = line.strip_prefix("STATUS:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                status = Some(HelmReleaseStatus::from_str_lossy(trimmed));
            }
        }
    }

    let notes = notes_lines.join("\n").trim().to_string();

    HelmInstallResult {
        release_name: release_name
            .or_else(|| requested_name.map(str::to_string))
            .unwrap_or_default(),
        namespace: namespace.unwrap_or_else(|| requested_namespace.to_string()),
        revision,
        status,
        notes,
        raw_output: stdout.to_string(),
    }
}

pub(crate) async fn upgrade_release_with_resolved(
    config: &HelmConfig,
    kubeconfig: &Path,
    req: &UpgradeReleaseReq,
    resolved_chart: &str,
    resolved_version: Option<&str>,
) -> Result<String, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_existing_release_name(&req.release_name)?;
    validate_namespace(&req.namespace)?;
    validate_chart_ref(resolved_chart)?;

    if req.reuse_values && req.reset_values {
        return Err(HelmError::InvalidInput(
            "reuse_values and reset_values cannot both be enabled".to_string(),
        ));
    }

    let version = resolved_version.filter(|s| !s.is_empty());
    if let Some(ver) = version {
        validate_version(ver)?;
    }

    let temp_values = match &req.values_yaml {
        Some(yaml) => Some(TempValuesFile::create(yaml)?),
        None => None,
    };

    let mut args = vec![
        "upgrade".to_string(),
        req.release_name.clone(),
        resolved_chart.to_string(),
    ];
    if let Some(ver) = version {
        args.push("--version".to_string());
        args.push(ver.to_string());
    }
    if let Some(ref guard) = temp_values {
        let tmp_str = validate_path_arg(guard.path(), "values_file")?;
        args.push("--values".to_string());
        args.push(tmp_str);
    }
    if req.reuse_values {
        args.push("--reuse-values".to_string());
    }
    if req.reset_values {
        args.push("--reset-values".to_string());
    }
    args.push("--namespace".to_string());
    args.push(req.namespace.clone());
    args.push("--kubeconfig".to_string());
    args.push(kc_str);

    let mut owned_secrets = collect_config_url_secrets(config);
    owned_secrets.extend(extract_single_url_secrets(resolved_chart));
    let repo_secrets = match repo_name_from_chart_ref(resolved_chart) {
        Some(repo) => best_effort_repo_secrets(config, Some(repo)).await,
        None => Vec::new(),
    };
    let exec_secrets: Vec<&str> = owned_secrets
        .iter()
        .chain(repo_secrets.iter())
        .map(String::as_str)
        .collect();
    let stdout_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();

    let stdout = exec_helm(config, &args, Some(kubeconfig), &exec_secrets).await?;
    drop(temp_values);
    Ok(redact_release_output_with_notes(&stdout, &stdout_secrets))
}

pub(crate) async fn rollback_release_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    ns: &str,
    name: &str,
    revision: u32,
) -> Result<String, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_namespace(ns)?;
    validate_existing_release_name(name)?;
    if revision == 0 {
        return Err(HelmError::InvalidInput(
            "rollback revision must be >= 1".to_string(),
        ));
    }

    let args = vec![
        "rollback".to_string(),
        name.to_string(),
        revision.to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str,
    ];

    let owned_secrets = collect_config_url_secrets(config);
    let extra_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();
    let stdout = exec_helm(config, &args, Some(kubeconfig), &extra_secrets).await?;
    Ok(redact_urls_and_secrets(&stdout, &extra_secrets))
}

pub(crate) async fn uninstall_release_with_config(
    config: &HelmConfig,
    kubeconfig: &Path,
    ns: &str,
    name: &str,
) -> Result<String, HelmError> {
    let kc_str = validate_path_arg(kubeconfig, "kubeconfig")?;
    validate_namespace(ns)?;
    validate_existing_release_name(name)?;

    let args = vec![
        "uninstall".to_string(),
        name.to_string(),
        "--namespace".to_string(),
        ns.to_string(),
        "--kubeconfig".to_string(),
        kc_str,
    ];

    let owned_secrets = collect_config_url_secrets(config);
    let extra_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();
    let stdout = exec_helm(config, &args, Some(kubeconfig), &extra_secrets).await?;
    Ok(redact_urls_and_secrets(&stdout, &extra_secrets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_chart_name_and_version_handles_hyphenated_and_prerelease_names() {
        assert_eq!(
            split_chart_name_and_version("kube-prometheus-stack-56.0.0"),
            ("kube-prometheus-stack".to_string(), "56.0.0".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("cert-manager-v1.14.2"),
            ("cert-manager".to_string(), "v1.14.2".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-1.0.0-alpha.1+build.123"),
            ("my-chart".to_string(), "1.0.0-alpha.1+build.123".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("app-v1beta1-1.2.3-beta.1"),
            ("app-v1beta1".to_string(), "1.2.3-beta.1".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("app-v2-1.0.0"),
            ("app-v2".to_string(), "1.0.0".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-0.1"),
            ("my-chart".to_string(), "0.1".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("plain-chart"),
            ("plain-chart".to_string(), String::new())
        );
        // Leading-zero numeric prereleases, versionless `-v1beta1-` names, and tightened Pass 3.
        assert_eq!(
            split_chart_name_and_version("my-chart-1.0.0-2024.01.01"),
            ("my-chart".to_string(), "1.0.0-2024.01.01".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-1.0.0-01"),
            ("my-chart".to_string(), "1.0.0-01".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-1.0.0-2024-01-01"),
            ("my-chart".to_string(), "1.0.0-2024-01-01".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-01.02.03"),
            ("my-chart".to_string(), "01.02.03".to_string())
        );
        assert_eq!(
            split_chart_name_and_version("my-v1beta1-operator"),
            ("my-v1beta1-operator".to_string(), String::new())
        );
        assert_eq!(
            split_chart_name_and_version("my-chart-1a"),
            ("my-chart".to_string(), "1a".to_string())
        );
        assert_eq!(
            split_chart_name_and_version(""),
            (String::new(), String::new())
        );
        assert_eq!(
            split_chart_name_and_version("-1.0.0"),
            ("-1.0.0".to_string(), String::new())
        );
    }

    #[test]
    fn release_secret_helper_matches_only_helm_v3_secret_type() {
        assert!(is_helm_release_secret("helm.sh/release.v1"));
        assert!(!is_helm_release_secret("helm.sh/release-evil"));
        assert!(!is_helm_release_secret("Opaque"));
        assert!(!is_helm_release_secret(""));
    }

    #[test]
    fn release_status_deserializes_all_nine_variants_case_insensitively() {
        let cases = [
            ("deployed", HelmReleaseStatus::Deployed),
            ("UNINSTALLED", HelmReleaseStatus::Uninstalled),
            ("Superseded", HelmReleaseStatus::Superseded),
            ("failed", HelmReleaseStatus::Failed),
            ("uninstalling", HelmReleaseStatus::Uninstalling),
            ("pending-install", HelmReleaseStatus::PendingInstall),
            ("PENDING-UPGRADE", HelmReleaseStatus::PendingUpgrade),
            ("pending-rollback", HelmReleaseStatus::PendingRollback),
            ("unknown", HelmReleaseStatus::Unknown),
            ("future-status", HelmReleaseStatus::Unknown),
        ];

        for (raw, expected) in cases {
            let json = format!("\"{raw}\"");
            let parsed: HelmReleaseStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(parsed, expected);
        }
    }

    #[test]
    fn extract_manifest_flattens_lists_and_respects_cluster_scoped_kinds() {
        let manifest = r#"
---
# Source: demo/templates/empty.yaml
---
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: StatefulSet
    metadata:
      name: db-primary
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: db-reader
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: custom-ns-cm
      namespace: other-ns
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.io
"#;

        let resources = extract_manifest_resources(manifest, "prod").expect("extract");
        assert_eq!(resources.len(), 4);

        assert_eq!(resources[0].kind, "StatefulSet");
        assert_eq!(resources[0].name, "db-primary");
        assert_eq!(resources[0].namespace.as_deref(), Some("prod"));

        assert_eq!(resources[1].kind, "ClusterRole");
        assert_eq!(resources[1].name, "db-reader");
        assert_eq!(resources[1].namespace, None);

        assert_eq!(resources[2].kind, "ConfigMap");
        assert_eq!(resources[2].name, "custom-ns-cm");
        assert_eq!(resources[2].namespace.as_deref(), Some("other-ns"));

        assert_eq!(resources[3].kind, "CustomResourceDefinition");
        assert_eq!(resources[3].name, "widgets.example.io");
        assert_eq!(resources[3].namespace, None);
    }

    #[test]
    fn extract_manifest_handles_list_with_metadata_empty_and_malformed_yaml() {
        // List WITH metadata goes through primary kh_core::parse_k8s_yaml_documents directly.
        let list_with_meta = r#"
apiVersion: v1
kind: List
metadata: {}
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: web-svc
"#;
        let res = extract_manifest_resources(list_with_meta, "app").expect("extract with meta");
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].kind, "Service");
        assert_eq!(res[0].namespace.as_deref(), Some("app"));

        // Empty / comment-only manifest -> empty vec.
        assert!(extract_manifest_resources("# just a comment\n---\n", "app").expect("empty").is_empty());

        // Malformed YAML MUST still fail with ManifestParse!
        assert!(matches!(
            extract_manifest_resources("apiVersion: v1\nkind: [unclosed", "app"),
            Err(HelmError::ManifestParse(_))
        ));

        // Explicit null docs + duplicate objects are skipped/deduplicated cleanly.
        let with_null_and_dup = "\
---\nnull\n\
---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dup-cm\n\
---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dup-cm\n";
        let deduped = extract_manifest_resources(with_null_and_dup, "app").expect("null+dup");
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].name, "dup-cm");

        // >2 MiB manifest falls back smoothly without failing on kh-core's 2 MiB template cap.
        let big_payload = "x".repeat(2 * 1024 * 1024 + 1024);
        let big_manifest = format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: big-cm\ndata:\n  blob: \"{big_payload}\"\n"
        );
        let big_res = extract_manifest_resources(&big_manifest, "big-ns").expect("big manifest");
        assert_eq!(big_res.len(), 1);
        assert_eq!(big_res[0].name, "big-cm");
        assert_eq!(big_res[0].namespace.as_deref(), Some("big-ns"));
    }

    #[test]
    fn cluster_scoped_kinds_and_status_serialization_are_accurate() {
        for kind in [
            "Namespace",
            "Node",
            "ClusterRole",
            "ClusterRoleBinding",
            "StorageClass",
            "PersistentVolume",
            "CustomResourceDefinition",
            "IngressClass",
            "PriorityClass",
            "RuntimeClass",
            "MutatingWebhookConfiguration",
            "ValidatingWebhookConfiguration",
            "PodSecurityPolicy",
        ] {
            assert!(is_cluster_scoped_kind(kind), "{kind} must be cluster-scoped");
        }
        for kind in [
            "Pod",
            "Deployment",
            "StatefulSet",
            "ConfigMap",
            "Secret",
            "Service",
            "Ingress",
            "Role",
            "RoleBinding",
            "PersistentVolumeClaim",
        ] {
            assert!(!is_cluster_scoped_kind(kind), "{kind} must be namespaced");
        }

        let status = HelmReleaseStatus::PendingUpgrade;
        assert_eq!(status.as_str(), "pending-upgrade");
        assert_eq!(status.display_label(), "Pending-upgrade");
        assert_eq!(status.to_string(), "pending-upgrade");
        assert_eq!(
            serde_json::to_string(&status).expect("ser"),
            "\"pending-upgrade\""
        );
        assert_eq!(
            "PENDING-UPGRADE".parse::<HelmReleaseStatus>().expect("parse"),
            HelmReleaseStatus::PendingUpgrade
        );
    }

    #[test]
    fn parse_install_stdout_handles_warnings_and_notes() {
        let raw = "\
WARNING: Kubernetes configuration file is group-readable.\n\
NAME: happy-panda\n\
LAST DEPLOYED: Fri Dec 25 14:30:00 2026\n\
NAMESPACE: apps\n\
STATUS: deployed\n\
REVISION: 1\n\
TEST SUITE: None\n\
NOTES:\n\
Line one\n\
Line two\n";
        let res = parse_install_stdout(raw, None, "fallback");
        assert_eq!(res.release_name, "happy-panda");
        assert_eq!(res.namespace, "apps");
        assert_eq!(res.revision, Some(1));
        assert_eq!(res.status, Some(HelmReleaseStatus::Deployed));
        assert_eq!(res.notes, "Line one\nLine two");
        assert_eq!(res.raw_output, raw);

        // Redacting stdout before parse_install_stdout scrubs chart URL & proxy credentials
        // from both `notes` and `raw_output` without corrupting metadata fields.
        let leaky_raw = "\
WARNING: fetched via alice:ProxySecret99@proxy.local:8080\n\
NAME: happy-panda\n\
NAMESPACE: apps\n\
STATUS: deployed\n\
REVISION: 1\n\
NOTES:\n\
Installed from https://bob:ChartSecret99@charts.local/app-1.0.0.tgz\n";
        let scrubbed =
            redact_release_output_with_notes(leaky_raw, &["ProxySecret99", "ChartSecret99"]);
        let clean = parse_install_stdout(&scrubbed, None, "fallback");
        assert_eq!(clean.release_name, "happy-panda");
        assert_eq!(clean.namespace, "apps");
        assert_eq!(clean.revision, Some(1));
        assert_eq!(clean.status, Some(HelmReleaseStatus::Deployed));
        assert!(!clean.notes.contains("ChartSecret99"));
        assert!(!clean.raw_output.contains("ChartSecret99"));
        assert!(!clean.raw_output.contains("ProxySecret99"));
        assert!(clean.notes.contains("https://bob:[REDACTED]@charts.local/app-1.0.0.tgz"));
        assert!(clean.raw_output.contains("alice:[REDACTED]@proxy.local:8080"));
    }

    #[test]
    fn redact_release_output_with_notes_preserves_notes_fidelity_and_scrubs_secrets() {
        let notes_body = concat!(
            "1. Upgrade with custom settings:\n",
            "   helm upgrade live-notes-rel myrepo/notes-chart --set externalUrl=https://app.example.com,adminEmail=ops@example.com\n",
            "2. Webhook JSON:\n",
            "   {\"url\":\"https://app.example.com\",\"contact\":\"ops@example.com\"}\n",
            "3. HTML link:\n",
            "   <a href=\"https://docs.example.com\">support@example.com</a>\n",
            "4. Connect with CLI:\n",
            "   mycli --host svc.local --password \"$APP_PASSWORD\"\n",
            "   mycli --password <your-password>\n",
            "   kubectl --kube-token=$KUBE_TOKEN get pods\n",
            "5. Database & Git URIs:\n",
            "   psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres\n",
            "   redis-cli -u redis://default:$REDIS_PASSWORD@my-rel-redis-master:6379\n",
            "   git clone ssh://git@github.com/org/repo.git\n",
            "   curl http://admin:changeme@localhost:8080\n",
        );

        let lf_stdout = format!(
            "WARNING: NOTES: https://u:UnknownPreamble99@repo.local/x via alice:KnownProxy99@proxy.local:8080\n\
             NAME: demo-rel\n\
             NAMESPACE: default\n\
             STATUS: deployed\n\
             REVISION: 1\n\
             NOTES:\n\
             {notes_body}\
             Proxy echo: alice:KnownProxy99@proxy.local:8080\n"
        );
        let lf_out = redact_release_output_with_notes(&lf_stdout, &["KnownProxy99"]);
        assert!(!lf_out.contains("UnknownPreamble99"));
        assert!(!lf_out.contains("KnownProxy99"));
        assert!(lf_out.contains("https://u:[REDACTED]@repo.local/x"));
        assert!(lf_out.contains("alice:[REDACTED]@proxy.local:8080"));
        let parsed = parse_install_stdout(&lf_out, None, "default");
        assert_eq!(
            parsed.notes,
            format!("{notes_body}Proxy echo: alice:[REDACTED]@proxy.local:8080")
        );

        // CRLF variant preserves all 8 NOTES fidelity patterns identically.
        let crlf_stdout = format!(
            "WARNING: https://u:UnknownCrlf99@repo.local/x\r\nNAME: demo-rel\r\nNOTES:\r\n{}",
            notes_body.replace('\n', "\r\n")
        );
        let crlf_out = redact_release_output_with_notes(&crlf_stdout, &["KnownProxy99"]);
        assert!(!crlf_out.contains("UnknownCrlf99"));
        assert!(crlf_out.contains("https://u:[REDACTED]@repo.local/x"));
        let crlf_parsed = parse_install_stdout(&crlf_out, None, "default");
        assert_eq!(crlf_parsed.notes, notes_body.trim());

        // Missing NOTES: section scrubs preamble URLs & secrets without touching `--password`.
        let no_notes =
            "Release \"r\" upgraded --password \"$P\" https://u:Unk99@host.local Known99";
        let no_notes_out = redact_release_output_with_notes(no_notes, &["Known99"]);
        assert!(no_notes_out.contains("--password \"$P\""));
        assert!(no_notes_out.contains("https://u:[REDACTED]@host.local"));
        assert!(!no_notes_out.contains("Unk99"));
        assert!(!no_notes_out.contains("Known99"));

        // Bare `NOTES:` and `NOTES:` at byte 0.
        assert_eq!(redact_release_output_with_notes("NOTES:", &["Sec99"]), "NOTES:");
        assert_eq!(
            redact_release_output_with_notes("NOTES:\n--password \"$P\" Sec99", &["Sec99"]),
            "NOTES:\n--password \"$P\" [REDACTED]"
        );
    }

    #[test]
    fn install_and_upgrade_request_debug_redact_chart_url_credentials() {
        let install_cred = InstallChartReq {
            chart: "https://bob:ChartDbgSecret99@charts.local/app-1.0.0.tgz".to_string(),
            name: Some("myrel".to_string()),
            namespace: "default".to_string(),
            version: None,
            values_yaml: None,
            create_namespace: false,
        };
        let install_dbg = format!("{install_cred:?}");
        assert!(!install_dbg.contains("ChartDbgSecret99"));
        assert!(install_dbg.contains("https://bob:[REDACTED]@charts.local/app-1.0.0.tgz"));

        let install_plain = InstallChartReq {
            chart: "bitnami/nginx".to_string(),
            ..install_cred
        };
        assert!(format!("{install_plain:?}").contains("bitnami/nginx"));

        let upgrade_cred = UpgradeReleaseReq {
            release_name: "myrel".to_string(),
            namespace: "default".to_string(),
            chart: Some("https://bob:Space Secret99@charts.local/app-1.1.0.tgz".to_string()),
            version: None,
            values_yaml: None,
            reuse_values: false,
            reset_values: false,
        };
        let upgrade_dbg = format!("{upgrade_cred:?}");
        assert!(!upgrade_dbg.contains("Space Secret99"));
        assert!(upgrade_dbg.contains("https://bob:[REDACTED]@charts.local/app-1.1.0.tgz"));

        let upgrade_plain = UpgradeReleaseReq {
            chart: Some("/tmp/local-chart.tgz".to_string()),
            ..upgrade_cred
        };
        assert!(format!("{upgrade_plain:?}").contains("/tmp/local-chart.tgz"));
    }

    #[test]
    fn extract_manifest_handles_over_256_docs_duplicate_keys_empty_lists_and_bare_notes() {
        // 1. >256 valid docs (< 2 MiB) fall through to manifest_fallback_options().
        let mut many_docs = String::new();
        for i in 0..300 {
            many_docs.push_str(&format!(
                "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-{i}\n"
            ));
        }
        assert!(many_docs.len() < 2 * 1024 * 1024);
        let many_res = extract_manifest_resources(&many_docs, "prod").expect("300 docs");
        assert_eq!(many_res.len(), 300);

        // 2. Duplicate YAML label/annotation keys (< 2 MiB) fall through with LastWins.
        let dup_keys = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: dup-label-cm
  labels:
    app: web
    app: web-override
"#;
        let dup_res = extract_manifest_resources(dup_keys, "prod").expect("dup keys");
        assert_eq!(dup_res.len(), 1);
        assert_eq!(dup_res[0].name, "dup-label-cm");

        // 3. Genuine YAML syntax error STILL fails with ManifestParse in the fallback.
        assert!(matches!(
            extract_manifest_resources(":::\n  [unclosed", "prod"),
            Err(HelmError::ManifestParse(_))
        ));

        // 4. Empty `kind: List` / `*List` with `items: null` or omitted `items` emits nothing.
        let empty_lists = r#"
---
apiVersion: v1
kind: List
metadata:
  name: my-empty-list
items: null
---
apiVersion: v1
kind: List
metadata:
  name: omitted-items-list
---
apiVersion: v1
kind: ConfigMapList
metadata:
  name: cm-empty-list
items: null
"#;
        let list_res = extract_manifest_resources(empty_lists, "default").expect("empty lists");
        assert!(
            list_res.is_empty(),
            "empty List wrappers must never emit bogus resources: {list_res:?}"
        );

        // 5. Bare "NOTES:" header strips cleanly to empty string.
        assert_eq!(strip_notes_header("NOTES:"), "");
        assert_eq!(strip_notes_header("NOTES:\n"), "");
        assert_eq!(strip_notes_header("NOTES:\r\n"), "");
        assert_eq!(strip_notes_header("NOTES:\nHello"), "Hello");
    }

    #[test]
    fn strip_notes_header_and_release_output_normalize_crlf_parity() {
        assert_eq!(strip_notes_header("NOTES:\r"), "");

        // Verify universal 3-way parity across LF, CRLF, blank CRLF lines, leading blanks,
        // whitespace-only CRLF, mixed LF/CRLF, lone interior `\r`, and `\r\r\n`.
        for (label, header, body) in [
            ("lf_standard", "NOTES:\n", "L1\nL2\n"),
            ("crlf_standard", "NOTES:\n", "L1\r\nL2\r\n"),
            ("crlf_header_and_body", "NOTES:\r\n", "L1\r\nL2\r\n"),
            ("crlf_blank_lines", "NOTES:\n", "P1\r\n\r\nP2\r\n"),
            ("leading_blank_crlf", "NOTES:\n", "\r\n\r\nL1\r\nL2\r\n"),
            ("whitespace_only_crlf", "NOTES:\n", "  \r\n\r\n"),
            ("mixed_lf_crlf", "NOTES:\n", "A\nB\r\nC\nD\r\n"),
            ("lone_interior_cr", "NOTES:\n", "A\rB\r\nC\r"),
            ("double_cr_lf", "NOTES:\n", "A\r\r\nB\n"),
            ("triple_cr_lf", "NOTES:\n", "A\r\r\r\nB\n"),
            ("blank_double_cr_lf", "NOTES:\n", "A\r\n\r\r\nB\n"),
            ("cr_space_lf", "NOTES:\n", "A\r \nB\n"),
            ("trailing_lone_cr", "NOTES:\n", "A\r"),
            ("double_cr_header", "NOTES:\r\r\n", "A\r\r\nB\n"),
            ("empty_body", "NOTES:\r\n", ""),
        ] {
            let get_notes_raw = format!("{header}{body}");
            let details_notes = strip_notes_header(&get_notes_raw);
            assert!(
                !details_notes.contains("\r\n"),
                "[{label}] strip_notes_header retained CRLF: {details_notes:?}"
            );

            let install_raw = format!("NAME: demo\r\nNAMESPACE: default\r\n{header}{body}");
            let install_redacted = redact_release_output_with_notes(&install_raw, &[]);
            assert!(
                !install_redacted.contains("\r\n"),
                "[{label}] redact_release_output_with_notes retained CRLF: {install_redacted:?}"
            );
            let parsed = parse_install_stdout(&install_redacted, None, "default");
            let direct_parsed = parse_install_stdout(&install_raw, None, "default");
            assert!(
                !direct_parsed.notes.contains("\r\n"),
                "[{label}] direct parse_install_stdout retained CRLF: {:?}",
                direct_parsed.notes
            );
            assert_eq!(
                direct_parsed.notes,
                details_notes.trim(),
                "[{label}] direct parse_install_stdout().notes diverged from release_details().notes.trim()"
            );

            let upgrade_raw = format!("Release \"demo\" has been upgraded.\r\n{header}{body}");
            let upgrade_redacted = redact_release_output_with_notes(&upgrade_raw, &[]);
            let upgrade_notes = upgrade_redacted
                .split_once("NOTES:\n")
                .map_or("", |(_, n)| n);

            assert_eq!(
                parsed.notes,
                details_notes.trim(),
                "[{label}] install_chart().notes diverged from release_details().notes.trim()"
            );
            assert_eq!(
                upgrade_notes.trim(),
                details_notes.trim(),
                "[{label}] upgrade_release() NOTES: diverged from release_details().notes.trim()"
            );
        }

        // Redaction runs BEFORE CRLF normalization so even CRLF-containing secrets are scrubbed.
        let crlf_secret = "NOTES:\r\nsecret=SecLine1\r\nSecLine2\r\n";
        let scrubbed = redact_release_output_with_notes(crlf_secret, &["SecLine1\r\nSecLine2"]);
        assert_eq!(scrubbed, "NOTES:\nsecret=[REDACTED]\n");
    }

    #[test]
    fn repo_name_from_chart_ref_extracts_only_valid_repo_chart_pairs() {
        assert_eq!(repo_name_from_chart_ref("bitnami/nginx"), Some("bitnami"));
        assert_eq!(repo_name_from_chart_ref("corp-repo/app"), Some("corp-repo"));
        assert_eq!(
            repo_name_from_chart_ref("https://u:p@charts.local/app-1.0.0.tgz"),
            None
        );
        assert_eq!(
            repo_name_from_chart_ref("oci://registry.example.com/charts/app"),
            None
        );
        assert_eq!(repo_name_from_chart_ref("/tmp/charts/demo"), None);
        assert_eq!(repo_name_from_chart_ref("./local-chart"), None);
        assert_eq!(repo_name_from_chart_ref("../local-chart"), None);
        assert_eq!(repo_name_from_chart_ref("a/b/c"), None);
        assert_eq!(repo_name_from_chart_ref("local-only"), None);
        assert_eq!(repo_name_from_chart_ref("-bad/chart"), None);
    }
}
