//! Helm chart catalog (`<repo>-index.yaml` mtime+size cached parser), SemVer version
//! sorting, `helm show` inspection, and hardened native `.tgz`/`.tar` chart archive inspector.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::time::SystemTime;

use flate2::bufread::MultiGzDecoder;
use kh_core::{PrereleaseIdent, SemVer};
use parking_lot::RwLock;
use serde::{Deserialize, Deserializer, Serialize};
use tar::EntryType;

use crate::env::{
    HelmConfig, exec_helm, validate_chart_name, validate_repo_name, validate_version,
};
use crate::error::HelmError;
use crate::repos::{HelmRepo, best_effort_repo_secrets};

/// Maximum `<repo>-index.yaml` size accepted from disk (64 MiB).
pub const MAX_REPO_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum compressed `.tgz`/`.tar` archive size accepted by the native inspector (32 MiB).
pub const MAX_CHART_ARCHIVE_COMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum total uncompressed stream bytes permitted while inspecting a chart archive (64 MiB).
pub const MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum byte size of a single extracted chart metadata file (`Chart.yaml`, `README.md`, `values.yaml`: 8 MiB).
pub const MAX_CHART_ENTRY_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum tar entry count permitted while inspecting a chart archive.
pub const MAX_CHART_ARCHIVE_ENTRIES: usize = 4_096;

/// Filter criteria for [`crate::HelmService::list_charts`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartFilter {
    /// Optional case-insensitive substring matched against `name`, `version`, `app_version`,
    /// `keywords`, `description`, and `repo`.
    pub query: Option<String>,
    /// Optional exact repository name filter.
    pub repo: Option<String>,
}

/// Chart maintainer metadata from `Chart.yaml` / `<repo>-index.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartMaintainer {
    /// Maintainer display name.
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub name: String,
    /// Optional maintainer email address.
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    pub email: Option<String>,
    /// Optional maintainer homepage URL.
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    pub url: Option<String>,
}

/// Latest non-deprecated chart summary displayed in the Helm Charts catalog table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmChartSummary {
    /// Chart name.
    pub name: String,
    /// Repository alias owning this chart.
    pub repo: String,
    /// Latest non-deprecated chart version.
    pub version: String,
    /// Optional upstream application version (`appVersion`).
    pub app_version: Option<String>,
    /// Chart summary description.
    pub description: String,
    /// Optional chart homepage URL.
    pub home: Option<String>,
    /// Optional chart icon URL.
    pub icon: Option<String>,
    /// Optional creation timestamp string from the repository index.
    pub created: Option<String>,
    /// Optional SHA-256 package digest.
    pub digest: Option<String>,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Source repository URLs.
    pub sources: Vec<String>,
    /// Maintainers list.
    pub maintainers: Vec<ChartMaintainer>,
    /// Whether this entry is marked deprecated (always `false` for catalog summaries).
    pub deprecated: bool,
}

/// Detailed metadata for a specific version of a Helm chart from `<repo>-index.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmChartVersion {
    /// Chart name.
    pub name: String,
    /// Repository alias owning this chart.
    pub repo: String,
    /// Chart version string.
    pub version: String,
    /// Optional upstream application version (`appVersion`).
    pub app_version: Option<String>,
    /// Optional Helm chart API version (`v1` / `v2`).
    pub api_version: Option<String>,
    /// Chart description.
    pub description: String,
    /// Optional chart homepage URL.
    pub home: Option<String>,
    /// Optional chart icon URL.
    pub icon: Option<String>,
    /// Optional creation timestamp string.
    pub created: Option<String>,
    /// Optional SHA-256 package digest.
    pub digest: Option<String>,
    /// Optional required Kubernetes version constraint (`kubeVersion`).
    pub kube_version: Option<String>,
    /// Optional chart type (`application` / `library`).
    pub chart_type: Option<String>,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Source repository URLs.
    pub sources: Vec<String>,
    /// Download URLs for the `.tgz` package.
    pub urls: Vec<String>,
    /// Maintainers list.
    pub maintainers: Vec<ChartMaintainer>,
    /// Arbitrary chart annotations.
    pub annotations: BTreeMap<String, String>,
    /// Whether this specific version is deprecated.
    pub deprecated: bool,
}

impl From<&HelmChartVersion> for HelmChartSummary {
    fn from(v: &HelmChartVersion) -> Self {
        Self {
            name: v.name.clone(),
            repo: v.repo.clone(),
            version: v.version.clone(),
            app_version: v.app_version.clone(),
            description: v.description.clone(),
            home: v.home.clone(),
            icon: v.icon.clone(),
            created: v.created.clone(),
            digest: v.digest.clone(),
            keywords: v.keywords.clone(),
            sources: v.sources.clone(),
            maintainers: v.maintainers.clone(),
            deprecated: v.deprecated,
        }
    }
}

/// Parsed contents extracted from a `.tgz` or `.tar` Helm chart archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartArchiveContents {
    /// Chart name from `Chart.yaml`.
    pub name: String,
    /// Chart version from `Chart.yaml`.
    pub version: String,
    /// Optional Helm chart API version (`apiVersion`).
    pub api_version: Option<String>,
    /// Optional upstream application version (`appVersion`).
    pub app_version: Option<String>,
    /// Chart description.
    pub description: String,
    /// Optional homepage URL.
    pub home: Option<String>,
    /// Optional icon URL.
    pub icon: Option<String>,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Source repository URLs.
    pub sources: Vec<String>,
    /// Maintainers list.
    pub maintainers: Vec<ChartMaintainer>,
    /// Whether the chart is marked deprecated.
    pub deprecated: bool,
    /// Raw UTF-8 text of root-level `Chart.yaml`.
    pub chart_yaml: String,
    /// Optional raw UTF-8 text of root-level `README.md` (matched case-insensitively).
    pub readme: Option<String>,
    /// Optional raw UTF-8 text of root-level `values.yaml` (or `values.yml`).
    pub values_yaml: Option<String>,
}

/// Cached parsed index for a single repository keyed by `cache_file_path`.
#[derive(Debug, Clone)]
pub(crate) struct CachedRepoIndex {
    pub(crate) repo_name: String,
    pub(crate) mtime: SystemTime,
    pub(crate) file_size: u64,
    pub(crate) charts: Arc<BTreeMap<String, Vec<HelmChartVersion>>>,
}

/// Thread-safe in-memory cache of parsed `<repo>-index.yaml` files validated by `mtime + file_size`.
#[derive(Default)]
pub(crate) struct RepoIndexCache {
    entries: RwLock<HashMap<PathBuf, CachedRepoIndex>>,
    epoch: AtomicU64,
}

impl RepoIndexCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            epoch: AtomicU64::new(0),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.read().len()
    }

    pub(crate) fn clear(&self) {
        let mut guard = self.entries.write();
        self.epoch.fetch_add(1, AtomicOrdering::SeqCst);
        guard.clear();
    }

    pub(crate) fn invalidate_repo(&self, repo_name: &str) {
        let mut guard = self.entries.write();
        self.epoch.fetch_add(1, AtomicOrdering::SeqCst);
        guard.retain(|_, cached| cached.repo_name != repo_name);
    }

    /// Loads a repository's chart map using `mtime + file_size` cache validation.
    ///
    /// On a cache miss, disk I/O and `serde-saphyr` YAML parsing happen outside the write lock
    /// on a blocking threadpool worker so concurrent readers are never stalled.
    pub(crate) async fn load_repo_index(
        &self,
        repo: &HelmRepo,
    ) -> Result<Arc<BTreeMap<String, Vec<HelmChartVersion>>>, HelmError> {
        let load_epoch = self.epoch.load(AtomicOrdering::SeqCst);
        let cache_path = repo.cache_file_path.clone();
        let repo_name = repo.name.clone();

        let meta_path = cache_path.clone();
        let (cur_mtime, cur_size) = tokio::task::spawn_blocking(move || {
            let meta = std::fs::metadata(&meta_path).map_err(|source| HelmError::Io {
                path: meta_path.clone(),
                source,
            })?;
            if !meta.is_file() {
                return Err(HelmError::InvalidInput(format!(
                    "repository index `{}` is not a regular file",
                    meta_path.display()
                )));
            }
            if meta.len() > MAX_REPO_INDEX_BYTES {
                return Err(HelmError::InvalidInput(format!(
                    "repository index `{}` ({} bytes) exceeds limit of {MAX_REPO_INDEX_BYTES} bytes",
                    meta_path.display(),
                    meta.len()
                )));
            }
            Ok::<_, HelmError>((meta.modified().ok(), meta.len()))
        })
        .await
        .map_err(|err| HelmError::InvalidInput(format!("index metadata task failed: {err}")))??;

        // Fast-path cache HIT under read lock (only hit when mtime is known and BOTH mtime & size match).
        if let Some(mtime) = cur_mtime {
            let guard = self.entries.read();
            if let Some(cached) = guard.get(&cache_path)
                && cached.repo_name == repo_name
                && cached.mtime == mtime
                && cached.file_size == cur_size
            {
                return Ok(Arc::clone(&cached.charts));
            }
        }

        // Cache MISS: read and parse outside any lock.
        let parse_path = cache_path.clone();
        let parse_repo = repo_name.clone();
        let (parsed_charts, actual_mtime, actual_size) = tokio::task::spawn_blocking(move || {
            let file = std::fs::File::open(&parse_path).map_err(|source| HelmError::Io {
                path: parse_path.clone(),
                source,
            })?;
            let meta = file.metadata().map_err(|source| HelmError::Io {
                path: parse_path.clone(),
                source,
            })?;
            if !meta.is_file() {
                return Err(HelmError::InvalidInput(format!(
                    "repository index `{}` is not a regular file",
                    parse_path.display()
                )));
            }
            if meta.len() > MAX_REPO_INDEX_BYTES {
                return Err(HelmError::InvalidInput(format!(
                    "repository index `{}` exceeds limit of {MAX_REPO_INDEX_BYTES} bytes",
                    parse_path.display()
                )));
            }

            let mut buf = Vec::new();
            file.take(MAX_REPO_INDEX_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|source| HelmError::Io {
                    path: parse_path.clone(),
                    source,
                })?;
            if buf.len() as u64 > MAX_REPO_INDEX_BYTES {
                return Err(HelmError::InvalidInput(format!(
                    "repository index `{}` exceeds limit of {MAX_REPO_INDEX_BYTES} bytes",
                    parse_path.display()
                )));
            }

            let yaml = String::from_utf8(buf).map_err(|err| {
                HelmError::YamlParse(format!(
                    "repository index `{}` is not valid UTF-8: {err}",
                    parse_path.display()
                ))
            })?;
            let charts = parse_repo_index_yaml(&parse_repo, &yaml)?;
            Ok::<_, HelmError>((Arc::new(charts), meta.modified().ok(), meta.len()))
        })
        .await
        .map_err(|err| HelmError::InvalidInput(format!("index parse task failed: {err}")))??;

        // Only cache when mtime is available AND no invalidation occurred while parsing.
        if let Some(mtime) = actual_mtime {
            let mut guard = self.entries.write();
            if self.epoch.load(AtomicOrdering::SeqCst) == load_epoch {
                guard.insert(
                    cache_path,
                    CachedRepoIndex {
                        repo_name,
                        mtime,
                        file_size: actual_size,
                        charts: Arc::clone(&parsed_charts),
                    },
                );
            }
        }

        Ok(parsed_charts)
    }
}

// ---------------------------------------------------------------------------
// `<repo>-index.yaml` & `Chart.yaml` Parsing (`serde-saphyr 2.2`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct RawRepoIndex {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    entries: BTreeMap<String, Option<Vec<Option<RawChartEntry>>>>,
}

#[derive(Debug, Default, Deserialize)]
struct RawChartEntry {
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    version: String,
    #[serde(
        default,
        rename = "apiVersion",
        deserialize_with = "deserialize_lenient_opt_string"
    )]
    api_version: Option<String>,
    #[serde(
        default,
        rename = "appVersion",
        deserialize_with = "deserialize_lenient_opt_string"
    )]
    app_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    description: String,
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    home: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    icon: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    created: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_opt_string")]
    digest: Option<String>,
    #[serde(
        default,
        rename = "kubeVersion",
        deserialize_with = "deserialize_lenient_opt_string"
    )]
    kube_version: Option<String>,
    #[serde(
        default,
        rename = "type",
        deserialize_with = "deserialize_lenient_opt_string"
    )]
    chart_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_string_vec")]
    keywords: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_string_vec")]
    sources: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_string_vec")]
    urls: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_opt_vec_skip_nulls")]
    maintainers: Vec<ChartMaintainer>,
    #[serde(default, deserialize_with = "deserialize_lenient_string_map")]
    annotations: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    deprecated: bool,
}

/// Constructs bounded `serde-saphyr` parsing options synchronously (`Options` is `!Send + !Sync`).
fn repo_index_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_documents: 4,
            max_nodes: 2_000_000,
            max_events: 8_000_000,
            max_anchors: 50_000,
            max_aliases: 50_000,
            max_total_scalar_bytes: 64 * 1024 * 1024,
            max_merge_keys: 10_000,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 500_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        strict_booleans: true,
        with_snippet: false,
    }
}

fn chart_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_documents: 4,
            max_nodes: 50_000,
            max_events: 150_000,
            max_anchors: 1_000,
            max_aliases: 2_000,
            max_total_scalar_bytes: 8 * 1024 * 1024,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 50_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        strict_booleans: true,
        with_snippet: false,
    }
}

/// Parses `<repo>-index.yaml`, excludes charts whose versions are ALL deprecated, and sorts
/// every remaining chart's versions newest-first.
pub(crate) fn parse_repo_index_yaml(
    repo_name: &str,
    yaml: &str,
) -> Result<BTreeMap<String, Vec<HelmChartVersion>>, HelmError> {
    if yaml.trim().is_empty() {
        return Ok(BTreeMap::new());
    }

    let raw: RawRepoIndex = serde_saphyr::from_str_with_options(yaml, repo_index_yaml_options())
        .map_err(|err| HelmError::YamlParse(err.without_snippet().to_string()))?;

    let mut charts = BTreeMap::new();
    for (entry_key, raw_versions_opt) in raw.entries {
        let Some(raw_versions) = raw_versions_opt else {
            continue;
        };
        let mut versions: Vec<HelmChartVersion> = raw_versions
            .into_iter()
            .flatten()
            .filter(|e| !e.version.trim().is_empty())
            .map(|e| {
                let chart_name = if e.name.trim().is_empty() {
                    entry_key.clone()
                } else {
                    e.name
                };
                HelmChartVersion {
                    name: chart_name,
                    repo: repo_name.to_string(),
                    version: e.version,
                    app_version: e.app_version,
                    api_version: e.api_version,
                    description: e.description,
                    home: e.home,
                    icon: e.icon,
                    created: e.created,
                    digest: e.digest,
                    kube_version: e.kube_version,
                    chart_type: e.chart_type,
                    keywords: e.keywords,
                    sources: e.sources,
                    urls: e.urls,
                    maintainers: e.maintainers,
                    annotations: e.annotations,
                    deprecated: e.deprecated,
                }
            })
            .collect();

        // Upstream rule: exclude charts whose versions are ALL deprecated (or empty).
        if versions.is_empty() || versions.iter().all(|v| v.deprecated) {
            continue;
        }

        sort_chart_versions_desc(&mut versions);
        charts.insert(entry_key, versions);
    }

    Ok(charts)
}

/// Checks whether a [`HelmChartSummary`] matches the optional search query in [`ChartFilter`].
pub(crate) fn matches_chart_query(summary: &HelmChartSummary, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }

    summary.name.to_lowercase().contains(query_lower)
        || summary.version.to_lowercase().contains(query_lower)
        || summary
            .app_version
            .as_deref()
            .is_some_and(|v| v.to_lowercase().contains(query_lower))
        || summary
            .keywords
            .iter()
            .any(|kw| kw.to_lowercase().contains(query_lower))
        || summary.description.to_lowercase().contains(query_lower)
        || summary.repo.to_lowercase().contains(query_lower)
}

/// Sorts chart versions newest-first using strict SemVer, loose SemVer coercion,
/// `created` timestamp (`jiff::Timestamp`), and deterministic raw string fallback.
pub(crate) fn sort_chart_versions_desc(versions: &mut [HelmChartVersion]) {
    versions.sort_by(compare_chart_versions_desc);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedChartVersion {
    major: u64,
    minor: u64,
    patch: u64,
    extra: u64,
    prerelease: Vec<PrereleaseIdent>,
}

impl Ord for ParsedChartVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch, self.extra)
            .cmp(&(other.major, other.minor, other.patch, other.extra))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            })
    }
}

impl PartialOrd for ParsedChartVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_chart_versions_desc(a: &HelmChartVersion, b: &HelmChartVersion) -> Ordering {
    let sem_a = parse_chart_semver(&a.version);
    let sem_b = parse_chart_semver(&b.version);

    let sem_ord = match (sem_a, sem_b) {
        (Some(sa), Some(sb)) => sb.cmp(&sa),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };

    sem_ord
        .then_with(|| {
            let ts_a = parse_created_timestamp(a.created.as_deref());
            let ts_b = parse_created_timestamp(b.created.as_deref());
            ts_b.cmp(&ts_a)
        })
        .then_with(|| b.version.cmp(&a.version))
}

/// Parses strict SemVer via [`kh_core::SemVer::parse`], falling back to loose coercion
/// (`"1.2"` -> `1.2.0.0`, `"v1"` -> `1.0.0.0`, `"1.2.3.10"` -> `1.2.3.10`, `"01.02.03"` -> `1.2.3.0`).
fn parse_chart_semver(input: &str) -> Option<ParsedChartVersion> {
    let trimmed = input.trim();
    if let Some(strict) = SemVer::parse(trimmed) {
        return Some(ParsedChartVersion {
            major: strict.major,
            minor: strict.minor,
            patch: strict.patch,
            extra: 0,
            prerelease: strict.prerelease,
        });
    }
    parse_loose_semver(trimmed)
}

fn parse_loose_semver(input: &str) -> Option<ParsedChartVersion> {
    let stripped = input
        .strip_prefix('v')
        .or_else(|| input.strip_prefix('V'))
        .unwrap_or(input);
    if stripped.is_empty() {
        return None;
    }

    // Drop optional +build metadata.
    let without_build = stripped.split('+').next().unwrap_or(stripped);

    // Split optional -prerelease.
    let (core, pre_str) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut nums = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums.push(part.parse::<u64>().ok()?);
    }

    let major = nums[0];
    let minor = nums.get(1).copied().unwrap_or(0);
    let patch = nums.get(2).copied().unwrap_or(0);
    let extra = nums.get(3).copied().unwrap_or(0);

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_str {
        if pre.is_empty() {
            return None;
        }
        for seg in pre.split('.') {
            if seg.is_empty() {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = seg.parse::<u64>() {
                    prerelease.push(PrereleaseIdent::Numeric(n));
                } else {
                    prerelease.push(PrereleaseIdent::AlphaNumeric(seg.to_string()));
                }
            } else {
                prerelease.push(PrereleaseIdent::AlphaNumeric(seg.to_string()));
            }
        }
    }

    Some(ParsedChartVersion {
        major,
        minor,
        patch,
        extra,
        prerelease,
    })
}

fn parse_created_timestamp(created: Option<&str>) -> Option<jiff::Timestamp> {
    let raw = created?.trim();
    if raw.is_empty() {
        return None;
    }
    raw.parse::<jiff::Timestamp>().ok()
}

// ---------------------------------------------------------------------------
// `helm show readme` / `helm show values`
// ---------------------------------------------------------------------------

pub(crate) async fn chart_readme_with_config(
    config: &HelmConfig,
    repo: &str,
    name: &str,
    version: Option<&str>,
) -> Result<String, HelmError> {
    chart_show_subcommand(config, "readme", repo, name, version).await
}

pub(crate) async fn chart_values_with_config(
    config: &HelmConfig,
    repo: &str,
    name: &str,
    version: Option<&str>,
) -> Result<String, HelmError> {
    chart_show_subcommand(config, "values", repo, name, version).await
}

async fn chart_show_subcommand(
    config: &HelmConfig,
    subcommand: &str,
    repo: &str,
    name: &str,
    version: Option<&str>,
) -> Result<String, HelmError> {
    validate_repo_name(repo)?;
    validate_chart_name(name)?;

    let mut args = vec![
        "show".to_string(),
        subcommand.to_string(),
        format!("{repo}/{name}"),
    ];

    if let Some(ver) = version.filter(|s| !s.is_empty()) {
        validate_version(ver)?;
        args.push("--version".to_string());
        args.push(ver.to_string());
    }

    let repo_secrets = best_effort_repo_secrets(config, Some(repo)).await;
    let extra_secrets: Vec<&str> = repo_secrets.iter().map(String::as_str).collect();
    exec_helm(config, &args, None, &extra_secrets).await
}

// ---------------------------------------------------------------------------
// Native `.tgz` / `.tar` Chart Archive Inspector
// ---------------------------------------------------------------------------

/// Inspects a Helm chart `.tgz` or `.tar` file on disk, enforcing strict file-type,
/// size, entry-count, path-traversal, and decompression-bomb guards.
pub fn inspect_chart_archive_file(path: &Path) -> Result<ChartArchiveContents, HelmError> {
    let sym_meta = std::fs::symlink_metadata(path).map_err(|source| HelmError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if sym_meta.file_type().is_symlink() {
        return Err(HelmError::InvalidArchive(format!(
            "refusing to inspect symlink chart archive `{}`",
            path.display()
        )));
    }
    if !sym_meta.file_type().is_file() {
        return Err(HelmError::InvalidArchive(format!(
            "chart archive `{}` is not a regular file",
            path.display()
        )));
    }
    if sym_meta.len() > MAX_CHART_ARCHIVE_COMPRESSED_BYTES {
        return Err(HelmError::ArchiveLimitExceeded(format!(
            "compressed chart archive `{}` ({} bytes) exceeds limit of {MAX_CHART_ARCHIVE_COMPRESSED_BYTES} bytes",
            path.display(),
            sym_meta.len()
        )));
    }

    let file = std::fs::File::open(path).map_err(|source| HelmError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let opened_meta = file.metadata().map_err(|source| HelmError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(HelmError::InvalidArchive(format!(
            "chart archive `{}` is not a regular file",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    file.take(MAX_CHART_ARCHIVE_COMPRESSED_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| HelmError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    if bytes.len() as u64 > MAX_CHART_ARCHIVE_COMPRESSED_BYTES {
        return Err(HelmError::ArchiveLimitExceeded(format!(
            "compressed chart archive `{}` exceeds limit of {MAX_CHART_ARCHIVE_COMPRESSED_BYTES} bytes",
            path.display()
        )));
    }

    inspect_chart_archive_bytes(&bytes)
}

/// Inspects an in-memory Helm chart `.tgz` (gzip-compressed tar) or plain `.tar` archive.
///
/// Enforces:
/// - Compressed size <= [`MAX_CHART_ARCHIVE_COMPRESSED_BYTES`] (`32 MiB`)
/// - Uncompressed stream size <= [`MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES`] (`64 MiB`)
/// - Entry count <= [`MAX_CHART_ARCHIVE_ENTRIES`] (`4,096`)
/// - Extracted metadata entry size <= [`MAX_CHART_ENTRY_BYTES`] (`8 MiB`)
/// - Strict entry-type allowlist (`Regular` and `Directory` ONLY)
/// - Full path-traversal validation across EVERY entry in the archive
/// - Root-level extraction of `Chart.yaml`, case-insensitive `README.md`, and `values.yaml`
///   (never matching subcharts under `charts/*`)
pub fn inspect_chart_archive_bytes(bytes: &[u8]) -> Result<ChartArchiveContents, HelmError> {
    if bytes.is_empty() {
        return Err(HelmError::InvalidArchive(
            "chart archive is empty".to_string(),
        ));
    }
    if bytes.len() as u64 > MAX_CHART_ARCHIVE_COMPRESSED_BYTES {
        return Err(HelmError::ArchiveLimitExceeded(format!(
            "compressed chart archive ({} bytes) exceeds limit of {MAX_CHART_ARCHIVE_COMPRESSED_BYTES} bytes",
            bytes.len()
        )));
    }

    let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let limit_hit = Arc::new(AtomicBool::new(false));

    if is_gzip {
        let limited = LimitedStreamReader::new(
            MultiGzDecoder::new(Cursor::new(bytes)),
            MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES,
            Arc::clone(&limit_hit),
        );
        inspect_tar_stream(limited, &limit_hit)
    } else {
        let limited = LimitedStreamReader::new(
            Cursor::new(bytes),
            MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES,
            Arc::clone(&limit_hit),
        );
        inspect_tar_stream(limited, &limit_hit)
    }
}

struct LimitedStreamReader<R> {
    inner: R,
    remaining: u64,
    limit_hit: Arc<AtomicBool>,
}

impl<R> LimitedStreamReader<R> {
    fn new(inner: R, max_bytes: u64, limit_hit: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            remaining: max_bytes,
            limit_hit,
        }
    }
}

impl<R: Read> Read for LimitedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // Read up to remaining + 1 bytes so we immediately distinguish exact-limit from overflow.
        let max_read = self
            .remaining
            .saturating_add(1)
            .min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        if (n as u64) > self.remaining {
            self.remaining = 0;
            self.limit_hit.store(true, AtomicOrdering::SeqCst);
            return Err(std::io::Error::other(
                "uncompressed archive stream exceeded byte limit",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[derive(Default)]
struct RootCandidates {
    chart_yaml_exact: Option<String>,
    chart_yaml_fallback: Option<String>,
    readme_exact: Option<String>,
    readme_fallback: Option<String>,
    values_exact: Option<String>,
    values_fallback: Option<String>,
}

fn inspect_tar_stream<R: Read>(
    reader: LimitedStreamReader<R>,
    limit_hit: &AtomicBool,
) -> Result<ChartArchiveContents, HelmError> {
    let mut archive = tar::Archive::new(reader);
    let mut entry_count: usize = 0;
    let mut total_entry_bytes: u64 = 0;
    let mut saw_any_entry = false;
    let mut candidates: BTreeMap<Option<String>, RootCandidates> = BTreeMap::new();

    {
        let entries = archive.entries().map_err(|err| map_archive_io_err(err, limit_hit))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| map_archive_io_err(err, limit_hit))?;
            saw_any_entry = true;
            entry_count = entry_count.saturating_add(1);
            if entry_count > MAX_CHART_ARCHIVE_ENTRIES {
                return Err(HelmError::ArchiveLimitExceeded(format!(
                    "chart archive exceeds maximum entry count of {MAX_CHART_ARCHIVE_ENTRIES}"
                )));
            }

            let raw_path_bytes = entry.path_bytes();
            let raw_display = String::from_utf8_lossy(&raw_path_bytes).into_owned();

            // Strict EntryType allowlist: Regular and Directory ONLY.
            let entry_type = entry.header().entry_type();
            match entry_type {
                EntryType::Regular | EntryType::Directory => {}
                EntryType::Symlink => {
                    return Err(HelmError::UnsafeArchiveEntry {
                        path: raw_display,
                        reason: "symlinks are not permitted in chart archives".to_string(),
                    });
                }
                EntryType::Link => {
                    return Err(HelmError::UnsafeArchiveEntry {
                        path: raw_display,
                        reason: "hard links are not permitted in chart archives".to_string(),
                    });
                }
                other => {
                    return Err(HelmError::UnsafeArchiveEntry {
                        path: raw_display,
                        reason: format!("disallowed tar entry type `{other:?}`"),
                    });
                }
            }

            // Dual raw-byte AND Path::components() traversal validation on EVERY entry.
            let segments = validate_archive_entry_path(&raw_path_bytes, entry.path(), &raw_display)?;

            let declared_size = entry.size();
            if declared_size > MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES
                || total_entry_bytes.saturating_add(declared_size)
                    > MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES
            {
                return Err(HelmError::ArchiveLimitExceeded(format!(
                    "chart archive entry `{raw_display}` exceeds uncompressed byte limit of {MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES}"
                )));
            }

            if entry_type == EntryType::Regular {
                total_entry_bytes = total_entry_bytes.saturating_add(declared_size);

                // Match ONLY root-level files (depth 1: `[file]` or depth 2: `[root_dir, file]`).
                // Subcharts under `[root_dir, "charts", sub, file]` have depth >= 3 and are ignored.
                let root_and_file: Option<(Option<&str>, &str)> = match segments.as_slice() {
                    [file_name] => Some((None, file_name.as_str())),
                    [root_dir, file_name] => Some((Some(root_dir.as_str()), file_name.as_str())),
                    _ => None,
                };

                if let Some((root_dir, file_name)) = root_and_file {
                    let kind = classify_chart_root_file(file_name);
                    if let Some(file_kind) = kind {
                        if declared_size > MAX_CHART_ENTRY_BYTES {
                            return Err(HelmError::ArchiveLimitExceeded(format!(
                                "chart entry `{raw_display}` ({declared_size} bytes) exceeds per-entry limit of {MAX_CHART_ENTRY_BYTES} bytes"
                            )));
                        }
                        let text = read_entry_utf8_bounded(entry, &raw_display, limit_hit)?;
                        let bucket = candidates
                            .entry(root_dir.map(str::to_string))
                            .or_default();
                        match file_kind {
                            ChartRootFileKind::ChartYamlExact => bucket.chart_yaml_exact = Some(text),
                            ChartRootFileKind::ChartYamlFallback => {
                                bucket.chart_yaml_fallback = Some(text);
                            }
                            ChartRootFileKind::ReadmeExact => bucket.readme_exact = Some(text),
                            ChartRootFileKind::ReadmeFallback => {
                                if bucket.readme_fallback.is_none() {
                                    bucket.readme_fallback = Some(text);
                                }
                            }
                            ChartRootFileKind::ValuesExact => bucket.values_exact = Some(text),
                            ChartRootFileKind::ValuesFallback => {
                                if bucket.values_fallback.is_none() {
                                    bucket.values_fallback = Some(text);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Drain any trailing bytes (verifies gzip CRC32 trailer and catches post-EOF gzip bombs).
    let mut inner = archive.into_inner();
    let mut drain_buf = [0u8; 4096];
    loop {
        match inner.read(&mut drain_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => return Err(map_archive_io_err(err, limit_hit)),
        }
    }

    if !saw_any_entry {
        return Err(HelmError::InvalidArchive(
            "chart archive contains no entries".to_string(),
        ));
    }

    // Select the chart root containing Chart.yaml, preferring exact `Chart.yaml` across ALL
    // candidate buckets before falling back to case-insensitive `chart.yaml`.
    let mut exact_bucket: Option<RootCandidates> = None;
    let mut fallback_bucket: Option<RootCandidates> = None;
    for bucket in candidates.into_values() {
        if bucket.chart_yaml_exact.is_some() {
            exact_bucket = Some(bucket);
            break;
        }
        if fallback_bucket.is_none() && bucket.chart_yaml_fallback.is_some() {
            fallback_bucket = Some(bucket);
        }
    }
    let selected = exact_bucket.or(fallback_bucket).ok_or_else(|| {
        HelmError::InvalidArchive(
            "chart archive does not contain a root-level Chart.yaml".to_string(),
        )
    })?;

    let chart_yaml = selected
        .chart_yaml_exact
        .or(selected.chart_yaml_fallback)
        .ok_or_else(|| {
            HelmError::InvalidArchive(
                "chart archive does not contain a root-level Chart.yaml".to_string(),
            )
        })?;

    let parsed: RawChartEntry =
        serde_saphyr::from_str_with_options(&chart_yaml, chart_yaml_options())
            .map_err(|err| HelmError::InvalidArchive(format!("invalid Chart.yaml: {}", err.without_snippet())))?;

    if parsed.name.trim().is_empty() {
        return Err(HelmError::InvalidArchive(
            "Chart.yaml is missing required `name` field".to_string(),
        ));
    }
    if parsed.version.trim().is_empty() {
        return Err(HelmError::InvalidArchive(
            "Chart.yaml is missing required `version` field".to_string(),
        ));
    }

    let readme = selected.readme_exact.or(selected.readme_fallback);
    let values_yaml = selected.values_exact.or(selected.values_fallback);

    Ok(ChartArchiveContents {
        name: parsed.name,
        version: parsed.version,
        api_version: parsed.api_version,
        app_version: parsed.app_version,
        description: parsed.description,
        home: parsed.home,
        icon: parsed.icon,
        keywords: parsed.keywords,
        sources: parsed.sources,
        maintainers: parsed.maintainers,
        deprecated: parsed.deprecated,
        chart_yaml,
        readme,
        values_yaml,
    })
}

enum ChartRootFileKind {
    ChartYamlExact,
    ChartYamlFallback,
    ReadmeExact,
    ReadmeFallback,
    ValuesExact,
    ValuesFallback,
}

fn classify_chart_root_file(file_name: &str) -> Option<ChartRootFileKind> {
    if file_name == "Chart.yaml" {
        Some(ChartRootFileKind::ChartYamlExact)
    } else if file_name.eq_ignore_ascii_case("chart.yaml") {
        Some(ChartRootFileKind::ChartYamlFallback)
    } else if file_name == "README.md" {
        Some(ChartRootFileKind::ReadmeExact)
    } else if file_name.eq_ignore_ascii_case("readme.md") {
        Some(ChartRootFileKind::ReadmeFallback)
    } else if file_name == "values.yaml" {
        Some(ChartRootFileKind::ValuesExact)
    } else if file_name == "values.yml" {
        Some(ChartRootFileKind::ValuesFallback)
    } else {
        None
    }
}

fn validate_archive_entry_path(
    raw_bytes: &[u8],
    parsed_path: std::io::Result<std::borrow::Cow<'_, Path>>,
    raw_display: &str,
) -> Result<Vec<String>, HelmError> {
    if raw_bytes.is_empty() {
        return Err(HelmError::UnsafeArchiveEntry {
            path: raw_display.to_string(),
            reason: "archive entry path is empty".to_string(),
        });
    }
    if raw_bytes.contains(&0) {
        return Err(HelmError::UnsafeArchiveEntry {
            path: raw_display.to_string(),
            reason: "archive entry path contains NUL byte".to_string(),
        });
    }
    if raw_bytes.contains(&b'\\') {
        return Err(HelmError::UnsafeArchiveEntry {
            path: raw_display.to_string(),
            reason: "archive entry path contains backslash separator".to_string(),
        });
    }
    if raw_bytes.starts_with(b"/") {
        return Err(HelmError::UnsafeArchiveEntry {
            path: raw_display.to_string(),
            reason: "absolute archive entry paths are not permitted".to_string(),
        });
    }
    for segment in raw_bytes.split(|b| *b == b'/') {
        if segment == b".." {
            return Err(HelmError::UnsafeArchiveEntry {
                path: raw_display.to_string(),
                reason: "parent directory traversal (`..`) is not permitted".to_string(),
            });
        }
    }

    let utf8_str = std::str::from_utf8(raw_bytes).map_err(|_| HelmError::UnsafeArchiveEntry {
        path: raw_display.to_string(),
        reason: "archive entry path is not valid UTF-8".to_string(),
    })?;
    if utf8_str.chars().any(char::is_control) {
        return Err(HelmError::UnsafeArchiveEntry {
            path: raw_display.to_string(),
            reason: "archive entry path contains control characters".to_string(),
        });
    }

    let path = parsed_path.map_err(|err| HelmError::UnsafeArchiveEntry {
        path: raw_display.to_string(),
        reason: format!("unreadable archive entry path: {err}"),
    })?;

    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| HelmError::UnsafeArchiveEntry {
                    path: raw_display.to_string(),
                    reason: "archive entry path segment is not valid UTF-8".to_string(),
                })?;
                if s.contains('\\') || s == ".." {
                    return Err(HelmError::UnsafeArchiveEntry {
                        path: raw_display.to_string(),
                        reason: "disallowed path component".to_string(),
                    });
                }
                segments.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(HelmError::UnsafeArchiveEntry {
                    path: raw_display.to_string(),
                    reason: "parent directory traversal (`..`) is not permitted".to_string(),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(HelmError::UnsafeArchiveEntry {
                    path: raw_display.to_string(),
                    reason: "absolute or prefixed path is not permitted".to_string(),
                });
            }
        }
    }

    Ok(segments)
}

fn read_entry_utf8_bounded<R: Read>(
    entry: tar::Entry<'_, R>,
    raw_display: &str,
    limit_hit: &AtomicBool,
) -> Result<String, HelmError> {
    let mut buf = Vec::new();
    entry
        .take(MAX_CHART_ENTRY_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| map_archive_io_err(err, limit_hit))?;

    if buf.len() as u64 > MAX_CHART_ENTRY_BYTES {
        return Err(HelmError::ArchiveLimitExceeded(format!(
            "chart entry `{raw_display}` exceeds per-entry limit of {MAX_CHART_ENTRY_BYTES} bytes"
        )));
    }

    String::from_utf8(buf).map_err(|err| {
        HelmError::InvalidArchive(format!(
            "chart entry `{raw_display}` is not valid UTF-8: {err}"
        ))
    })
}

fn map_archive_io_err(err: std::io::Error, limit_hit: &AtomicBool) -> HelmError {
    if limit_hit.load(AtomicOrdering::SeqCst) {
        HelmError::ArchiveLimitExceeded(format!(
            "chart archive uncompressed stream exceeded limit of {MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
        ))
    } else {
        HelmError::InvalidArchive(format!("failed reading chart archive: {err}"))
    }
}

// ---------------------------------------------------------------------------
// Lenient YAML Scalar Deserializers (Preserves Exact Raw Unquoted Scalars)
// ---------------------------------------------------------------------------

fn deserialize_lenient_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_lenient_opt_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|s| !s.is_empty()))
}

fn deserialize_lenient_string_vec<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    let opt = Option::<Vec<Option<String>>>::deserialize(deserializer)?;
    Ok(opt
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect())
}

fn deserialize_lenient_string_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    let opt = Option::<BTreeMap<Option<String>, Option<String>>>::deserialize(deserializer)?;
    Ok(opt
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.unwrap_or_default(), v.unwrap_or_default()))
        .collect())
}

fn deserialize_opt_vec_skip_nulls<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<Option<T>>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn build_tgz(entries: &[(&str, EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, kind, data, link_target) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(*kind);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                if let Some(target) = link_target {
                    builder
                        .append_link(&mut header, *path, *target)
                        .expect("append link");
                } else {
                    // Use raw path bytes when testing traversal/absolute paths that `set_path` rejects.
                    if path.starts_with('/') || path.contains("..") || path.contains('\\') {
                        let name_bytes = path.as_bytes();
                        let raw = header.as_gnu_mut().expect("gnu header");
                        let len = name_bytes.len().min(raw.name.len());
                        raw.name[..len].copy_from_slice(&name_bytes[..len]);
                        header.set_cksum();
                        builder.append(&header, *data).expect("append raw header");
                    } else {
                        header.set_path(*path).expect("set path");
                        header.set_cksum();
                        builder.append(&header, *data).expect("append entry");
                    }
                }
            }
            builder.finish().expect("finish tar");
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, &tar_bytes).expect("gzip write");
        gz.finish().expect("gzip finish")
    }

    #[test]
    fn parse_repo_index_filters_all_deprecated_sorts_versions_and_coerces_scalars() {
        let yaml = r#"
apiVersion: v1
entries:
  legacy-dead:
  - name: legacy-dead
    version: 1.0.0
    deprecated: true
  - name: legacy-dead
    version: 0.9.0
    deprecated: true
  demo:
  - name: demo
    version: 1.2.0-rc.1
    appVersion: 14
    annotations:
      numeric: 42
      flag: true
    created: "2026-01-01T00:00:00Z"
  - name: demo
    version: 2.0.0
    deprecated: true
    created: "2026-05-01T00:00:00Z"
  - name: demo
    version: 1.10.0
    appVersion: 2.5
    created: "2026-04-01T00:00:00Z"
  - name: demo
    version: "1.2"
    created: "2026-02-01T00:00:00Z"
  - name: demo
    version: custom-nonsemver-old
    created: "2025-01-01T00:00:00Z"
  - name: demo
    version: custom-nonsemver-new
    created: "2026-06-01T00:00:00Z"
"#;

        let charts = parse_repo_index_yaml("bitnami", yaml).expect("parse index");
        assert!(!charts.contains_key("legacy-dead"));

        let versions = charts.get("demo").expect("demo exists");
        let ordered: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(
            ordered,
            vec![
                "2.0.0",
                "1.10.0",
                "1.2",
                "1.2.0-rc.1",
                "custom-nonsemver-new",
                "custom-nonsemver-old",
            ]
        );
        assert!(versions[0].deprecated);
        assert_eq!(versions[1].app_version.as_deref(), Some("2.5"));
        assert_eq!(versions[3].app_version.as_deref(), Some("14"));
        assert_eq!(
            versions[3].annotations.get("numeric").map(String::as_str),
            Some("42")
        );
        assert_eq!(
            versions[3].annotations.get("flag").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn inspect_chart_archive_extracts_root_files_and_ignores_subcharts() {
        let tgz = build_tgz(&[
            (
                "mychart/charts/sub/README.md",
                EntryType::Regular,
                b"# Subchart README should be ignored",
                None,
            ),
            (
                "mychart/charts/sub/values.yaml",
                EntryType::Regular,
                b"sub: true\n",
                None,
            ),
            (
                "mychart/rEaDmE.MD",
                EntryType::Regular,
                b"# Root Chart README\n",
                None,
            ),
            (
                "mychart/values.yaml",
                EntryType::Regular,
                b"replicaCount: 3\n",
                None,
            ),
            (
                "mychart/Chart.yaml",
                EntryType::Regular,
                b"apiVersion: v2\nname: mychart\nversion: 1.2.3\nappVersion: 42\ndescription: Demo\n",
                None,
            ),
        ]);

        let parsed = inspect_chart_archive_bytes(&tgz).expect("inspect valid tgz");
        assert_eq!(parsed.name, "mychart");
        assert_eq!(parsed.version, "1.2.3");
        assert_eq!(parsed.app_version.as_deref(), Some("42"));
        assert_eq!(parsed.readme.as_deref(), Some("# Root Chart README\n"));
        assert_eq!(parsed.values_yaml.as_deref(), Some("replicaCount: 3\n"));
    }

    #[test]
    fn inspect_chart_archive_rejects_traversal_symlinks_hardlinks_and_bombs() {
        let traversal = build_tgz(&[
            (
                "mychart/Chart.yaml",
                EntryType::Regular,
                b"name: x\nversion: 1.0.0\n",
                None,
            ),
            (
                "../evil.txt",
                EntryType::Regular,
                b"pwned",
                None,
            ),
        ]);
        assert!(matches!(
            inspect_chart_archive_bytes(&traversal),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));

        let abs_path = build_tgz(&[(
            "/etc/passwd",
            EntryType::Regular,
            b"root:x:0:0",
            None,
        )]);
        assert!(matches!(
            inspect_chart_archive_bytes(&abs_path),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));

        let backslash = build_tgz(&[(
            "mychart\\..\\evil",
            EntryType::Regular,
            b"bad",
            None,
        )]);
        assert!(matches!(
            inspect_chart_archive_bytes(&backslash),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));

        let symlink = build_tgz(&[(
            "mychart/link",
            EntryType::Symlink,
            b"",
            Some("/etc/passwd"),
        )]);
        assert!(matches!(
            inspect_chart_archive_bytes(&symlink),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));

        let hardlink = build_tgz(&[(
            "mychart/hlink",
            EntryType::Link,
            b"",
            Some("mychart/Chart.yaml"),
        )]);
        assert!(matches!(
            inspect_chart_archive_bytes(&hardlink),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));

        // Gzip decompression bomb: 70 MiB of zeros compresses to ~70 KiB.
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..70 {
            std::io::Write::write_all(&mut gz, &chunk).expect("write bomb");
        }
        let bomb = gz.finish().expect("finish bomb");
        assert!(bomb.len() < 1024 * 1024);
        assert!(matches!(
            inspect_chart_archive_bytes(&bomb),
            Err(HelmError::ArchiveLimitExceeded(_))
        ));

        // Disallowed special entry type (FIFO).
        let fifo = build_tgz(&[("mychart/pipe", EntryType::Fifo, b"", None)]);
        assert!(matches!(
            inspect_chart_archive_bytes(&fifo),
            Err(HelmError::UnsafeArchiveEntry { .. })
        ));
    }

    #[test]
    fn inspect_chart_archive_handles_depth1_missing_fields_corrupt_gzip_and_precedence() {
        // Depth-1 archive (no top-level wrapper directory) with values.yml fallback and exact README.md winning over readme.md.
        let depth1 = build_tgz(&[
            ("readme.md", EntryType::Regular, b"fallback", None),
            ("README.md", EntryType::Regular, b"# Exact README", None),
            ("values.yml", EntryType::Regular, b"port: 80\n", None),
            (
                "Chart.yaml",
                EntryType::Regular,
                b"name: flat-chart\nversion: 0.1.0\n",
                None,
            ),
        ]);
        let parsed = inspect_chart_archive_bytes(&depth1).expect("depth1");
        assert_eq!(parsed.name, "flat-chart");
        assert_eq!(parsed.readme.as_deref(), Some("# Exact README"));
        assert_eq!(parsed.values_yaml.as_deref(), Some("port: 80\n"));

        // Missing name or version in Chart.yaml rejected.
        let no_version = build_tgz(&[(
            "c/Chart.yaml",
            EntryType::Regular,
            b"name: only-name\n",
            None,
        )]);
        assert!(matches!(
            inspect_chart_archive_bytes(&no_version),
            Err(HelmError::InvalidArchive(_))
        ));

        // Corrupt gzip stream (bad CRC trailer) rejected.
        let mut corrupt = depth1.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(matches!(
            inspect_chart_archive_bytes(&corrupt),
            Err(HelmError::InvalidArchive(_))
        ));
    }

    #[test]
    fn parse_repo_index_preserves_decimal_scalars_yaml11_keywords_nulls_and_4part_versions() {
        let yaml = r#"
apiVersion: v1
entries:
  empty-chart: null
  partial:
  - null
  - name: partial
    version: 1.0
    appVersion: 2.10
    keywords: [no, off, on, yes]
    maintainers:
    - null
    - name: Alice
      email: null
    annotations:
      decimal: 2.0
      int_val: 14
      bool_val: true
      yaml11: no
      null_val: null
  quad:
  - name: quad
    version: 1.2.3.2
  - name: quad
    version: 1.2.3.10
  - name: quad
    version: 1.2.3
  - name: quad
    version: 1.2.4
  - name: quad
    version: 1.2.3-rc.1
"#;
        let charts = parse_repo_index_yaml("corp", yaml).expect("parse index");
        assert!(!charts.contains_key("empty-chart"));

        let partial = charts.get("partial").expect("partial exists");
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].version, "1.0");
        assert_eq!(partial[0].app_version.as_deref(), Some("2.10"));
        assert_eq!(partial[0].keywords, vec!["no", "off", "on", "yes"]);
        assert_eq!(partial[0].maintainers.len(), 1);
        assert_eq!(partial[0].maintainers[0].name, "Alice");
        assert_eq!(partial[0].maintainers[0].email, None);
        assert_eq!(
            partial[0].annotations.get("decimal").map(String::as_str),
            Some("2.0")
        );
        assert_eq!(
            partial[0].annotations.get("int_val").map(String::as_str),
            Some("14")
        );
        assert_eq!(
            partial[0].annotations.get("bool_val").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            partial[0].annotations.get("yaml11").map(String::as_str),
            Some("no")
        );
        assert_eq!(
            partial[0].annotations.get("null_val").map(String::as_str),
            Some("")
        );

        let quad = charts.get("quad").expect("quad exists");
        let quad_vers: Vec<&str> = quad.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(
            quad_vers,
            vec!["1.2.4", "1.2.3.10", "1.2.3.2", "1.2.3", "1.2.3-rc.1"]
        );
    }

    #[test]
    fn inspect_chart_archive_preserves_unquoted_decimals_multimember_gzip_and_exact_bucket_precedence() {
        // 1. Unquoted version: 1.0 / appVersion: 2.0 / keywords: [no, on, off, yes] in Chart.yaml.
        let scalar_tgz = build_tgz(&[(
            "mychart/Chart.yaml",
            EntryType::Regular,
            b"apiVersion: v2\nname: mychart\nversion: 1.0\nappVersion: 2.10\nkeywords:\n  - no\n  - off\n  - on\n  - yes\n",
            None,
        )]);
        let parsed = inspect_chart_archive_bytes(&scalar_tgz).expect("scalar chart.yaml");
        assert_eq!(parsed.version, "1.0");
        assert_eq!(parsed.app_version.as_deref(), Some("2.10"));
        assert_eq!(parsed.keywords, vec!["no", "off", "on", "yes"]);

        // 2. Valid multi-member gzip archive (tar stream split across 2 concatenated gzip members).
        let mut raw_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut raw_tar);
            for (path, data) in [
                ("multi/Chart.yaml", b"name: multi\nversion: 1.0.0\n".as_slice()),
                ("multi/README.md", b"# Multi-member gzip\n".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_path(path).expect("path");
                header.set_cksum();
                builder.append(&header, data).expect("append");
            }
            builder.finish().expect("finish tar");
        }
        let mid = raw_tar.len() / 2;
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz1, &raw_tar[..mid]).expect("gz1");
        let mut multi_tgz = gz1.finish().expect("gz1 finish");
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz2, &raw_tar[mid..]).expect("gz2");
        multi_tgz.extend_from_slice(&gz2.finish().expect("gz2 finish"));

        let multi_parsed = inspect_chart_archive_bytes(&multi_tgz).expect("multi-member tgz");
        assert_eq!(multi_parsed.name, "multi");
        assert_eq!(multi_parsed.version, "1.0.0");
        assert_eq!(multi_parsed.readme.as_deref(), Some("# Multi-member gzip\n"));

        // 3. Trailing non-gzip garbage after member 1 fails with InvalidArchive.
        let mut with_garbage = scalar_tgz.clone();
        with_garbage.extend_from_slice(b"NOT_GZIP_GARBAGE");
        assert!(matches!(
            inspect_chart_archive_bytes(&with_garbage),
            Err(HelmError::InvalidArchive(_))
        ));

        // 4. 2nd-member concatenated gzip bomb fails promptly with ArchiveLimitExceeded.
        let mut bomb_member = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..70 {
            std::io::Write::write_all(&mut bomb_member, &chunk).expect("write bomb");
        }
        let mut concatenated_bomb = scalar_tgz.clone();
        concatenated_bomb.extend_from_slice(&bomb_member.finish().expect("finish bomb"));
        assert!(matches!(
            inspect_chart_archive_bytes(&concatenated_bomb),
            Err(HelmError::ArchiveLimitExceeded(_))
        ));

        // 5. Cross-bucket exact `Chart.yaml` precedence (`zzz/Chart.yaml` beats `aaa/chart.yaml`).
        let cross_bucket = build_tgz(&[
            (
                "aaa/chart.yaml",
                EntryType::Regular,
                b"name: fallback-bucket\nversion: 0.1.0\n",
                None,
            ),
            (
                "zzz/Chart.yaml",
                EntryType::Regular,
                b"name: exact-bucket\nversion: 2.0.0\n",
                None,
            ),
        ]);
        let selected = inspect_chart_archive_bytes(&cross_bucket).expect("cross bucket");
        assert_eq!(selected.name, "exact-bucket");
        assert_eq!(selected.version, "2.0.0");
    }

    #[tokio::test]
    async fn repo_index_cache_epoch_and_invalidation_evict_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "kh-helm-cache-epoch-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let idx_path = dir.join("demo-index.yaml");
        std::fs::write(
            &idx_path,
            "apiVersion: v1\nentries:\n  app:\n  - name: app\n    version: 1.0\n",
        )
        .expect("write idx");

        let repo = HelmRepo {
            name: "demo".to_string(),
            url: "https://charts.example.com".to_string(),
            cache_file_path: idx_path.clone(),
            username: None,
            password: None,
            ca_file: None,
            cert_file: None,
            key_file: None,
            insecure_skip_tls_verify: false,
            pass_credentials_all: false,
        };

        let cache = RepoIndexCache::new();
        assert_eq!(cache.len(), 0);
        let first = cache.load_repo_index(&repo).await.expect("first load");
        assert_eq!(cache.len(), 1);
        assert_eq!(first["app"][0].version, "1.0");

        let epoch_before = cache.epoch.load(AtomicOrdering::SeqCst);
        cache.invalidate_repo("demo");
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.epoch.load(AtomicOrdering::SeqCst), epoch_before + 1);

        let _ = cache.load_repo_index(&repo).await.expect("reload");
        assert_eq!(cache.len(), 1);
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.epoch.load(AtomicOrdering::SeqCst), epoch_before + 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
