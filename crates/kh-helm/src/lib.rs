//! Helm repositories, chart catalog, native `.tgz` archive inspector, and release lifecycle
//! engine for Kube Horizon (Feature F16).
//!
//! # Quick Example
//!
//! ```
//! use kh_helm::{
//!     HelmConfig, HelmService, is_helm_release_secret, split_chart_name_and_version,
//!     validate_release_name,
//! };
//!
//! let service = HelmService::new(HelmConfig::default());
//! assert!(service.config().auto_bootstrap_bitnami);
//! assert!(is_helm_release_secret("helm.sh/release.v1"));
//! assert_eq!(
//!     split_chart_name_and_version("kube-prometheus-stack-56.0.0"),
//!     ("kube-prometheus-stack".to_string(), "56.0.0".to_string())
//! );
//! assert!(validate_release_name("my-release-1").is_ok());
//! ```

pub mod charts;
pub mod env;
pub mod error;
pub mod releases;
pub mod repos;

use std::fmt;
use std::path::{Path, PathBuf};

pub use charts::{
    ChartArchiveContents, ChartFilter, ChartMaintainer, HelmChartSummary, HelmChartVersion,
    MAX_CHART_ARCHIVE_COMPRESSED_BYTES, MAX_CHART_ARCHIVE_ENTRIES,
    MAX_CHART_ARCHIVE_UNCOMPRESSED_BYTES, MAX_CHART_ENTRY_BYTES, MAX_REPO_INDEX_BYTES,
    inspect_chart_archive_bytes, inspect_chart_archive_file,
};
pub use env::{
    DEFAULT_COMMAND_TIMEOUT_SECS, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_PUBLIC_REPOS_TIMEOUT_SECS,
    HelmConfig, HelmEnv, MAX_HELM_CLI_RELEASE_NAME_LEN, MAX_RELEASE_NAME_LEN, parse_helm_env,
    validate_release_name,
};
pub use error::{HelmError, redact_proxy_url, redact_secrets, redact_url_userinfo};
pub use releases::{
    HELM_RELEASE_SECRET_TYPE, HelmInstallResult, HelmReleaseDetails, HelmReleaseRevision,
    HelmReleaseStatus, HelmReleaseSummary, InstallChartReq, ManagedKubeResource,
    STATEFULSET_PVC_UNINSTALL_WARNING, UpgradeReleaseReq, extract_manifest_resources,
    is_cluster_scoped_kind, is_helm_release_secret, split_chart_name_and_version,
};
pub use repos::{
    DEFAULT_BOOTSTRAP_REPO_NAME, DEFAULT_BOOTSTRAP_REPO_URL, MAX_PUBLIC_REPOS_RESPONSE_BYTES,
    NO_REPOSITORIES_FOUND_MARKER, PUBLIC_HELM_REPOS_URL, PublicHelmRepo, HelmRepo, HelmRepoSpec,
};

use crate::charts::{
    RepoIndexCache, chart_readme_with_config, chart_values_with_config, matches_chart_query,
};
use crate::env::{
    exec_helm, validate_chart_name, validate_chart_ref, validate_existing_release_name,
    validate_namespace, validate_no_control_chars, validate_repo_name, validate_version,
};
use crate::releases::{
    install_chart_with_config, list_releases_with_config, release_details_with_config,
    release_history_with_config, rollback_release_with_config, uninstall_release_with_config,
    upgrade_release_with_resolved,
};
use crate::repos::{
    add_repo_with_config, fetch_public_repos_with_config, read_repositories_file,
    remove_repo_with_config, update_repos_with_config,
};

/// Crate package version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// High-level Helm CLI bridge, repository manager, cached chart catalog, and release engine.
pub struct HelmService {
    config: HelmConfig,
    index_cache: RepoIndexCache,
}

impl fmt::Debug for HelmService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelmService")
            .field("config", &self.config)
            .field("cached_repo_indexes", &self.index_cache.len())
            .finish()
    }
}

impl Default for HelmService {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl HelmService {
    /// Creates a new [`HelmService`] with the supplied configuration.
    #[must_use]
    pub fn new(config: HelmConfig) -> Self {
        Self {
            config,
            index_cache: RepoIndexCache::new(),
        }
    }

    /// Creates a new [`HelmService`] with default settings.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(HelmConfig::default())
    }

    /// Returns a reference to the active [`HelmConfig`].
    #[must_use]
    pub const fn config(&self) -> &HelmConfig {
        &self.config
    }

    /// Clears all in-memory cached `<repo>-index.yaml` entries.
    pub fn invalidate_index_cache(&self) {
        self.index_cache.clear();
    }

    // -----------------------------------------------------------------------
    // Environment & Repositories (F16.1, F16.2)
    // -----------------------------------------------------------------------

    /// Executes `helm env` and returns parsed environment paths and raw variables.
    pub async fn helm_env(&self) -> Result<HelmEnv, HelmError> {
        let args = vec!["env".to_string()];
        let stdout = exec_helm(&self.config, &args, None, &[]).await?;
        Ok(parse_helm_env(&stdout))
    }

    /// Resolves `(HELM_REPOSITORY_CONFIG, HELM_REPOSITORY_CACHE)` from config overrides or `helm env`.
    async fn resolve_repo_paths(&self) -> Result<(PathBuf, PathBuf), HelmError> {
        if let (Some(cfg), Some(cache)) = (
            self.config.repository_config.clone(),
            self.config.repository_cache.clone(),
        ) {
            return Ok((cfg, cache));
        }

        let env = self.helm_env().await?;
        let repo_cfg = self
            .config
            .repository_config
            .clone()
            .or(env.repository_config)
            .ok_or(HelmError::MissingEnvVar("HELM_REPOSITORY_CONFIG"))?;
        let repo_cache = self
            .config
            .repository_cache
            .clone()
            .or(env.repository_cache)
            .ok_or(HelmError::MissingEnvVar("HELM_REPOSITORY_CACHE"))?;

        Ok((repo_cfg, repo_cache))
    }

    /// Lists configured Helm repositories parsed from `repositories.yaml`.
    ///
    /// When 0 repositories exist (missing or empty `repositories.yaml`) and
    /// `config.auto_bootstrap_bitnami` is `true` (EC#14), automatically adds the default
    /// `bitnami` repository (`https://charts.bitnami.com/bitnami`) and re-reads `repositories.yaml`.
    pub async fn list_repos(&self) -> Result<Vec<HelmRepo>, HelmError> {
        let (repo_cfg_path, repo_cache_dir) = self.resolve_repo_paths().await?;
        let repos = read_repositories_file(repo_cfg_path.clone(), repo_cache_dir.clone()).await?;

        if repos.is_empty() && self.config.auto_bootstrap_bitnami {
            tracing::debug!(
                "no Helm repositories configured; auto-bootstrapping `{DEFAULT_BOOTSTRAP_REPO_NAME}`"
            );
            let bootstrap_spec =
                HelmRepoSpec::new(DEFAULT_BOOTSTRAP_REPO_NAME, DEFAULT_BOOTSTRAP_REPO_URL);
            self.add_repo(&bootstrap_spec).await?;
            return read_repositories_file(repo_cfg_path, repo_cache_dir).await;
        }

        Ok(repos)
    }

    /// Fetches the curated Artifact Hub public Helm repositories catalog.
    pub async fn fetch_public_repos(&self) -> Result<Vec<PublicHelmRepo>, HelmError> {
        fetch_public_repos_with_config(&self.config).await
    }

    /// Adds a custom or public Helm repository via `helm repo add` and invalidates its cached index.
    pub async fn add_repo(&self, spec: &HelmRepoSpec) -> Result<String, HelmError> {
        let stdout = add_repo_with_config(&self.config, spec).await?;
        self.index_cache.invalidate_repo(&spec.name);
        Ok(stdout)
    }

    /// Removes a Helm repository via `helm repo remove` and evicts its cached index.
    pub async fn remove_repo(&self, name: &str) -> Result<String, HelmError> {
        let stdout = remove_repo_with_config(&self.config, name).await?;
        self.index_cache.invalidate_repo(name);
        Ok(stdout)
    }

    /// Refreshes all configured Helm repositories via `helm repo update` and clears the index cache.
    pub async fn update_repos(&self) -> Result<String, HelmError> {
        let stdout = update_repos_with_config(&self.config).await?;
        self.invalidate_index_cache();
        Ok(stdout)
    }

    // -----------------------------------------------------------------------
    // Charts Catalog & Inspection (F16.3)
    // -----------------------------------------------------------------------

    /// Lists latest non-deprecated charts across configured repositories using `mtime + file_size`
    /// cached `<repo>-index.yaml` parsing.
    ///
    /// Charts whose versions are ALL marked `deprecated: true` are excluded.
    pub async fn list_charts(
        &self,
        filter: &ChartFilter,
    ) -> Result<Vec<HelmChartSummary>, HelmError> {
        let repo_filter = match filter.repo.as_deref() {
            Some(raw) => {
                validate_no_control_chars(raw, "repository filter")?;
                let trimmed = raw.trim_matches(' ');
                if trimmed.is_empty() {
                    None
                } else {
                    validate_repo_name(trimmed)?;
                    Some(trimmed)
                }
            }
            None => None,
        };

        let query_lower = filter
            .query
            .as_deref()
            .map(|q| q.trim().to_lowercase())
            .unwrap_or_default();

        let repos = self.list_repos().await?;
        let mut summaries = Vec::new();

        for repo in repos {
            if let Some(wanted) = repo_filter
                && repo.name != wanted
            {
                continue;
            }

            let charts_map = match self.index_cache.load_repo_index(&repo).await {
                Ok(map) => map,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.name,
                        path = %repo.cache_file_path.display(),
                        error = %err,
                        "skipping unreadable Helm repository index"
                    );
                    continue;
                }
            };

            for versions in charts_map.values() {
                let Some(latest_active) = versions.iter().find(|v| !v.deprecated) else {
                    continue;
                };
                let summary = HelmChartSummary::from(latest_active);
                if matches_chart_query(&summary, &query_lower) {
                    summaries.push(summary);
                }
            }
        }

        summaries.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| {
                    a.repo
                        .to_ascii_lowercase()
                        .cmp(&b.repo.to_ascii_lowercase())
                })
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.repo.cmp(&b.repo))
        });

        Ok(summaries)
    }

    /// Returns all versions of `name` in repository `repo`, sorted newest-first, preserving
    /// `deprecated: bool` on each entry.
    pub async fn chart_versions(
        &self,
        repo: &str,
        name: &str,
    ) -> Result<Vec<HelmChartVersion>, HelmError> {
        validate_repo_name(repo)?;
        validate_chart_name(name)?;

        let repos = self.list_repos().await?;
        let found_repo = repos
            .into_iter()
            .find(|r| r.name == repo)
            .ok_or_else(|| HelmError::ChartNotFound {
                repo: Some(repo.to_string()),
                chart: name.to_string(),
                detail: format!("repository `{repo}` is not configured"),
            })?;

        let charts_map = self.index_cache.load_repo_index(&found_repo).await?;
        charts_map
            .get(name)
            .cloned()
            .ok_or_else(|| HelmError::ChartNotFound {
                repo: Some(repo.to_string()),
                chart: name.to_string(),
                detail: format!("chart `{name}` not found in repository `{repo}`"),
            })
    }

    /// Fetches a chart's `README.md` via `helm show readme <repo>/<name> [--version <ver>]`.
    pub async fn chart_readme(
        &self,
        repo: &str,
        name: &str,
        version: Option<&str>,
    ) -> Result<String, HelmError> {
        chart_readme_with_config(&self.config, repo, name, version).await
    }

    /// Fetches a chart's default `values.yaml` via `helm show values <repo>/<name> [--version <ver>]`.
    pub async fn chart_values(
        &self,
        repo: &str,
        name: &str,
        version: Option<&str>,
    ) -> Result<String, HelmError> {
        chart_values_with_config(&self.config, repo, name, version).await
    }

    // -----------------------------------------------------------------------
    // Release Lifecycle (F16.4)
    // -----------------------------------------------------------------------

    /// Lists Helm releases across all namespaces (`namespaces.is_empty()`) or across the
    /// specified namespaces with bounded concurrency (`<= 5`).
    pub async fn list_releases(
        &self,
        kubeconfig: &Path,
        namespaces: &[String],
    ) -> Result<Vec<HelmReleaseSummary>, HelmError> {
        list_releases_with_config(&self.config, kubeconfig, namespaces).await
    }

    /// Fetches values (`--all` when `!user_supplied_only`), notes, and manifest resources
    /// (with `List` flattening and `StatefulSet` detection) for a release.
    pub async fn release_details(
        &self,
        kubeconfig: &Path,
        ns: &str,
        name: &str,
        user_supplied_only: bool,
    ) -> Result<HelmReleaseDetails, HelmError> {
        release_details_with_config(&self.config, kubeconfig, ns, name, user_supplied_only).await
    }

    /// Returns revision history for a release, sorted strictly **descending** by revision number.
    pub async fn release_history(
        &self,
        kubeconfig: &Path,
        ns: &str,
        name: &str,
    ) -> Result<Vec<HelmReleaseRevision>, HelmError> {
        release_history_with_config(&self.config, kubeconfig, ns, name).await
    }

    /// Installs a Helm chart into the target cluster using an isolated `0o600` RAII temp values file.
    pub async fn install_chart(
        &self,
        kubeconfig: &Path,
        req: &InstallChartReq,
    ) -> Result<HelmInstallResult, HelmError> {
        install_chart_with_config(&self.config, kubeconfig, req).await
    }

    /// Upgrades an existing Helm release or saves inline YAML values.
    ///
    /// When `req.chart` is `None` (inline Values save from the Release Details drawer),
    /// automatically resolves `"<repo>/<chart_name>"` and the current chart version from
    /// `list_releases` and configured repository indexes.
    pub async fn upgrade_release(
        &self,
        kubeconfig: &Path,
        req: &UpgradeReleaseReq,
    ) -> Result<String, HelmError> {
        validate_existing_release_name(&req.release_name)?;
        validate_namespace(&req.namespace)?;
        if req.reuse_values && req.reset_values {
            return Err(HelmError::InvalidInput(
                "reuse_values and reset_values cannot both be enabled".to_string(),
            ));
        }

        let explicit_version = req
            .version
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref ver) = explicit_version {
            validate_version(ver)?;
        }

        let (resolved_chart, resolved_version) = match req.chart.as_deref().filter(|s| !s.is_empty())
        {
            Some(chart) => {
                validate_chart_ref(chart)?;
                (chart.to_string(), explicit_version)
            }
            None => {
                self.resolve_release_chart_for_upgrade(
                    kubeconfig,
                    &req.namespace,
                    &req.release_name,
                    explicit_version,
                )
                .await?
            }
        };

        upgrade_release_with_resolved(
            &self.config,
            kubeconfig,
            req,
            &resolved_chart,
            resolved_version.as_deref(),
        )
        .await
    }

    async fn resolve_release_chart_for_upgrade(
        &self,
        kubeconfig: &Path,
        ns: &str,
        release_name: &str,
        explicit_version: Option<String>,
    ) -> Result<(String, Option<String>), HelmError> {
        let releases = self
            .list_releases(kubeconfig, &[ns.to_string()])
            .await?;
        let release = releases
            .into_iter()
            .find(|r| r.name == release_name && r.namespace == ns)
            .ok_or_else(|| HelmError::ChartNotFound {
                repo: None,
                chart: release_name.to_string(),
                detail: format!("release `{release_name}` not found in namespace `{ns}`"),
            })?;

        let chart_name = release.chart_name;
        if chart_name.is_empty() {
            return Err(HelmError::ChartNotFound {
                repo: None,
                chart: release.chart,
                detail: "unable to determine chart name from installed release".to_string(),
            });
        }

        let target_version = explicit_version.or_else(|| {
            (!release.chart_version.is_empty()).then_some(release.chart_version)
        });

        let repos = self.list_repos().await?;
        let mut fallback_repo: Option<String> = None;

        for repo in repos {
            let Ok(charts_map) = self.index_cache.load_repo_index(&repo).await else {
                continue;
            };
            let Some(versions) = charts_map.get(&chart_name) else {
                continue;
            };

            if let Some(ref wanted_ver) = target_version
                && versions.iter().any(|v| v.version == *wanted_ver)
            {
                return Ok((format!("{}/{chart_name}", repo.name), target_version));
            }

            if fallback_repo.is_none() {
                fallback_repo = Some(repo.name);
            }
        }

        if let Some(repo_name) = fallback_repo {
            return Ok((format!("{repo_name}/{chart_name}"), target_version));
        }

        Err(HelmError::ChartNotFound {
            repo: None,
            chart: chart_name,
            detail: "chart not found in any configured Helm repository; supply `chart` explicitly or add the source repository".to_string(),
        })
    }

    /// Rolls back a Helm release to a previous revision (`revision >= 1`).
    pub async fn rollback_release(
        &self,
        kubeconfig: &Path,
        ns: &str,
        name: &str,
        revision: u32,
    ) -> Result<String, HelmError> {
        rollback_release_with_config(&self.config, kubeconfig, ns, name, revision).await
    }

    /// Uninstalls a Helm release from the target cluster.
    pub async fn uninstall_release(
        &self,
        kubeconfig: &Path,
        ns: &str,
        name: &str,
    ) -> Result<String, HelmError> {
        uninstall_release_with_config(&self.config, kubeconfig, ns, name).await
    }
}
