//! Kubeconfig YAML validation, context splitting, relative path resolution,
//! standalone `0o600` cluster addition, context-safe deletion, and temp `0o600`
//! per-cluster CLI kubeconfig management (Features F09 & F10).

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use kh_core::{ClusterId, KUBECONFIGS_DIR_NAME, default_kube_dir};
use kube::config::Kubeconfig;
use uuid::Uuid;

use crate::error::{KubeError, KubeResult};

/// Verbatim upstream OpenLens message when `contexts` is absent or empty.
pub const EMPTY_CONTEXTS_ERROR: &str =
    "No contexts defined, either missing the \"contexts\" field, or it is empty.";

/// Metadata extracted for a single cluster context inside a kubeconfig file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterSpec {
    /// Deterministic `md5("${path}:${context_name}")` identifier matching `kh_core::ClusterId`.
    pub id: ClusterId,
    /// Path to the kubeconfig file containing this context.
    pub kubeconfig_path: PathBuf,
    /// Context name within the kubeconfig file.
    pub context_name: String,
    /// Referenced Kubernetes cluster name from `context.cluster`.
    pub cluster_name: String,
    /// API server URL from `cluster.server`.
    pub api_server: String,
    /// Optional default namespace declared on the kubeconfig context.
    pub default_namespace: Option<String>,
    /// `true` iff this kubeconfig resides under `<config_dir>/kubeconfigs`.
    pub is_internal: bool,
    /// Display label (`None` for internal standalone configs; otherwise path with `$HOME` -> `~`).
    pub file_label: Option<String>,
}

/// An isolated single-context kubeconfig split from a (possibly multi-context) kubeconfig file.
#[derive(Debug, Clone)]
pub struct SplitKubeconfigContext {
    /// Extracted cluster metadata and deterministic `ClusterId`.
    pub spec: ClusterSpec,
    /// Isolated single-context `Kubeconfig` with relative paths resolved against `dirname(path)`.
    pub kubeconfig: Kubeconfig,
}

/// Summary of one valid context discovered by [`validate_kubeconfig_yaml`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedContextSummary {
    /// Context name.
    pub context_name: String,
    /// Cluster name referenced by the context.
    pub cluster_name: String,
    /// User name referenced by the context.
    pub user_name: String,
    /// Cluster API server URL.
    pub api_server: String,
    /// Optional context default namespace.
    pub default_namespace: Option<String>,
}

/// Complete schema + cross-reference validation result for pasted kubeconfig YAML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeconfigValidationResult {
    /// `true` iff `errors` is empty and at least one valid context is present.
    pub valid: bool,
    /// All collected parse, schema, duplicate-name, and cross-reference errors.
    pub errors: Vec<String>,
    /// Contexts that passed both structural and cross-reference validation.
    pub valid_contexts: Vec<ValidatedContextSummary>,
}

/// Result of saving a pasted kubeconfig YAML via [`add_cluster_from_yaml`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedKubeconfig {
    /// Path to the newly created `<config_dir>/kubeconfigs/<uuid-v4>` file (`0o600`).
    pub path: PathBuf,
    /// All cluster contexts extracted from the saved file.
    pub contexts: Vec<ClusterSpec>,
}

/// Outcome of deleting a context from a kubeconfig file via [`delete_cluster_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteContextOutcome {
    /// Internal standalone kubeconfig file had its last context removed and the file was deleted.
    DeletedFile {
        /// Path of the deleted standalone file.
        path: PathBuf,
        /// Context name that was removed.
        removed_context: String,
    },
    /// Kubeconfig file was atomically rewritten with the target context removed.
    UpdatedFile {
        /// Path of the rewritten file.
        path: PathBuf,
        /// Context name that was removed.
        removed_context: String,
        /// Effective `current-context` written to the updated file.
        new_current_context: Option<String>,
        /// Number of remaining contexts in the file after deletion.
        remaining_contexts_count: usize,
    },
}

/// Build hardened `serde-saphyr` parsing options for kubeconfig YAML.
///
/// `serde_saphyr::Options` is `!Send + !Sync`; always construct and consume it
/// synchronously without holding across `.await`.
pub(crate) fn kubeconfig_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_documents: 1,
            max_nodes: 200_000,
            max_events: 400_000,
            max_anchors: 1_000,
            max_aliases: 2_000,
            max_recorded_anchor_events: 50_000,
            max_recorded_anchor_bytes: 32 * 1024 * 1024,
            max_total_scalar_bytes: 36 * 1024 * 1024,
            max_merge_keys: 1_000,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
            alias_anchor_min_aliases: 32,
            alias_anchor_ratio_multiplier: 10,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 50_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::Reject,
        with_snippet: false,
    }
}

/// Parse a kubeconfig YAML string synchronously with hardened anti-bomb options.
pub(crate) fn parse_kubeconfig_yaml_strict(yaml: &str) -> KubeResult<Kubeconfig> {
    if yaml.trim().is_empty() {
        return Err(KubeError::Yaml("kubeconfig YAML is empty".to_owned()));
    }
    let opts = kubeconfig_yaml_options();
    serde_saphyr::from_str_with_options::<Kubeconfig>(yaml, opts)
        .map_err(|err| KubeError::Yaml(err.without_snippet().to_string()))
}

/// Validate pasted kubeconfig YAML, collecting **all** syntax, schema, duplicate-name,
/// and cross-reference errors without aborting early.
///
/// # Example
/// ```
/// let yaml = r#"
/// apiVersion: v1
/// kind: Config
/// clusters:
///   - name: local
///     cluster:
///       server: https://127.0.0.1:6443
/// users:
///   - name: admin
///     user: {}
/// contexts:
///   - name: local-ctx
///     context:
///       cluster: local
///       user: admin
/// current-context: local-ctx
/// "#;
/// let res = kh_kube::validate_kubeconfig_yaml(yaml);
/// assert!(res.valid);
/// assert_eq!(res.valid_contexts.len(), 1);
/// ```
pub fn validate_kubeconfig_yaml(yaml: &str) -> KubeconfigValidationResult {
    if yaml.trim().is_empty() {
        return KubeconfigValidationResult {
            valid: false,
            errors: vec![EMPTY_CONTEXTS_ERROR.to_owned()],
            valid_contexts: Vec::new(),
        };
    }

    let opts = kubeconfig_yaml_options();
    let root_value = match serde_saphyr::from_str_with_options::<serde_json::Value>(yaml, opts) {
        Ok(val) => val,
        Err(err) => {
            return KubeconfigValidationResult {
                valid: false,
                errors: vec![format!("Invalid YAML syntax: {}", err.without_snippet())],
                valid_contexts: Vec::new(),
            };
        }
    };

    let Some(root) = root_value.as_object() else {
        return KubeconfigValidationResult {
            valid: false,
            errors: vec!["kubeconfig root must be a YAML mapping/object".to_owned()],
            valid_contexts: Vec::new(),
        };
    };

    let mut errors = Vec::new();
    let mut valid_clusters: HashMap<String, String> = HashMap::new();
    let mut seen_cluster_names: HashSet<String> = HashSet::new();

    // 1. Validate `clusters`
    match root.get("clusters") {
        None | Some(serde_json::Value::Null) => {
            errors.push("Missing required \"clusters\" field".to_owned());
        }
        Some(serde_json::Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    errors.push(format!("clusters[{i}] must be a YAML mapping/object"));
                    continue;
                };

                let name = match obj.get("name").and_then(serde_json::Value::as_str) {
                    Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                    _ => {
                        errors.push(format!(
                            "clusters[{i}].name is required and must be a non-empty string"
                        ));
                        None
                    }
                };

                if let Some(ref n) = name
                    && !seen_cluster_names.insert(n.clone())
                {
                    errors.push(format!("Duplicate cluster name '{n}' in clusters"));
                }

                let server = match obj.get("cluster") {
                    Some(serde_json::Value::Object(cluster_obj)) => {
                        match cluster_obj.get("server").and_then(serde_json::Value::as_str) {
                            Some(s) if !s.trim().is_empty() => {
                                let trimmed_srv = s.trim();
                                if is_valid_http_url(trimmed_srv) {
                                    Some(trimmed_srv.to_owned())
                                } else {
                                    errors.push(format!(
                                        "clusters[{i}].cluster.server is not a valid HTTP/HTTPS URL"
                                    ));
                                    None
                                }
                            }
                            _ => {
                                errors.push(format!(
                                    "clusters[{i}].cluster.server is required and must be a non-empty string"
                                ));
                                None
                            }
                        }
                    }
                    _ => {
                        errors.push(format!(
                            "clusters[{i}].cluster is required and must be a YAML mapping/object"
                        ));
                        None
                    }
                };

                if let (Some(n), Some(srv)) = (name, server) {
                    valid_clusters.entry(n).or_insert(srv);
                }
            }
        }
        Some(_) => {
            errors.push("\"clusters\" must be an array".to_owned());
        }
    }

    // 2. Validate `users`
    let mut valid_users: HashSet<String> = HashSet::new();
    let mut seen_user_names: HashSet<String> = HashSet::new();

    match root.get("users") {
        None | Some(serde_json::Value::Null) => {
            errors.push("Missing required \"users\" field".to_owned());
        }
        Some(serde_json::Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    errors.push(format!("users[{i}] must be a YAML mapping/object"));
                    continue;
                };

                let name = match obj.get("name").and_then(serde_json::Value::as_str) {
                    Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                    _ => {
                        errors.push(format!(
                            "users[{i}].name is required and must be a non-empty string"
                        ));
                        None
                    }
                };

                if let Some(ref n) = name
                    && !seen_user_names.insert(n.clone())
                {
                    errors.push(format!("Duplicate user name '{n}' in users"));
                }

                let user_field_ok = match obj.get("user") {
                    None | Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => {
                        true
                    }
                    Some(_) => {
                        errors.push(format!(
                            "users[{i}].user must be a YAML mapping/object when present"
                        ));
                        false
                    }
                };

                if user_field_ok && let Some(n) = name {
                    valid_users.insert(n);
                }
            }
        }
        Some(_) => {
            errors.push("\"users\" must be an array".to_owned());
        }
    }

    // 3. Validate `contexts`
    struct ParsedContext {
        name: String,
        cluster: String,
        user: String,
        namespace: Option<String>,
    }

    let mut parsed_contexts: Vec<ParsedContext> = Vec::new();
    let mut seen_context_names: HashSet<String> = HashSet::new();

    match root.get("contexts") {
        None | Some(serde_json::Value::Null) => {
            errors.push(EMPTY_CONTEXTS_ERROR.to_owned());
        }
        Some(serde_json::Value::Array(items)) if items.is_empty() => {
            errors.push(EMPTY_CONTEXTS_ERROR.to_owned());
        }
        Some(serde_json::Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    errors.push(format!("contexts[{i}] must be a YAML mapping/object"));
                    continue;
                };

                let name = match obj.get("name").and_then(serde_json::Value::as_str) {
                    Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                    _ => {
                        errors.push(format!(
                            "contexts[{i}].name is required and must be a non-empty string"
                        ));
                        None
                    }
                };

                let is_duplicate_ctx = if let Some(ref n) = name {
                    if !seen_context_names.insert(n.clone()) {
                        errors.push(format!("Duplicate context name '{n}' in contexts"));
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                match obj.get("context") {
                    Some(serde_json::Value::Object(ctx_obj)) => {
                        let cluster = match ctx_obj
                            .get("cluster")
                            .and_then(serde_json::Value::as_str)
                        {
                            Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                            _ => {
                                errors.push(format!(
                                    "contexts[{i}].context.cluster is required and must be a non-empty string"
                                ));
                                None
                            }
                        };

                        let user = match ctx_obj.get("user").and_then(serde_json::Value::as_str) {
                            Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                            _ => {
                                errors.push(format!(
                                    "contexts[{i}].context.user is required and must be a non-empty string"
                                ));
                                None
                            }
                        };

                        let namespace = match ctx_obj.get("namespace") {
                            None | Some(serde_json::Value::Null) => Some(None),
                            Some(serde_json::Value::String(ns)) => {
                                let t = ns.trim();
                                Some((!t.is_empty()).then(|| t.to_owned()))
                            }
                            Some(_) => {
                                errors.push(format!(
                                    "contexts[{i}].context.namespace must be a string when present"
                                ));
                                None
                            }
                        };

                        if !is_duplicate_ctx
                            && let (Some(n), Some(c), Some(u), Some(ns)) =
                                (name, cluster, user, namespace)
                        {
                            parsed_contexts.push(ParsedContext {
                                name: n,
                                cluster: c,
                                user: u,
                                namespace: ns,
                            });
                        }
                    }
                    _ => {
                        errors.push(format!(
                            "contexts[{i}].context is required and must be a YAML mapping/object"
                        ));
                    }
                }
            }
        }
        Some(_) => {
            errors.push("\"contexts\" must be an array".to_owned());
        }
    }

    // 4. Validate `current-context` (optional, non-empty string if present and non-null)
    if let Some(cc) = root.get("current-context")
        && !cc.is_null()
        && cc.as_str().is_none_or(|s| s.trim().is_empty())
    {
        errors.push("\"current-context\" must be a non-empty string".to_owned());
    }

    // 5. Cross-reference every structurally valid context against valid clusters & users
    let mut valid_contexts = Vec::new();
    for ctx in parsed_contexts {
        let cluster_server = valid_clusters.get(&ctx.cluster);
        let has_user = valid_users.contains(&ctx.user);

        if cluster_server.is_none() {
            errors.push(format!(
                "No valid cluster object provided in kubeconfig for context '{}'",
                ctx.name
            ));
        }
        if !has_user {
            errors.push(format!(
                "No valid user object provided in kubeconfig for context '{}'",
                ctx.name
            ));
        }

        if let Some(api_server) = cluster_server
            && has_user
        {
            valid_contexts.push(ValidatedContextSummary {
                context_name: ctx.name,
                cluster_name: ctx.cluster,
                user_name: ctx.user,
                api_server: api_server.clone(),
                default_namespace: ctx.namespace,
            });
        }
    }

    // 6. Verify typed `kube::config::Kubeconfig` schema deserialization (e.g., strict booleans,
    //    typed `exec` maps) so `validate_kubeconfig_yaml` never diverges from `split_kubeconfig`.
    if let Err(err) = parse_kubeconfig_yaml_strict(yaml) {
        errors.push(format!("Invalid kubeconfig schema: {err}"));
    }

    let valid = errors.is_empty() && !valid_contexts.is_empty();
    KubeconfigValidationResult {
        valid,
        errors,
        valid_contexts,
    }
}

/// Split a kubeconfig YAML document into isolated per-context [`SplitKubeconfigContext`] items,
/// assuming an external (non-internal) file path (`is_internal = false`).
pub fn split_kubeconfig(path: &Path, yaml: &str) -> KubeResult<Vec<SplitKubeconfigContext>> {
    split_kubeconfig_with_internal(path, yaml, false)
}

/// Split a kubeconfig YAML document into isolated per-context [`SplitKubeconfigContext`] items,
/// resolving all relative file paths against `dirname(path)` and computing deterministic
/// [`ClusterId`]s via `ClusterId::from_path_and_context(path, context_name)`.
pub fn split_kubeconfig_with_internal(
    path: &Path,
    yaml: &str,
    is_internal: bool,
) -> KubeResult<Vec<SplitKubeconfigContext>> {
    let mut kc = parse_kubeconfig_yaml_strict(yaml)?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    resolve_relative_paths(&mut kc, base_dir);

    let mut cluster_map: HashMap<String, &kube::config::NamedCluster> = HashMap::new();
    for named_cluster in &kc.clusters {
        let name = named_cluster.name.trim();
        if name.is_empty() {
            continue;
        }
        let has_valid_server = named_cluster
            .cluster
            .as_ref()
            .and_then(|c| c.server.as_deref())
            .is_some_and(|s| is_valid_http_url(s.trim()));
        if has_valid_server {
            cluster_map.entry(name.to_owned()).or_insert(named_cluster);
        }
    }

    let mut user_map: HashMap<String, &kube::config::NamedAuthInfo> = HashMap::new();
    for named_user in &kc.auth_infos {
        let name = named_user.name.trim();
        if !name.is_empty() {
            user_map.entry(name.to_owned()).or_insert(named_user);
        }
    }

    let file_label = if is_internal {
        None
    } else {
        Some(replace_home_with_tilde(path))
    };

    let mut seen_contexts: HashSet<String> = HashSet::new();
    let mut results = Vec::new();

    for named_ctx in &kc.contexts {
        let context_name = named_ctx.name.trim();
        if context_name.is_empty() || !seen_contexts.insert(context_name.to_owned()) {
            continue;
        }

        let Some(ctx_inner) = named_ctx.context.as_ref() else {
            tracing::debug!(context = context_name, "skipping context with missing body");
            continue;
        };

        let cluster_name = ctx_inner.cluster.trim();
        let Some(named_cluster) = cluster_map.get(cluster_name) else {
            tracing::debug!(
                context = context_name,
                cluster = cluster_name,
                "skipping context referencing missing or invalid cluster"
            );
            continue;
        };

        let user_name = ctx_inner.user.as_deref().map(str::trim).unwrap_or("");
        let Some(named_user) = user_map.get(user_name) else {
            tracing::debug!(
                context = context_name,
                user = user_name,
                "skipping context referencing missing user"
            );
            continue;
        };

        let api_server = named_cluster
            .cluster
            .as_ref()
            .and_then(|c| c.server.as_deref())
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();

        let default_namespace = ctx_inner
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|ns| !ns.is_empty())
            .map(str::to_owned);

        // Normalize trimmed names/URLs on the isolated single-context Kubeconfig so
        // `kube::Config::from_custom_kubeconfig` and `build_cluster_clients` always match.
        let mut cloned_cluster = (*named_cluster).clone();
        cloned_cluster.name = cluster_name.to_owned();
        if let Some(c) = cloned_cluster.cluster.as_mut() {
            c.server = Some(api_server.clone());
        }

        let mut cloned_user = (*named_user).clone();
        cloned_user.name = user_name.to_owned();

        let mut cloned_ctx = named_ctx.clone();
        cloned_ctx.name = context_name.to_owned();
        if let Some(ctx) = cloned_ctx.context.as_mut() {
            ctx.cluster = cluster_name.to_owned();
            ctx.user = Some(user_name.to_owned());
            ctx.namespace = default_namespace.clone();
        }

        let isolated = Kubeconfig {
            preferences: kc.preferences.clone(),
            clusters: vec![cloned_cluster],
            auth_infos: vec![cloned_user],
            contexts: vec![cloned_ctx],
            current_context: Some(context_name.to_owned()),
            extensions: kc.extensions.clone(),
            kind: kc.kind.clone().or_else(|| Some("Config".to_owned())),
            api_version: kc.api_version.clone().or_else(|| Some("v1".to_owned())),
            other: kc.other.clone(),
        };

        let spec = ClusterSpec {
            id: ClusterId::from_path_and_context(path, context_name),
            kubeconfig_path: path.to_path_buf(),
            context_name: context_name.to_owned(),
            cluster_name: cluster_name.to_owned(),
            api_server,
            default_namespace,
            is_internal,
            file_label: file_label.clone(),
        };

        results.push(SplitKubeconfigContext {
            spec,
            kubeconfig: isolated,
        });
    }

    Ok(results)
}

/// Load a single isolated context from a kubeconfig file on disk, resolving relative paths
/// against `dirname(path)`.
pub(crate) fn load_single_context_from_file(
    path: &Path,
    context_name: &str,
    is_internal: bool,
) -> KubeResult<SplitKubeconfigContext> {
    let bytes = fs::read(path).map_err(|e| KubeError::io(path, e))?;
    let yaml = std::str::from_utf8(&bytes).map_err(|e| {
        KubeError::Kubeconfig(format!(
            "kubeconfig '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;

    let target = context_name.trim();
    let contexts = split_kubeconfig_with_internal(path, yaml, is_internal)?;
    contexts
        .into_iter()
        .find(|c| c.spec.context_name == target)
        .ok_or_else(|| KubeError::ContextNotFound(context_name.to_owned()))
}

/// Resolve relative file references inside a parsed [`Kubeconfig`] against `base_dir`.
///
/// Matches `client-go` and `kube-client` semantics:
/// - Absolutizes `base_dir` (against current working directory + lexical normalization) when
///   relative, guaranteeing every resolved path is absolute and 100% idempotent across calls.
/// - `certificate-authority`, `client-certificate`, `client-key`, `tokenFile` are resolved
///   whenever non-empty and relative.
/// - `exec.command` is resolved **only** when it contains a path separator (`/` or
///   `std::path::MAIN_SEPARATOR`) and is relative — bare `PATH` binaries (`"aws"`, `"gcloud"`)
///   are left untouched.
pub(crate) fn resolve_relative_paths(kc: &mut Kubeconfig, base_dir: &Path) {
    let abs_base = absolutize_dir(base_dir);

    for named_cluster in &mut kc.clusters {
        if let Some(cluster) = named_cluster.cluster.as_mut() {
            resolve_opt_path(&mut cluster.certificate_authority, &abs_base);
        }
    }

    for named_user in &mut kc.auth_infos {
        if let Some(auth_info) = named_user.auth_info.as_mut() {
            resolve_opt_path(&mut auth_info.client_certificate, &abs_base);
            resolve_opt_path(&mut auth_info.client_key, &abs_base);
            resolve_opt_path(&mut auth_info.token_file, &abs_base);

            if let Some(exec) = auth_info.exec.as_mut()
                && let Some(cmd) = exec.command.as_mut()
            {
                let trimmed = cmd.trim();
                if trimmed.is_empty() {
                    exec.command = None;
                } else {
                    let has_sep =
                        trimmed.contains('/') || trimmed.contains(std::path::MAIN_SEPARATOR);
                    let p = Path::new(trimmed);
                    if has_sep && p.is_relative() {
                        *cmd = abs_base.join(p).to_string_lossy().into_owned();
                    } else if trimmed != cmd {
                        *cmd = trimmed.to_owned();
                    }
                }
            }

            if let Some(provider) = auth_info.auth_provider.as_mut() {
                if let Some(raw_cmd) = provider.config.get("cmd-path").cloned() {
                    let trimmed = raw_cmd.trim();
                    if trimmed.is_empty() {
                        provider.config.remove("cmd-path");
                    } else {
                        let has_sep =
                            trimmed.contains('/') || trimmed.contains(std::path::MAIN_SEPARATOR);
                        let p = Path::new(trimmed);
                        let resolved = if has_sep && p.is_relative() {
                            abs_base.join(p).to_string_lossy().into_owned()
                        } else {
                            trimmed.to_owned()
                        };
                        provider.config.insert("cmd-path".to_owned(), resolved);
                    }
                }
                if let Some(raw_ca) = provider.config.get("idp-certificate-authority").cloned() {
                    let trimmed = raw_ca.trim();
                    if trimmed.is_empty() {
                        provider.config.remove("idp-certificate-authority");
                    } else {
                        let p = Path::new(trimmed);
                        let resolved = if p.is_relative() {
                            abs_base.join(p).to_string_lossy().into_owned()
                        } else {
                            trimmed.to_owned()
                        };
                        provider
                            .config
                            .insert("idp-certificate-authority".to_owned(), resolved);
                    }
                }
            }
        }
    }
}

fn resolve_opt_path(field: &mut Option<String>, base_dir: &Path) {
    let Some(raw) = field.as_deref() else {
        return;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        *field = None;
        return;
    }
    let p = Path::new(trimmed);
    if p.is_relative() {
        *field = Some(base_dir.join(p).to_string_lossy().into_owned());
    } else if trimmed != raw {
        *field = Some(trimmed.to_owned());
    }
}

/// Validate pasted kubeconfig YAML and atomically save it verbatim to
/// `<config_dir>/kubeconfigs/<uuid-v4>` with Unix mode `0o600`.
///
/// Never modifies `~/.kube/config` or any external kubeconfig file, and never leaves
/// orphaned files on disk when validation or parsing fails.
pub fn add_cluster_from_yaml(config_dir: &Path, yaml: &str) -> KubeResult<AddedKubeconfig> {
    let validation = validate_kubeconfig_yaml(yaml);
    if !validation.valid {
        return Err(KubeError::Validation(validation.errors));
    }

    let kubeconfigs_dir = config_dir.join(KUBECONFIGS_DIR_NAME);
    fs::create_dir_all(&kubeconfigs_dir).map_err(|e| KubeError::io(&kubeconfigs_dir, e))?;

    let canonical_kubeconfigs_dir = canonicalize_or_normalize_abs(&kubeconfigs_dir);
    let dest = canonical_kubeconfigs_dir.join(Uuid::new_v4().to_string());

    // Parse & split strictly BEFORE touching disk so invalid YAML can never leave an orphan file.
    let contexts: Vec<ClusterSpec> = split_kubeconfig_with_internal(&dest, yaml, true)?
        .into_iter()
        .map(|item| item.spec)
        .collect();

    atomic_write_file(&dest, yaml.as_bytes(), Some(0o600))?;

    Ok(AddedKubeconfig {
        path: dest,
        contexts,
    })
}

/// Safely delete a context from a kubeconfig file (detecting internal standalone files via
/// `<parent>/kubeconfigs/<uuid-v4>` heuristic).
///
/// For explicit `<config_dir>` internal detection, prefer [`delete_cluster_context_in`].
pub fn delete_cluster_context(
    path: &Path,
    context_name: &str,
    replacement_current_context: Option<&str>,
) -> KubeResult<DeleteContextOutcome> {
    delete_cluster_context_in(None, path, context_name, replacement_current_context)
}

/// Context-safe kubeconfig deletion implementing the complete 7-case decision table:
///
/// - **(a)** `context_name` missing -> `Err(KubeError::ContextNotFound)` (no file mutation).
/// - **(b1)** deleting `current-context` while others remain and replacement is `None` ->
///   `Err(KubeError::CurrentContextReplacementRequired)` (no file mutation).
/// - **(b2)** invalid replacement (equals deleted context or not in remaining contexts) ->
///   `Err(KubeError::InvalidReplacementContext)` (no file mutation).
/// - **(c)** deleting `current-context` with valid replacement -> removes context, updates
///   `current-context`, atomically rewrites file preserving permissions.
/// - **(d)** deleting non-current context with remaining contexts -> removes context, applies
///   optional valid replacement or preserves existing `current-context`, atomically rewrites.
/// - **(e1)** deleting last context in an internal standalone file -> removes file (`DeletedFile`).
/// - **(e2)** deleting last context in an external file -> removes context, clears
///   `current-context = None`, preserves file/clusters/users, atomically rewrites.
pub fn delete_cluster_context_in(
    config_dir: Option<&Path>,
    path: &Path,
    context_name: &str,
    replacement_current_context: Option<&str>,
) -> KubeResult<DeleteContextOutcome> {
    let existing_meta = fs::metadata(path).map_err(|e| KubeError::io(path, e))?;
    let preserved_mode = unix_file_mode(&existing_meta);

    let bytes = fs::read(path).map_err(|e| KubeError::io(path, e))?;
    let yaml = std::str::from_utf8(&bytes).map_err(|e| {
        KubeError::Kubeconfig(format!(
            "kubeconfig '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;

    let mut kc = parse_kubeconfig_yaml_strict(yaml)?;

    let target_name = context_name.trim();
    let target_exists = kc.contexts.iter().any(|c| c.name.trim() == target_name);
    if !target_exists {
        return Err(KubeError::ContextNotFound(context_name.to_owned()));
    }

    let remaining: Vec<String> = kc
        .contexts
        .iter()
        .filter(|c| c.name.trim() != target_name)
        .map(|c| c.name.trim().to_owned())
        .collect();

    let replacement = replacement_current_context
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Validate replacement before mutating anything (case b2)
    if let Some(rep) = replacement
        && (rep == target_name || !remaining.iter().any(|r| r == rep))
    {
        return Err(KubeError::InvalidReplacementContext {
            context_name: target_name.to_owned(),
            replacement: rep.to_owned(),
        });
    }

    let is_deleting_current = kc.current_context.as_deref().map(str::trim) == Some(target_name);

    // Case (b1): deleting current-context with remaining contexts requires replacement
    if is_deleting_current && !remaining.is_empty() && replacement.is_none() {
        return Err(KubeError::CurrentContextReplacementRequired {
            context_name: target_name.to_owned(),
            remaining_contexts: remaining,
        });
    }

    let is_internal = is_internal_kubeconfig_path(config_dir, path);

    // Case (e1): last context in standalone internal file -> delete file
    if remaining.is_empty() && is_internal {
        fs::remove_file(path).map_err(|e| KubeError::io(path, e))?;
        return Ok(DeleteContextOutcome::DeletedFile {
            path: path.to_path_buf(),
            removed_context: target_name.to_owned(),
        });
    }

    // Mutate kubeconfig in-memory (cases c, d, e2)
    kc.contexts.retain(|c| c.name.trim() != target_name);
    let new_current_context = if remaining.is_empty() {
        // Case (e2): external file last context -> clear current-context to avoid dangling ref
        kc.current_context = None;
        None
    } else if let Some(rep) = replacement {
        let matched_raw = kc
            .contexts
            .iter()
            .find(|c| c.name.trim() == rep)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| rep.to_owned());
        kc.current_context = Some(matched_raw);
        Some(rep.to_owned())
    } else {
        kc.current_context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let serialized =
        serde_saphyr::to_string(&kc).map_err(|err| KubeError::Yaml(err.to_string()))?;
    atomic_write_file(path, serialized.as_bytes(), preserved_mode)?;

    Ok(DeleteContextOutcome::UpdatedFile {
        path: path.to_path_buf(),
        removed_context: target_name.to_owned(),
        new_current_context,
        remaining_contexts_count: remaining.len(),
    })
}

/// Compute the per-cluster temporary CLI kubeconfig path: `<temp_dir>/kh-kubeconfig-<segment>`.
///
/// Prevents path traversal and `ENAMETOOLONG` errors by substituting a deterministic SHA-256 hex
/// digest whenever `cluster_id` is empty, exceeds 128 bytes, or contains any character outside
/// `[A-Za-z0-9_-]`.
pub fn temp_kubeconfig_path(temp_dir: &Path, cluster_id: &ClusterId) -> PathBuf {
    let raw = cluster_id.as_str();
    let is_safe = !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let segment = if is_safe {
        raw.to_owned()
    } else {
        crate::discovery::sha256_hex(raw.as_bytes())
    };
    temp_dir.join(format!("kh-kubeconfig-{segment}"))
}

/// Atomically write a per-cluster `0o600` temporary CLI kubeconfig file honoring
/// `default_namespace`, resolved proxy URL, and TLS verification settings.
///
/// Whenever `effective_insecure_tls` is `true` OR the cluster already sets
/// `insecure-skip-tls-verify: true`, strips both `certificate-authority` and
/// `certificate-authority-data` so `kubectl`/`helm` (`client-go`) never reject the file.
pub fn write_temp_cli_kubeconfig(
    temp_dir: &Path,
    cluster_id: &ClusterId,
    isolated_kubeconfig: &Kubeconfig,
    effective_namespace: Option<&str>,
    effective_proxy: Option<&str>,
    effective_insecure_tls: bool,
) -> KubeResult<PathBuf> {
    fs::create_dir_all(temp_dir).map_err(|e| KubeError::io(temp_dir, e))?;
    let dest = temp_kubeconfig_path(temp_dir, cluster_id);

    let mut kc = isolated_kubeconfig.clone();
    kc.api_version = Some("v1".to_owned());
    kc.kind = Some("Config".to_owned());

    for named_cluster in &mut kc.clusters {
        if let Some(cluster) = named_cluster.cluster.as_mut() {
            cluster.server = cluster
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            cluster.tls_server_name = cluster
                .tls_server_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            cluster.proxy_url = effective_proxy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if effective_insecure_tls || cluster.insecure_skip_tls_verify == Some(true) {
                cluster.insecure_skip_tls_verify = Some(true);
                cluster.certificate_authority = None;
                cluster.certificate_authority_data = None;
            } else {
                cluster.certificate_authority_data = cluster
                    .certificate_authority_data
                    .as_deref()
                    .and_then(compact_base64_opt);
                if cluster.certificate_authority_data.is_some() {
                    cluster.certificate_authority = None;
                } else {
                    cluster.certificate_authority = cluster
                        .certificate_authority
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }
        }
    }

    for named_user in &mut kc.auth_infos {
        if let Some(auth_info) = named_user.auth_info.as_mut() {
            normalize_temp_cli_auth_info(auth_info)?;
        }
    }

    let trimmed_eff_ns = effective_namespace
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for named_ctx in &mut kc.contexts {
        if let Some(ctx) = named_ctx.context.as_mut() {
            if let Some(ns) = trimmed_eff_ns {
                ctx.namespace = Some(ns.to_owned());
            } else {
                ctx.namespace = ctx
                    .namespace
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
        }
    }

    let yaml = serde_saphyr::to_string(&kc).map_err(|err| KubeError::Yaml(err.to_string()))?;
    // Ephemeral CLI kubeconfigs use atomic create-new(0o600)+rename without `/tmp` dir fsync stalls.
    atomic_write_file_opts(&dest, yaml.as_bytes(), Some(0o600), false)?;
    Ok(dest)
}

fn compact_base64_opt(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn normalize_json_trimmed_string(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) {
    match obj.get(key) {
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                obj.remove(key);
            } else if trimmed != s {
                obj.insert(
                    key.to_owned(),
                    serde_json::Value::String(trimmed.to_owned()),
                );
            }
        }
        Some(serde_json::Value::Null) => {
            obj.remove(key);
        }
        _ => {}
    }
}

fn normalize_json_compact_base64(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) {
    match obj.get(key) {
        Some(serde_json::Value::String(s)) => match compact_base64_opt(s) {
            Some(compact) => {
                if compact != *s {
                    obj.insert(key.to_owned(), serde_json::Value::String(compact));
                }
            }
            None => {
                obj.remove(key);
            }
        },
        Some(serde_json::Value::Null) => {
            obj.remove(key);
        }
        _ => {}
    }
}

fn has_nonempty_str(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

fn normalize_temp_cli_auth_info(auth_info: &mut kube::config::AuthInfo) -> KubeResult<()> {
    let mut auth_json = serde_json::to_value(&*auth_info).map_err(|_| {
        KubeError::Kubeconfig("failed to serialize temp CLI kubeconfig auth info".to_owned())
    })?;

    if let Some(obj) = auth_json.as_object_mut() {
        // 1. Client mTLS cert/key precedence (independent of HTTP auth):
        //    `client-certificate-data` > `client-certificate`, `client-key-data` > `client-key`.
        normalize_json_compact_base64(obj, "client-certificate-data");
        normalize_json_compact_base64(obj, "client-key-data");
        if has_nonempty_str(obj, "client-certificate-data") {
            obj.remove("client-certificate");
        } else {
            normalize_json_trimmed_string(obj, "client-certificate");
        }
        if has_nonempty_str(obj, "client-key-data") {
            obj.remove("client-key");
        } else {
            normalize_json_trimmed_string(obj, "client-key");
        }

        // 2. Normalize token & impersonation fields before HTTP auth precedence selection.
        normalize_json_trimmed_string(obj, "tokenFile");
        normalize_json_trimmed_string(obj, "token");
        normalize_json_trimmed_string(obj, "as");
        normalize_json_trimmed_string(obj, "as-uid");

        if let Some(groups_val) = obj.get_mut("as-groups") {
            let remove_groups = match groups_val {
                serde_json::Value::Array(items) => {
                    let normalized: Vec<serde_json::Value> = items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| serde_json::Value::String(s.to_owned()))
                        .collect();
                    if normalized.is_empty() {
                        true
                    } else {
                        *items = normalized;
                        false
                    }
                }
                serde_json::Value::Null => true,
                _ => false,
            };
            if remove_groups {
                obj.remove("as-groups");
            }
        }

        if matches!(obj.get("auth-provider"), Some(serde_json::Value::Null)) {
            obj.remove("auth-provider");
        }
        if matches!(obj.get("exec"), Some(serde_json::Value::Null)) {
            obj.remove("exec");
        }

        // 3. HTTP auth precedence (exact mirror of `client_builder.rs:903-1290`):
        //    auth-provider > exec > token > tokenFile > username/password > none.
        if obj
            .get("auth-provider")
            .is_some_and(serde_json::Value::is_object)
        {
            for key in ["exec", "token", "tokenFile", "username", "password"] {
                obj.remove(key);
            }
            if let Some(provider_obj) = obj
                .get_mut("auth-provider")
                .and_then(serde_json::Value::as_object_mut)
                && let Some(cfg_obj) = provider_obj
                    .get_mut("config")
                    .and_then(serde_json::Value::as_object_mut)
            {
                normalize_json_compact_base64(cfg_obj, "idp-certificate-authority-data");
                if has_nonempty_str(cfg_obj, "idp-certificate-authority-data") {
                    cfg_obj.remove("idp-certificate-authority");
                } else {
                    normalize_json_trimmed_string(cfg_obj, "idp-certificate-authority");
                }
                // Trim outer whitespace ONLY on `idp-issuer-url` (preserve trailing `/` verbatim
                // because `client-go` OIDC compares issuer strings verbatim).
                normalize_json_trimmed_string(cfg_obj, "idp-issuer-url");
                normalize_json_trimmed_string(cfg_obj, "cmd-path");
                normalize_json_trimmed_string(cfg_obj, "cmd-args");
                normalize_json_trimmed_string(cfg_obj, "id-token");
                normalize_json_trimmed_string(cfg_obj, "access-token");
                normalize_json_trimmed_string(cfg_obj, "expiry");
            }
        } else if obj.get("exec").is_some_and(serde_json::Value::is_object) {
            for key in ["token", "tokenFile", "username", "password"] {
                obj.remove(key);
            }
            if let Some(exec_obj) = obj
                .get_mut("exec")
                .and_then(serde_json::Value::as_object_mut)
            {
                normalize_json_trimmed_string(exec_obj, "command");
                if !has_nonempty_str(exec_obj, "interactiveMode") {
                    exec_obj.insert(
                        "interactiveMode".to_owned(),
                        serde_json::Value::String("IfAvailable".to_owned()),
                    );
                }
            }
        } else if has_nonempty_str(obj, "token") {
            for key in ["tokenFile", "username", "password"] {
                obj.remove(key);
            }
        } else if has_nonempty_str(obj, "tokenFile") {
            for key in ["username", "password"] {
                obj.remove(key);
            }
        } else if has_nonempty_str(obj, "username") {
            if matches!(obj.get("password"), Some(serde_json::Value::Null)) {
                obj.remove("password");
            }
        } else {
            obj.remove("username");
            obj.remove("password");
        }
    }

    *auth_info = serde_json::from_value(auth_json).map_err(|_| {
        KubeError::Kubeconfig("failed to deserialize temp CLI kubeconfig auth info".to_owned())
    })?;
    Ok(())
}

/// Remove a per-cluster temporary CLI kubeconfig file, ignoring `NotFound`.
pub fn remove_temp_cli_kubeconfig(path: &Path) -> KubeResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KubeError::io(path, err)),
    }
}

/// Check whether `path` is an internal standalone kubeconfig managed under `<config_dir>/kubeconfigs`.
pub(crate) fn is_internal_kubeconfig_path(config_dir: Option<&Path>, path: &Path) -> bool {
    // Standalone internal kubeconfigs created by `add_cluster_from_yaml` are always regular files,
    // never symlinks. Rejecting symlink leaf paths prevents split-brain deletion (unlinking only
    // the symlink while leaving its real target kubeconfig intact on disk).
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }

    if let Some(dir) = config_dir {
        let internal_root = dir.join(KUBECONFIGS_DIR_NAME);
        return path_is_inside(path, &internal_root);
    }

    let norm = absolutize_dir(path);
    norm.parent().and_then(Path::file_name) == Some(OsStr::new(KUBECONFIGS_DIR_NAME))
        && norm
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| Uuid::parse_str(name).is_ok())
}

/// Check if `path` resides strictly inside `dir` (comparing canonicalized paths with absolute
/// lexical fallback).
pub(crate) fn path_is_inside(path: &Path, dir: &Path) -> bool {
    let norm_dir = canonicalize_or_normalize_abs(dir);
    let norm_path = canonicalize_or_normalize_abs(path);
    norm_path != norm_dir && norm_path.starts_with(&norm_dir)
}

/// Resolve a path against the current working directory if relative, then lexically normalize
/// `.` and `..` components without following symlinks.
pub(crate) fn absolutize_dir(path: &Path) -> PathBuf {
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    normalize_lexical_path(&abs)
}

/// Canonicalize `path` via the filesystem when possible, falling back to [`absolutize_dir`].
pub(crate) fn canonicalize_or_normalize_abs(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| absolutize_dir(path))
}

/// Lexically normalize `.` and `..` path components without resolving symlinks.
pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir) => {
                    out.push(component.as_os_str());
                }
                Some(Component::CurDir) => {
                    out.pop();
                    out.push(component.as_os_str());
                }
            },
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Replace the user's `$HOME` prefix with `~` strictly on a path-component boundary.
pub(crate) fn replace_home_with_tilde(path: &Path) -> String {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            default_kube_dir().and_then(|kube_dir| kube_dir.parent().map(Path::to_path_buf))
        });

    if let Some(home_dir) = home
        && let Ok(rest) = path.strip_prefix(&home_dir)
    {
        if rest.as_os_str().is_empty() {
            return "~".to_owned();
        }
        return format!("~/{}", rest.display());
    }

    path.display().to_string()
}

fn is_valid_http_url(raw: &str) -> bool {
    // Reject embedded control/whitespace characters that WHATWG `reqwest::Url::parse` silently
    // strips or percent-encodes, which would later fail RFC 3986 `http::Uri` parsing in `kube`.
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }

    let reqwest_ok = match reqwest::Url::parse(raw) {
        Ok(url) => {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    };
    if !reqwest_ok {
        return false;
    }

    // Verify strict RFC 3986 `http::Uri` compatibility identically to `kube::Config::from_custom_kubeconfig`.
    raw.parse().map(kube::Config::new).is_ok()
}

#[cfg(unix)]
fn unix_file_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn unix_file_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Guard that deletes a temporary file if dropped before `disarm()` is called.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Atomically write `content` to `dest` via a same-directory `.tmp-kh-<uuid>` file,
/// applying optional Unix file permissions (umask-proof) and fsyncing both file and parent dir.
pub(crate) fn atomic_write_file(
    dest: &Path,
    content: &[u8],
    unix_mode: Option<u32>,
) -> KubeResult<()> {
    atomic_write_file_opts(dest, content, unix_mode, true)
}

/// Atomically write `content` to `dest` via a same-directory `.tmp-kh-<uuid>` file,
/// applying optional Unix file permissions via the open file handle (`file.set_permissions`)
/// and optionally fsyncing file + parent directory when `durable_sync` is `true`.
pub(crate) fn atomic_write_file_opts(
    dest: &Path,
    content: &[u8],
    unix_mode: Option<u32>,
    durable_sync: bool,
) -> KubeResult<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| KubeError::io(parent, e))?;

    let tmp_path = parent.join(format!(".tmp-kh-{}", Uuid::new_v4()));
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(mode);
    }

    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| KubeError::io(&tmp_path, e))?;

    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| KubeError::io(&tmp_path, e))?;
    }

    file.write_all(content)
        .map_err(|e| KubeError::io(&tmp_path, e))?;
    if durable_sync {
        file.sync_all().map_err(|e| KubeError::io(&tmp_path, e))?;
    }
    drop(file);

    fs::rename(&tmp_path, dest).map_err(|e| KubeError::io(dest, e))?;
    guard.disarm();

    #[cfg(unix)]
    if durable_sync && let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_replacement_respects_component_boundary() {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        if let Some(home_dir) = home {
            let inside = home_dir.join(".kube").join("config");
            assert_eq!(replace_home_with_tilde(&inside), "~/.kube/config");

            let sibling = PathBuf::from(format!("{}2/config", home_dir.display()));
            assert_eq!(replace_home_with_tilde(&sibling), sibling.display().to_string());
        }
    }

    #[test]
    fn lexical_normalization_cleans_dot_segments() {
        let p = normalize_lexical_path(Path::new("/tmp/a/./b/../c/config"));
        assert_eq!(p, PathBuf::from("/tmp/a/c/config"));

        // Excess `..` past root must be dropped (POSIX root semantics).
        assert_eq!(
            normalize_lexical_path(Path::new("/../a/b")),
            PathBuf::from("/a/b")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/a/../../b")),
            PathBuf::from("/b")
        );
        assert_eq!(normalize_lexical_path(Path::new("/..")), PathBuf::from("/"));

        // Leading relative `..` components must be preserved rather than popping each other.
        assert_eq!(
            normalize_lexical_path(Path::new("../../a/b")),
            PathBuf::from("../../a/b")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("a/../../b")),
            PathBuf::from("../b")
        );
        assert_eq!(normalize_lexical_path(Path::new("a/..")), PathBuf::from("."));
    }

    #[test]
    fn http_url_validation_rejects_control_and_whitespace_characters() {
        assert!(is_valid_http_url("https://127.0.0.1:6443"));
        assert!(is_valid_http_url("http://[::1]:8080/k8s?foo=1"));
        assert!(!is_valid_http_url("https://127.0.0.1\n:6443"));
        assert!(!is_valid_http_url("https://127.0.0.1\r:6443"));
        assert!(!is_valid_http_url("https://127.0.0.1\t:6443"));
        assert!(!is_valid_http_url("https://127.0.0.1:6443/a b"));
        assert!(!is_valid_http_url("ftp://127.0.0.1:6443"));
    }

    #[test]
    fn temp_kubeconfig_path_bounds_oversized_ascii_cluster_ids() {
        let tmp = Path::new("/tmp/kh-unit-test");
        let normal = ClusterId::new("0123456789abcdef0123456789abcdef");
        assert_eq!(
            temp_kubeconfig_path(tmp, &normal),
            tmp.join("kh-kubeconfig-0123456789abcdef0123456789abcdef")
        );

        let oversized = ClusterId::new("a".repeat(300));
        let path = temp_kubeconfig_path(tmp, &oversized);
        let fname = path.file_name().and_then(OsStr::to_str).unwrap();
        assert_eq!(fname.len(), "kh-kubeconfig-".len() + 64);
        assert_eq!(path.parent(), Some(tmp));
    }

    #[test]
    fn delete_cluster_context_none_resolves_relative_dotdot_inside_kubeconfigs() {
        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let root = std::env::temp_dir().join(format!("kh-kc-dotdot-{}", Uuid::new_v4().simple()));
        let _tmp_guard = TempDirGuard(root.clone());

        let orig_cwd = std::env::current_dir().expect("orig cwd");
        let _cwd_guard = CwdGuard(orig_cwd);

        let yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c
    cluster:
      server: https://127.0.0.1:6443
users:
  - name: u
    user: {}
contexts:
  - name: only
    context:
      cluster: c
      user: u
current-context: only
"#;
        let added = add_cluster_from_yaml(&root, yaml).expect("add internal kubeconfig");
        let uuid_name = added
            .path
            .file_name()
            .and_then(OsStr::to_str)
            .expect("uuid filename")
            .to_owned();

        let nested = root.join(KUBECONFIGS_DIR_NAME).join("s1").join("s2");
        fs::create_dir_all(&nested).expect("create nested dir");
        std::env::set_current_dir(&nested).expect("chdir nested");

        let rel = PathBuf::from("../..").join(&uuid_name);
        let outcome =
            delete_cluster_context(&rel, "only", None).expect("delete via relative ../../<uuid>");
        assert!(
            matches!(outcome, DeleteContextOutcome::DeletedFile { .. }),
            "expected DeletedFile for relative ../../<uuid> inside kubeconfigs/, got {outcome:?}"
        );
        assert!(
            !added.path.exists(),
            "standalone internal kubeconfig must be removed"
        );
    }

    #[test]
    fn resolve_relative_paths_resolves_auth_provider_cmd_path_and_idp_ca() {
        let yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c
    cluster:
      server: https://127.0.0.1:6443
users:
  - name: u-gcp-rel
    user:
      auth-provider:
        name: gcp
        config:
          cmd-path: ./bin/fake-gcloud.py
  - name: u-gcp-bare
    user:
      auth-provider:
        name: gcp
        config:
          cmd-path: gcloud
  - name: u-oidc-rel
    user:
      auth-provider:
        name: oidc
        config:
          idp-certificate-authority: certs/idp-ca.crt
contexts:
  - name: ctx
    context:
      cluster: c
      user: u-gcp-rel
current-context: ctx
"#;
        let mut kc = parse_kubeconfig_yaml_strict(yaml).expect("parse");
        resolve_relative_paths(&mut kc, Path::new("/opt/k8s/configs"));

        let gcp_rel = kc.auth_infos[0]
            .auth_info
            .as_ref()
            .and_then(|a| a.auth_provider.as_ref())
            .and_then(|p| p.config.get("cmd-path"))
            .map(String::as_str);
        assert_eq!(gcp_rel, Some("/opt/k8s/configs/./bin/fake-gcloud.py"));

        let gcp_bare = kc.auth_infos[1]
            .auth_info
            .as_ref()
            .and_then(|a| a.auth_provider.as_ref())
            .and_then(|p| p.config.get("cmd-path"))
            .map(String::as_str);
        assert_eq!(gcp_bare, Some("gcloud"));

        let oidc_ca = kc.auth_infos[2]
            .auth_info
            .as_ref()
            .and_then(|a| a.auth_provider.as_ref())
            .and_then(|p| p.config.get("idp-certificate-authority"))
            .map(String::as_str);
        assert_eq!(oidc_ca, Some("/opt/k8s/configs/certs/idp-ca.crt"));
    }

    #[test]
    fn write_temp_cli_kubeconfig_normalizes_cluster_and_auth_fields() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let tmp = std::env::temp_dir().join(format!("kh-kc-norm-{}", Uuid::new_v4().simple()));
        let _guard = TempDirGuard(tmp.clone());

        let yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c-data
    cluster:
      server: "  https://127.0.0.1:6443  "
      tls-server-name: "\t\n "
      certificate-authority-data: "  LS0t \n LS0=  "
      certificate-authority: "  /etc/shadowed-ca.crt  "
  - name: c-file
    cluster:
      server: "  https://127.0.0.1:6444  "
      certificate-authority-data: "   "
      certificate-authority: "  /etc/ca.crt  "
users:
  - name: u-tok
    user:
      client-certificate-data: "  Q0VSVA== \n "
      client-key-data: "   "
      client-key: "  /etc/cli.key  "
      token: "  my-secret-tok  "
      tokenFile: "   "
      as: "  alice  "
      as-uid: "   "
      as-groups:
        - ""
        - "   "
        - "  devs  "
  - name: u-oidc
    user:
      auth-provider:
        name: oidc
        config:
          idp-issuer-url: "  https://idp.example.com/realms/k8s/  "
          idp-certificate-authority-data: "  SURQ \n Q0E=  "
          idp-certificate-authority: "  /etc/shadowed-idp-ca.crt  "
contexts:
  - name: ctx
    context:
      cluster: c-data
      user: u-tok
      namespace: "\t "
current-context: ctx
"#;
        let kc = parse_kubeconfig_yaml_strict(yaml).expect("parse");
        let cid = ClusterId::new("norm-unit-test");
        let path = write_temp_cli_kubeconfig(&tmp, &cid, &kc, None, None, false)
            .expect("write temp cli kubeconfig");
        let written = fs::read_to_string(&path).expect("read temp cli kubeconfig");
        let parsed = parse_kubeconfig_yaml_strict(&written).expect("reparse written kubeconfig");

        let c_data = parsed.clusters[0].cluster.as_ref().expect("c-data");
        assert_eq!(c_data.server.as_deref(), Some("https://127.0.0.1:6443"));
        assert_eq!(c_data.tls_server_name, None);
        assert_eq!(
            c_data.certificate_authority_data.as_deref(),
            Some("LS0tLS0=")
        );
        assert_eq!(
            c_data.certificate_authority, None,
            "certificate-authority must be stripped when certificate-authority-data is present"
        );

        let c_file = parsed.clusters[1].cluster.as_ref().expect("c-file");
        assert_eq!(c_file.certificate_authority_data, None);
        assert_eq!(c_file.certificate_authority.as_deref(), Some("/etc/ca.crt"));

        let u_tok = serde_json::to_value(parsed.auth_infos[0].auth_info.as_ref().expect("u-tok"))
            .expect("to_value u-tok");
        assert_eq!(u_tok["client-certificate-data"], "Q0VSVA==");
        assert!(u_tok.get("client-key-data").is_none());
        assert_eq!(u_tok["client-key"], "/etc/cli.key");
        assert_eq!(u_tok["token"], "my-secret-tok");
        assert!(u_tok.get("tokenFile").is_none());
        assert_eq!(u_tok["as"], "alice");
        assert!(u_tok.get("as-uid").is_none());
        assert_eq!(u_tok["as-groups"], serde_json::json!(["devs"]));

        let u_oidc =
            serde_json::to_value(parsed.auth_infos[1].auth_info.as_ref().expect("u-oidc"))
                .expect("to_value u-oidc");
        assert_eq!(
            u_oidc["auth-provider"]["config"]["idp-issuer-url"],
            "https://idp.example.com/realms/k8s/",
            "kubeconfig.rs must trim outer whitespace only and preserve trailing `/` on idp-issuer-url"
        );
        assert_eq!(
            u_oidc["auth-provider"]["config"]["idp-certificate-authority-data"],
            "SURQQ0E="
        );
        assert!(
            u_oidc["auth-provider"]["config"]
                .get("idp-certificate-authority")
                .is_none(),
            "idp-certificate-authority must be stripped when idp-certificate-authority-data is present"
        );
        assert_eq!(
            parsed.contexts[0]
                .context
                .as_ref()
                .and_then(|c| c.namespace.as_deref()),
            None
        );
    }

    #[test]
    fn write_temp_cli_kubeconfig_enforces_precedence_and_strips_orphan_password() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let tmp = std::env::temp_dir().join(format!("kh-kc-prec-{}", Uuid::new_v4().simple()));
        let _guard = TempDirGuard(tmp.clone());

        let yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: c-dual-ca
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: "Q0E="
      certificate-authority: /etc/shadowed-ca.crt
users:
  - name: u-auth-provider-wins
    user:
      client-certificate-data: "Q0VSVA=="
      client-certificate: /etc/shadowed.crt
      client-key-data: "S0VZ"
      client-key: /etc/shadowed.key
      auth-provider:
        name: gcp
        config:
          cmd-path: "  /usr/bin/gcloud  "
          cmd-args: "   "
          idp-certificate-authority-data: "SURQ"
          idp-certificate-authority: /etc/shadowed-idp.crt
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: /usr/bin/shadowed-exec
      token: shadowed-tok
      tokenFile: /etc/shadowed-tok
      username: alice
      password: ShadowedPassword1
  - name: u-exec-wins
    user:
      client-certificate-data: "Q0VSVA=="
      client-key-data: "S0VZ"
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: "  /usr/bin/exec-helper  "
      token: shadowed-tok
      tokenFile: /etc/shadowed-tok
      username: alice
      password: ShadowedPassword2
  - name: u-token-wins
    user:
      client-certificate: /etc/cli.crt
      client-key: /etc/cli.key
      token: "  inline-tok  "
      tokenFile: /etc/shadowed-tok
      username: alice
      password: ShadowedPassword3
  - name: u-tokenfile-wins
    user:
      tokenFile: "  /etc/tok-file  "
      username: alice
      password: ShadowedPassword4
  - name: u-basic-passwordless-empty
    user:
      client-certificate-data: "Q0VSVA=="
      client-key-data: "S0VZ"
      username: alice
      password: ""
  - name: u-basic-passwordless-omitted
    user:
      username: bob
  - name: u-orphan-empty-user
    user:
      username: ""
      password: OrphanSecretEmptyUser
  - name: u-orphan-omitted-user
    user:
      password: OrphanSecretOmittedUser
contexts:
  - name: ctx
    context:
      cluster: c-dual-ca
      user: u-auth-provider-wins
current-context: ctx
"#;
        let kc = parse_kubeconfig_yaml_strict(yaml).expect("parse");
        let cid = ClusterId::new("prec-unit-test");
        let path = write_temp_cli_kubeconfig(&tmp, &cid, &kc, None, None, false)
            .expect("write temp cli kubeconfig");
        let written = fs::read_to_string(&path).expect("read temp cli kubeconfig");

        // Zero shadowed or orphan passwords may ever be written to disk!
        for leaked in [
            "ShadowedPassword1",
            "ShadowedPassword2",
            "ShadowedPassword3",
            "ShadowedPassword4",
            "OrphanSecretEmptyUser",
            "OrphanSecretOmittedUser",
        ] {
            assert!(
                !written.contains(leaked),
                "temp CLI kubeconfig must not leak shadowed/orphan secret '{leaked}':\n{written}"
            );
        }

        let parsed = parse_kubeconfig_yaml_strict(&written).expect("reparse");
        let cluster = parsed.clusters[0].cluster.as_ref().expect("cluster");
        assert_eq!(cluster.certificate_authority_data.as_deref(), Some("Q0E="));
        assert_eq!(cluster.certificate_authority, None);

        let user_json = |name: &str| -> serde_json::Value {
            let ai = parsed
                .auth_infos
                .iter()
                .find(|u| u.name == name)
                .and_then(|u| u.auth_info.as_ref())
                .expect("user exists");
            serde_json::to_value(ai).expect("auth_info to_value")
        };

        // 1. auth-provider wins over exec/token/tokenFile/basic; dual mTLS & idp-ca stripped.
        let ap = user_json("u-auth-provider-wins");
        assert_eq!(ap["client-certificate-data"], "Q0VSVA==");
        assert!(ap.get("client-certificate").is_none());
        assert_eq!(ap["client-key-data"], "S0VZ");
        assert!(ap.get("client-key").is_none());
        assert_eq!(ap["auth-provider"]["config"]["cmd-path"], "/usr/bin/gcloud");
        assert!(ap["auth-provider"]["config"].get("cmd-args").is_none());
        assert_eq!(
            ap["auth-provider"]["config"]["idp-certificate-authority-data"],
            "SURQ"
        );
        assert!(
            ap["auth-provider"]["config"]
                .get("idp-certificate-authority")
                .is_none()
        );
        for k in ["exec", "token", "tokenFile", "username", "password"] {
            assert!(ap.get(k).is_none(), "auth-provider must strip '{k}'");
        }

        // 2. exec wins over token/tokenFile/basic; mTLS preserved; exec.command trimmed.
        let ex = user_json("u-exec-wins");
        assert_eq!(ex["client-certificate-data"], "Q0VSVA==");
        assert_eq!(ex["client-key-data"], "S0VZ");
        assert_eq!(ex["exec"]["command"], "/usr/bin/exec-helper");
        for k in ["token", "tokenFile", "username", "password"] {
            assert!(ex.get(k).is_none(), "exec must strip '{k}'");
        }

        // 3. token wins over tokenFile/basic; mTLS preserved.
        let tk = user_json("u-token-wins");
        assert_eq!(tk["client-certificate"], "/etc/cli.crt");
        assert_eq!(tk["client-key"], "/etc/cli.key");
        assert_eq!(tk["token"], "inline-tok");
        for k in ["tokenFile", "username", "password"] {
            assert!(tk.get(k).is_none(), "token must strip '{k}'");
        }

        // 4. tokenFile wins over basic.
        let tf = user_json("u-tokenfile-wins");
        assert_eq!(tf["tokenFile"], "/etc/tok-file");
        for k in ["username", "password"] {
            assert!(tf.get(k).is_none(), "tokenFile must strip '{k}'");
        }

        // 5. Passwordless Basic auth preserved (both `password: ""` and omitted), mTLS preserved.
        let b1 = user_json("u-basic-passwordless-empty");
        assert_eq!(b1["client-certificate-data"], "Q0VSVA==");
        assert_eq!(b1["client-key-data"], "S0VZ");
        assert_eq!(b1["username"], "alice");
        assert_eq!(b1["password"], "");

        let b2 = user_json("u-basic-passwordless-omitted");
        assert_eq!(b2["username"], "bob");
        assert!(b2.get("password").is_none());

        // 6. Orphan passwords stripped completely.
        let o1 = user_json("u-orphan-empty-user");
        assert!(o1.get("username").is_none());
        assert!(o1.get("password").is_none());

        let o2 = user_json("u-orphan-omitted-user");
        assert!(o2.get("username").is_none());
        assert!(o2.get("password").is_none());
    }
}
