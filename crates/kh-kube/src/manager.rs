//! Multi-cluster connection lifecycle manager (`ClusterManager`), shared connected context
//! (`ClusterConnectionContext`), zero-dep `CancellationToken`, live `ConnectionUpdate` streaming,
//! periodic 30s health polling + 15m metadata/RBAC refresh, and disconnect cleanup hooks for
//! downstream M2B/M2C subsystems (Feature F10).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use kh_core::{
    ClusterDistribution, ClusterId, ClusterMetadata, ClusterModel, ClusterPreferences,
    ClusterState, ClusterStatusPhase, UserPreferences,
};
use kube::config::Kubeconfig;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::client_builder::{
    ClientBuildOptions, build_cluster_clients, resolve_effective_proxy,
};
use crate::discovery::{
    ApiResourceResolver, DetailedSsarPermissions, check_cluster_health_with_timeout,
    check_ssar_permissions_detailed, classify_health_error, compute_resources_to_show,
    detect_cluster_metadata, discover_api_resources, discover_namespaces_detailed,
    format_sidebar_resource_key,
};
use crate::error::{KubeError, KubeResult};
use crate::kubeconfig::{
    is_internal_kubeconfig_path, load_single_context_from_file, remove_temp_cli_kubeconfig,
    write_temp_cli_kubeconfig,
};

/// Default periodic health check interval (`30s`, matching OpenLens `cluster-connection`).
pub const DEFAULT_HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Default periodic metadata & RBAC refresh interval (`15m`, matching OpenLens).
pub const DEFAULT_METADATA_REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Default connect / request timeout (`30s`).
pub const DEFAULT_MANAGER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

struct TokenInner {
    tx: watch::Sender<bool>,
    children: Mutex<Vec<Weak<TokenInner>>>,
}

/// Zero-dependency cooperative cancellation token backed by `tokio::sync::watch`.
///
/// Supports hierarchical child tokens (`child_token()`) with zero background tasks
/// and 100% cancel-safety inside `tokio::select!`.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<TokenInner>,
}

impl std::fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Create a fresh uncancelled token.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            inner: Arc::new(TokenInner {
                tx,
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    fn new_cancelled() -> Self {
        let (tx, _rx) = watch::channel(true);
        Self {
            inner: Arc::new(TokenInner {
                tx,
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Cancel this token (and all descendant child tokens derived from it).
    pub fn cancel(&self) {
        let mut stack = vec![Arc::clone(&self.inner)];
        while let Some(node) = stack.pop() {
            let was_cancelled = node.tx.send_replace(true);
            let children = std::mem::take(&mut *node.children.lock());
            if was_cancelled && children.is_empty() {
                continue;
            }
            for weak_child in children {
                if let Some(child) = weak_child.upgrade() {
                    stack.push(child);
                }
            }
        }
    }

    /// Returns `true` if this token or any ancestor token has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        *self.inner.tx.borrow()
    }

    /// Derive a child token that is cancelled when either the parent or the child is cancelled.
    pub fn child_token(&self) -> Self {
        if self.is_cancelled() {
            return Self::new_cancelled();
        }

        let child = Self::new();
        {
            let mut children = self.inner.children.lock();
            children.retain(|w| w.strong_count() > 0);
            children.push(Arc::downgrade(&child.inner));
        }

        // Re-check after releasing `children` lock so a concurrent `parent.cancel()` never slips through.
        if self.is_cancelled() {
            child.cancel();
        }

        child
    }

    /// Wait asynchronously until this token (or any ancestor) is cancelled.
    ///
    /// Spawns zero background tasks and is strictly cancel-safe in `tokio::select!`.
    pub async fn cancelled(&self) {
        let mut rx = self.inner.tx.subscribe();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Severity level for live connection progress log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionLogLevel {
    /// Informational connection step.
    Info,
    /// Non-fatal warning (e.g., broken aggregated APIService group).
    Warning,
    /// Connection or authorization error.
    Error,
}

/// Live stream event emitted by [`ClusterManager::connect`].
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionUpdate {
    /// Structured connection log line for `ClusterStatus` view.
    Log {
        /// Severity level.
        level: ConnectionLogLevel,
        /// Human-readable message.
        message: String,
    },
    /// Cluster state transitioned (`Connecting`, `Connected`, `Disconnected`, RBAC updated, etc.).
    StateChanged(ClusterState),
    /// Cluster metadata updated (`version`, `cluster_id`, `distribution`, `nodes_count`, `last_seen`).
    MetadataChanged(ClusterMetadata),
    /// `GET /api/v1/namespaces` returned HTTP 403 Forbidden and fell back to context namespace.
    NamespaceListForbidden {
        /// Affected cluster ID.
        cluster_id: ClusterId,
        /// Fallback namespace from kubeconfig context, if any.
        fallback_namespace: Option<String>,
    },
}

impl ConnectionUpdate {
    /// Create an informational log update.
    pub fn info(message: impl Into<String>) -> Self {
        Self::Log {
            level: ConnectionLogLevel::Info,
            message: message.into(),
        }
    }

    /// Create a warning log update.
    pub fn warning(message: impl Into<String>) -> Self {
        Self::Log {
            level: ConnectionLogLevel::Warning,
            message: message.into(),
        }
    }

    /// Create an error log update.
    pub fn error(message: impl Into<String>) -> Self {
        Self::Log {
            level: ConnectionLogLevel::Error,
            message: message.into(),
        }
    }
}

/// Synchronous cleanup hook invoked when [`ClusterManager::disconnect`] runs for a cluster
/// (used by M2B `WatchMultiplexer` and M2C `PortForwardManager`).
pub type DisconnectHook = Arc<dyn Fn() + Send + Sync>;

/// Runtime configuration for [`ClusterManager`].
#[derive(Debug, Clone)]
pub struct ClusterManagerConfig {
    /// Global user preferences (`https_proxy`, `allow_untrusted_cas`, etc.).
    pub global_preferences: UserPreferences,
    /// Directory where per-cluster `0o600` temp CLI kubeconfigs are stored.
    pub temp_dir: PathBuf,
    /// Optional application config dir (used for internal kubeconfig detection).
    pub config_dir: Option<PathBuf>,
    /// Periodic `/version` health check interval (default: 30s).
    pub health_poll_interval: Duration,
    /// Periodic metadata + RBAC/API discovery refresh interval (default: 15m).
    pub metadata_refresh_interval: Duration,
    /// Per-request connect & HTTP timeout (default: 30s).
    pub request_timeout: Duration,
    /// Explicit `NO_PROXY` override (None => read env vars).
    pub no_proxy_override: Option<String>,
    /// Explicit OS CA bundle override (for deterministic TLS tests).
    pub system_ca_file_override: Option<PathBuf>,
}

impl Default for ClusterManagerConfig {
    fn default() -> Self {
        Self {
            global_preferences: UserPreferences::default(),
            temp_dir: std::env::temp_dir(),
            config_dir: None,
            health_poll_interval: DEFAULT_HEALTH_POLL_INTERVAL,
            metadata_refresh_interval: DEFAULT_METADATA_REFRESH_INTERVAL,
            request_timeout: DEFAULT_MANAGER_REQUEST_TIMEOUT,
            no_proxy_override: None,
            system_ca_file_override: None,
        }
    }
}

/// Shared connected cluster context consumed by M2B (`ClusterClient`, `WatchMultiplexer`),
/// M2C (`PortForwardManager`, `MetricsClient`), and M4–M6 UI views.
pub struct ClusterConnectionContext {
    /// Connected cluster identifier.
    pub cluster_id: ClusterId,
    /// Configured `kube::Client` (`default_retry = false`).
    pub kube_client: kube::Client,
    /// Configured matching `reqwest::Client`.
    pub http_client: reqwest::Client,
    /// Resolved auth & multi-value impersonation headers (use [`Self::http_request`] to preserve
    /// repeated `impersonate-group` headers cleanly on `reqwest` requests).
    pub default_headers: reqwest::header::HeaderMap,
    /// Normalized API server base URL.
    pub api_base_url: String,
    /// Multi-version API resource resolver populated by `/api` and `/apis` discovery.
    pub api_resolver: Arc<RwLock<ApiResourceResolver>>,
    /// Live reactive cluster state (`online`, `accessible`, `ready`, `phase`, RBAC fields).
    pub state: Arc<RwLock<ClusterState>>,
    /// Live cluster metadata (`version`, `cluster_id`, `distribution`, `nodes_count`, `last_seen`).
    pub metadata: Arc<RwLock<ClusterMetadata>>,
    /// Path to the active per-cluster `0o600` temporary CLI kubeconfig file.
    pub temp_kubeconfig_path: PathBuf,
    /// Source kubeconfig file path on disk.
    pub kubeconfig_path: PathBuf,
    /// Source context name inside `kubeconfig_path`.
    pub context_name: String,
    /// Snapshot of cluster preferences when connection started.
    pub preferences: ClusterPreferences,
    /// Optional credential expiration timestamp reported by an `exec` credential plugin.
    ///
    /// Note: `exec` plugins are executed upfront during client setup (preserving
    /// `CWD = dirname(kubeconfig)` and `reqwest::Client` parity); callers can inspect this
    /// timestamp to warn or trigger a reconnect before short-lived credentials expire.
    pub credential_expiration: Option<jiff::Timestamp>,
    /// Effective per-request timeout enforced on non-watch health and discovery RPCs.
    pub request_timeout: Duration,
    /// Cooperative cancellation token triggered immediately on [`ClusterManager::disconnect`].
    pub cancellation_token: CancellationToken,
}

struct RegisteredCluster {
    model: ClusterModel,
    state: Arc<RwLock<ClusterState>>,
    metadata: Arc<RwLock<ClusterMetadata>>,
    temp_file_lock: Arc<Mutex<()>>,
}

struct ActiveConnection {
    generation: u64,
    context: Option<Arc<ClusterConnectionContext>>,
    isolated_kubeconfig: Option<Kubeconfig>,
    context_default_namespace: Option<String>,
    temp_kubeconfig_path: PathBuf,
    temp_file_lock: Arc<Mutex<()>>,
    cancellation_token: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    disconnect_hooks: Vec<DisconnectHook>,
}

struct ClusterManagerInner {
    config: RwLock<ClusterManagerConfig>,
    clusters: RwLock<HashMap<ClusterId, RegisteredCluster>>,
    active_connections: RwLock<HashMap<ClusterId, ActiveConnection>>,
    /// Stable per-`ClusterId` temp-file mutex registry (weak references so removed clusters never
    /// leak memory, while overlapping `remove_cluster` + immediate re-`register_cluster`/`connect`
    /// for the same ID share the exact same mutex).
    ///
    /// Leaf lock: acquired briefly in `temp_file_lock_for` and released BEFORE any other lock.
    temp_file_locks: RwLock<HashMap<ClusterId, Weak<Mutex<()>>>>,
    next_generation: AtomicU64,
}

impl ClusterManagerInner {
    fn temp_file_lock_for(&self, id: &ClusterId) -> Arc<Mutex<()>> {
        if let Some(existing) = self.temp_file_locks.read().get(id).and_then(Weak::upgrade) {
            return existing;
        }
        let mut locks = self.temp_file_locks.write();
        if let Some(existing) = locks.get(id).and_then(Weak::upgrade) {
            return existing;
        }
        if locks.len() >= 64 {
            locks.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id.clone(), Arc::downgrade(&lock));
        lock
    }
}

/// Multi-cluster lifecycle manager coordinating connection setup, live update streaming,
/// periodic health/metadata/RBAC polling, temp CLI kubeconfigs, and clean disconnect teardown.
pub struct ClusterManager {
    inner: Arc<ClusterManagerInner>,
}

impl ClusterManager {
    /// Construct a new [`ClusterManager`] with the provided configuration.
    pub fn new(config: ClusterManagerConfig) -> Self {
        Self {
            inner: Arc::new(ClusterManagerInner {
                config: RwLock::new(config),
                clusters: RwLock::new(HashMap::new()),
                active_connections: RwLock::new(HashMap::new()),
                temp_file_locks: RwLock::new(HashMap::new()),
                next_generation: AtomicU64::new(1),
            }),
        }
    }

    /// Register or update a [`ClusterModel`]. Preserves live state/metadata if already registered.
    pub fn register_cluster(&self, model: ClusterModel) {
        // Acquire/release leaf `temp_file_locks` BEFORE locking `clusters`.
        let temp_file_lock = self.inner.temp_file_lock_for(&model.id);
        let mut clusters = self.inner.clusters.write();
        if let Some(existing) = clusters.get_mut(&model.id) {
            existing.model = model;
        } else {
            let metadata = Arc::new(RwLock::new(model.metadata.clone()));
            let state = Arc::new(RwLock::new(ClusterState::default()));
            clusters.insert(
                model.id.clone(),
                RegisteredCluster {
                    model,
                    state,
                    metadata,
                    temp_file_lock,
                },
            );
        }
    }

    /// Unregister a cluster and cleanly tear down any active connection.
    ///
    /// Holds `clusters.write()` across `active_connections.write().remove(id)` so a concurrent
    /// `register_cluster(id) + connect(id)` cannot interleave and have its new connection torn
    /// down while resetting the removed cluster's orphaned state.
    pub fn remove_cluster(&self, id: &ClusterId) -> KubeResult<()> {
        let removed_active = {
            let mut clusters = self.inner.clusters.write();
            let removed_cluster = clusters
                .remove(id)
                .ok_or_else(|| KubeError::ClusterNotFound(id.as_str().to_owned()))?;
            let removed_active = self.inner.active_connections.write().remove(id);
            if let Some(ref active) = removed_active {
                active.cancellation_token.cancel();
            }
            {
                let mut st = removed_cluster.state.write();
                *st = ClusterState::default();
                st.phase = ClusterStatusPhase::Disconnected;
            }
            removed_active
        };

        if let Some(active) = removed_active {
            teardown_active_connection(&self.inner, id, active);
        }

        Ok(())
    }

    /// Connect to a registered cluster, returning a live stream of [`ConnectionUpdate`] events.
    ///
    /// If the cluster already has an active connection, atomically replaces it and tears down
    /// the previous connection cleanly without dropping any hooks or tasks.
    pub fn connect(&self, id: &ClusterId) -> KubeResult<mpsc::Receiver<ConnectionUpdate>> {
        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
        let token = CancellationToken::new();
        let temp_dir = self.inner.config.read().temp_dir.clone();
        let temp_path = crate::kubeconfig::temp_kubeconfig_path(&temp_dir, id);

        let (tx, rx) = mpsc::channel::<ConnectionUpdate>(128);

        // Lock order: `clusters.read()` -> `active_connections.write()` -> `state_arc.write()`.
        // Holding `active_connections.write()` across `insert`, `prev.cancel()`, and
        // `state_arc.write()` prevents a concurrent `disconnect()` or newer `connect()` from
        // interleaving and leaving `ClusterState` permanently stuck in `Connecting`.
        let (model, state_arc, metadata_arc, temp_file_lock, replaced, initial_state) = {
            let clusters = self.inner.clusters.read();
            let entry = clusters
                .get(id)
                .ok_or_else(|| KubeError::ClusterNotFound(id.as_str().to_owned()))?;
            let model = entry.model.clone();
            let state_arc = Arc::clone(&entry.state);
            let metadata_arc = Arc::clone(&entry.metadata);
            let temp_file_lock = Arc::clone(&entry.temp_file_lock);

            let new_active = ActiveConnection {
                generation,
                context: None,
                isolated_kubeconfig: None,
                context_default_namespace: None,
                temp_kubeconfig_path: temp_path,
                temp_file_lock: Arc::clone(&temp_file_lock),
                cancellation_token: token.clone(),
                tasks: Vec::new(),
                disconnect_hooks: Vec::new(),
            };

            let mut active = self.inner.active_connections.write();
            let replaced = active.insert(id.clone(), new_active);

            if let Some(ref prev) = replaced {
                prev.cancellation_token.cancel();
            }

            let initial_state = {
                let mut st = state_arc.write();
                st.disconnected = false;
                st.online = false;
                st.accessible = false;
                st.ready = false;
                st.phase = st.derive_phase(false);
                st.clone()
            };

            drop(active);

            (
                model,
                state_arc,
                metadata_arc,
                temp_file_lock,
                replaced,
                initial_state,
            )
        };

        if let Some(prev) = replaced {
            teardown_active_connection(&self.inner, id, prev);
        }

        send_update(&tx, ConnectionUpdate::StateChanged(initial_state));
        send_update(&tx, ConnectionUpdate::info("Starting connection ..."));

        let weak_inner = Arc::downgrade(&self.inner);
        let cluster_id = id.clone();
        let connect_token = token.clone();
        let handle = tokio::spawn(async move {
            run_connect_lifecycle(ConnectLifecycleArgs {
                weak_inner,
                cluster_id,
                generation,
                model,
                state_arc,
                metadata_arc,
                temp_file_lock,
                token: connect_token,
                tx,
            })
            .await;
        });

        // Attach the activation task handle unless disconnect() or a newer connect() replaced us.
        let mut active = self.inner.active_connections.write();
        if let Some(entry) = active.get_mut(id)
            && entry.generation == generation
        {
            entry.tasks.push(handle);
        } else {
            handle.abort();
        }

        Ok(rx)
    }

    /// Disconnect a cluster: cancels its [`CancellationToken`], aborts all background tasks,
    /// invokes all registered [`DisconnectHook`]s, deletes its temp `0o600` CLI kubeconfig,
    /// drops its clients/resolver cache, and resets [`ClusterState`] to disconnected.
    pub fn disconnect(&self, id: &ClusterId) -> KubeResult<()> {
        // Lock order: `clusters.read()` -> `active_connections.write()` -> `entry.state.write()`.
        // Holding `clusters.read()` across `active_connections.write().remove(id)` and resetting
        // `entry.state` atomically prevents concurrent `remove_cluster + register_cluster + connect`
        // from having its new generation torn down or leaving stale `Connecting` state.
        let removed = {
            let clusters = self.inner.clusters.read();
            let entry = clusters
                .get(id)
                .ok_or_else(|| KubeError::ClusterNotFound(id.as_str().to_owned()))?;
            let mut active = self.inner.active_connections.write();
            let removed = active.remove(id);
            if let Some(ref conn) = removed {
                conn.cancellation_token.cancel();
            }
            {
                let mut st = entry.state.write();
                *st = ClusterState::default();
                st.phase = ClusterStatusPhase::Disconnected;
            }
            removed
        };

        if let Some(active) = removed {
            teardown_active_connection(&self.inner, id, active);
        }

        Ok(())
    }

    /// Disconnect all currently active clusters cleanly.
    pub fn disconnect_all(&self) {
        let drained: Vec<(ClusterId, ActiveConnection)> = {
            let clusters = self.inner.clusters.read();
            let mut active = self.inner.active_connections.write();
            let drained: Vec<(ClusterId, ActiveConnection)> = active.drain().collect();
            for (id, conn) in &drained {
                conn.cancellation_token.cancel();
                if let Some(entry) = clusters.get(id) {
                    let mut st = entry.state.write();
                    *st = ClusterState::default();
                    st.phase = ClusterStatusPhase::Disconnected;
                }
            }
            drained
        };

        for (id, active) in drained {
            teardown_active_connection(&self.inner, &id, active);
        }
    }

    /// Register a synchronous cleanup hook that fires when `id` disconnects.
    pub fn register_disconnect_hook(&self, id: &ClusterId, hook: DisconnectHook) -> KubeResult<()> {
        let clusters = self.inner.clusters.read();
        if !clusters.contains_key(id) {
            return Err(KubeError::ClusterNotFound(id.as_str().to_owned()));
        }
        if let Some(active) = self.inner.active_connections.write().get_mut(id) {
            active.disconnect_hooks.push(hook);
            Ok(())
        } else {
            Err(KubeError::Kubeconfig(format!(
                "cluster '{}' is not currently connected",
                id.as_str()
            )))
        }
    }

    /// Update per-cluster preferences (`default_namespace`, `https_proxy`, etc.).
    ///
    /// Validates proxy settings atomically before committing preferences. When the cluster is
    /// connected, rewrites `<temp_dir>/kh-kubeconfig-<cluster_id>` atomically (`0o600`) under
    /// the per-cluster temp-file lock so `disconnect()` can never leave a resurrected file.
    pub fn update_cluster_preferences(
        &self,
        id: &ClusterId,
        prefs: ClusterPreferences,
    ) -> KubeResult<()> {
        let temp_file_lock = {
            let clusters = self.inner.clusters.read();
            let entry = clusters
                .get(id)
                .ok_or_else(|| KubeError::ClusterNotFound(id.as_str().to_owned()))?;
            Arc::clone(&entry.temp_file_lock)
        };

        let _file_guard = temp_file_lock.lock();
        let cfg = self.inner.config.read().clone();
        let build_opts = build_options_from_manager_config(&cfg);

        let active_snapshot = {
            let active = self.inner.active_connections.read();
            active.get(id).and_then(|conn| {
                if conn.cancellation_token.is_cancelled() {
                    return None;
                }
                conn.isolated_kubeconfig.clone().map(|kc| {
                    (
                        kc,
                        conn.context_default_namespace.clone(),
                        conn.context.as_ref().map(|c| c.api_base_url.clone()),
                        conn.generation,
                    )
                })
            })
        };

        // Validate proxy configuration BEFORE mutating `entry.model.preferences`.
        let rewrite_plan = if let Some((isolated_kc, ctx_default_ns, api_base_url, gen_id)) =
            active_snapshot
        {
            let effective_ns = prefs
                .default_namespace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(ctx_default_ns);

            let kubeconfig_proxy = isolated_kc
                .clusters
                .first()
                .and_then(|c| c.cluster.as_ref())
                .and_then(|c| c.proxy_url.as_deref());

            let target_url = api_base_url.as_deref().unwrap_or("https://127.0.0.1:6443");
            let effective_proxy =
                resolve_effective_proxy(target_url, kubeconfig_proxy, &prefs, &build_opts)?;

            let cluster_insecure = isolated_kc
                .clusters
                .first()
                .and_then(|c| c.cluster.as_ref())
                .and_then(|c| c.insecure_skip_tls_verify)
                .unwrap_or(false);
            let effective_insecure = cluster_insecure || cfg.global_preferences.allow_untrusted_cas;

            Some((
                isolated_kc,
                effective_ns,
                effective_proxy,
                effective_insecure,
                gen_id,
            ))
        } else {
            if prefs
                .https_proxy
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                let _ = resolve_effective_proxy(
                    "https://127.0.0.1:6443",
                    None,
                    &prefs,
                    &ClientBuildOptions::default(),
                )?;
            }
            None
        };

        // Commit preferences only after validation passes.
        {
            let mut clusters = self.inner.clusters.write();
            let entry = clusters
                .get_mut(id)
                .ok_or_else(|| KubeError::ClusterNotFound(id.as_str().to_owned()))?;
            entry.model.preferences = prefs;
        }

        if let Some((isolated_kc, effective_ns, effective_proxy, effective_insecure, gen_id)) =
            rewrite_plan
        {
            let still_active = {
                let active = self.inner.active_connections.read();
                active
                    .get(id)
                    .is_some_and(|c| c.generation == gen_id && !c.cancellation_token.is_cancelled())
            };
            if still_active {
                write_temp_cli_kubeconfig(
                    &cfg.temp_dir,
                    id,
                    &isolated_kc,
                    effective_ns.as_deref(),
                    effective_proxy.as_deref(),
                    effective_insecure,
                )?;
            }
        }

        Ok(())
    }

    /// Update global user preferences (`https_proxy`, `allow_untrusted_cas`, etc.).
    pub fn update_global_preferences(&self, prefs: UserPreferences) {
        self.inner.config.write().global_preferences = prefs;
    }

    /// Read the current [`ClusterState`] snapshot for a registered cluster.
    pub fn state(&self, id: &ClusterId) -> Option<ClusterState> {
        self.inner
            .clusters
            .read()
            .get(id)
            .map(|c| c.state.read().clone())
    }

    /// Read the current [`ClusterMetadata`] snapshot for a registered cluster.
    pub fn metadata(&self, id: &ClusterId) -> Option<ClusterMetadata> {
        self.inner
            .clusters
            .read()
            .get(id)
            .map(|c| c.metadata.read().clone())
    }

    /// Return the active per-cluster temporary CLI kubeconfig path if currently connected.
    pub fn temp_kubeconfig_path(&self, id: &ClusterId) -> Option<PathBuf> {
        self.inner
            .active_connections
            .read()
            .get(id)
            .and_then(|conn| conn.context.as_ref().map(|c| c.temp_kubeconfig_path.clone()))
    }

    /// Return the shared [`ClusterConnectionContext`] if currently connected.
    pub fn connection_context(&self, id: &ClusterId) -> Option<Arc<ClusterConnectionContext>> {
        self.inner
            .active_connections
            .read()
            .get(id)
            .and_then(|conn| conn.context.clone())
    }

    /// List all registered [`ClusterModel`] snapshots.
    pub fn list_clusters(&self) -> Vec<ClusterModel> {
        self.inner
            .clusters
            .read()
            .values()
            .map(|entry| {
                let mut model = entry.model.clone();
                model.metadata = entry.metadata.read().clone();
                model
            })
            .collect()
    }
}

impl Drop for ClusterManager {
    fn drop(&mut self) {
        self.disconnect_all();
    }
}

fn send_update(tx: &mpsc::Sender<ConnectionUpdate>, update: ConnectionUpdate) {
    if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(update) {
        tracing::debug!("dropping ConnectionUpdate because receiver channel is full");
    }
}

fn teardown_active_connection(
    inner: &ClusterManagerInner,
    id: &ClusterId,
    mut active: ActiveConnection,
) {
    // 1. Cancel token first so no in-flight task can mutate state/metadata after this point.
    active.cancellation_token.cancel();

    // 2. Abort all spawned background tasks for this generation.
    for handle in active.tasks.drain(..) {
        handle.abort();
    }

    // 3. Remove temp kubeconfig ONLY when no newer generation owns `id` in `active_connections`.
    // Lock order: `temp_file_lock` -> `active_connections.read()`.
    {
        let _file_guard = active.temp_file_lock.lock();
        if !inner.active_connections.read().contains_key(id) {
            let _ = remove_temp_cli_kubeconfig(&active.temp_kubeconfig_path);
        }
    }

    // 4. Invoke disconnect hooks outside all locks so hooks can freely inspect ClusterManager.
    for hook in active.disconnect_hooks.drain(..) {
        hook();
    }
}

fn build_options_from_manager_config(cfg: &ClusterManagerConfig) -> ClientBuildOptions {
    ClientBuildOptions {
        global_https_proxy: cfg.global_preferences.https_proxy.clone(),
        allow_untrusted_cas: cfg.global_preferences.allow_untrusted_cas,
        request_timeout: Some(cfg.request_timeout),
        no_proxy_override: cfg.no_proxy_override.clone(),
        system_ca_file_override: cfg.system_ca_file_override.clone(),
    }
}

struct ConnectLifecycleArgs {
    weak_inner: Weak<ClusterManagerInner>,
    cluster_id: ClusterId,
    generation: u64,
    model: ClusterModel,
    state_arc: Arc<RwLock<ClusterState>>,
    metadata_arc: Arc<RwLock<ClusterMetadata>>,
    temp_file_lock: Arc<Mutex<()>>,
    token: CancellationToken,
    tx: mpsc::Sender<ConnectionUpdate>,
}

async fn run_connect_lifecycle(args: ConnectLifecycleArgs) {
    let ConnectLifecycleArgs {
        weak_inner,
        cluster_id,
        generation,
        model,
        state_arc,
        metadata_arc,
        temp_file_lock,
        token,
        tx,
    } = args;
    let Some(inner) = weak_inner.upgrade() else {
        return;
    };
    let cfg = inner.config.read().clone();
    drop(inner);

    let kubeconfig_path = PathBuf::from(&model.kube_config_path);
    let config_dir_for_load = cfg.config_dir.clone();
    let kc_path_for_load = kubeconfig_path.clone();
    let ctx_name_for_load = model.context_name.clone();

    let split_ctx = match tokio::task::spawn_blocking(move || {
        let is_internal =
            is_internal_kubeconfig_path(config_dir_for_load.as_deref(), &kc_path_for_load);
        load_single_context_from_file(&kc_path_for_load, &ctx_name_for_load, is_internal)
    })
    .await
    {
        Ok(Ok(ctx)) => ctx,
        Ok(Err(err)) => {
            emit_client_build_error(&state_arc, &token, &tx, &err);
            return;
        }
        Err(join_err) => {
            emit_client_build_error(
                &state_arc,
                &token,
                &tx,
                &KubeError::Kubeconfig(format!("kubeconfig load task failed: {join_err}")),
            );
            return;
        }
    };

    if token.is_cancelled() {
        return;
    }

    let build_opts = build_options_from_manager_config(&cfg);
    let built = match build_cluster_clients(
        &kubeconfig_path,
        &split_ctx.kubeconfig,
        &model.preferences,
        &build_opts,
    )
    .await
    {
        Ok(clients) => clients,
        Err(err) => {
            emit_client_build_error(&state_arc, &token, &tx, &err);
            return;
        }
    };

    if token.is_cancelled() {
        return;
    }

    let effective_namespace = model
        .preferences
        .default_namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| built.default_namespace.clone());

    let expected_temp_path = crate::kubeconfig::temp_kubeconfig_path(&cfg.temp_dir, &cluster_id);
    let api_resolver = Arc::new(RwLock::new(ApiResourceResolver::default()));
    let conn_ctx = Arc::new(ClusterConnectionContext {
        cluster_id: cluster_id.clone(),
        kube_client: built.kube_client.clone(),
        http_client: built.http_client.clone(),
        default_headers: built.default_headers.clone(),
        api_base_url: built.api_base_url.clone(),
        api_resolver: Arc::clone(&api_resolver),
        state: Arc::clone(&state_arc),
        metadata: Arc::clone(&metadata_arc),
        temp_kubeconfig_path: expected_temp_path,
        kubeconfig_path: kubeconfig_path.clone(),
        context_name: model.context_name.clone(),
        preferences: model.preferences.clone(),
        credential_expiration: built.credential_expiration,
        request_timeout: built.request_timeout,
        cancellation_token: token.clone(),
    });

    // Write temp CLI kubeconfig & attach `conn_ctx` off-executor under `temp_file_lock`.
    // Verifies `entry.generation == generation && !token.is_cancelled()` BEFORE touching disk,
    // and never deletes a shared temp file when a newer generation owns `cluster_id`.
    let temp_dir_for_write = cfg.temp_dir.clone();
    let cluster_id_for_write = cluster_id.clone();
    let isolated_for_write = split_ctx.kubeconfig.clone();
    let eff_ns_for_write = effective_namespace.clone();
    let eff_proxy_for_write = built.effective_proxy.clone();
    let eff_insecure = built.effective_insecure_tls;
    let default_ns_for_attach = built.default_namespace.clone();
    let conn_ctx_for_attach = Arc::clone(&conn_ctx);
    let weak_for_attach = weak_inner.clone();
    let token_for_attach = token.clone();
    let temp_file_lock_for_write = Arc::clone(&temp_file_lock);

    let attached = match tokio::task::spawn_blocking(move || -> KubeResult<bool> {
        let _file_guard = temp_file_lock_for_write.lock();
        let Some(inner) = weak_for_attach.upgrade() else {
            return Ok(false);
        };
        {
            let active = inner.active_connections.read();
            let Some(entry) = active.get(&cluster_id_for_write) else {
                return Ok(false);
            };
            if entry.generation != generation || token_for_attach.is_cancelled() {
                return Ok(false);
            }
        }

        let written_path = write_temp_cli_kubeconfig(
            &temp_dir_for_write,
            &cluster_id_for_write,
            &isolated_for_write,
            eff_ns_for_write.as_deref(),
            eff_proxy_for_write.as_deref(),
            eff_insecure,
        )?;

        let mut active = inner.active_connections.write();
        match active.get_mut(&cluster_id_for_write) {
            Some(entry) if entry.generation == generation && !token_for_attach.is_cancelled() => {
                entry.context = Some(conn_ctx_for_attach);
                entry.isolated_kubeconfig = Some(isolated_for_write);
                entry.context_default_namespace = default_ns_for_attach;
                entry.temp_kubeconfig_path = written_path;
                Ok(true)
            }
            Some(_) => {
                // Superseded by a newer generation; never delete the newer generation's path.
                Ok(false)
            }
            None => {
                // Disconnected while writing; no active owner remains so clean up immediately.
                let _ = remove_temp_cli_kubeconfig(&written_path);
                Ok(false)
            }
        }
    })
    .await
    {
        Ok(Ok(ok)) => ok,
        Ok(Err(err)) => {
            emit_client_build_error(&state_arc, &token, &tx, &err);
            return;
        }
        Err(join_err) => {
            emit_client_build_error(
                &state_arc,
                &token,
                &tx,
                &KubeError::Kubeconfig(format!("temp kubeconfig write task failed: {join_err}")),
            );
            return;
        }
    };

    if !attached || token.is_cancelled() {
        return;
    }

    send_update(&tx, ConnectionUpdate::info("Refreshing connection status ..."));

    let health =
        check_cluster_health_with_timeout(&conn_ctx.kube_client, conn_ctx.request_timeout).await;
    if token.is_cancelled() {
        return;
    }

    let is_accessible = apply_health_result(&state_arc, &metadata_arc, &token, &health, &tx);

    if is_accessible {
        send_update(
            &tx,
            ConnectionUpdate::info("Refreshing cluster accessibility ..."),
        );

        let ready = refresh_accessibility_and_metadata(
            &weak_inner,
            &conn_ctx,
            built.default_namespace.as_deref(),
            health.git_version.as_deref(),
            &tx,
        )
        .await;

        if token.is_cancelled() {
            return;
        }

        if ready {
            send_update(
                &tx,
                ConnectionUpdate::info("Connected, waiting for view to load ..."),
            );
        }
    }

    // Spawn periodic 30s health polling & 15m metadata/RBAC refresh loops.
    let health_handle = spawn_health_poll_loop(
        weak_inner.clone(),
        Arc::clone(&conn_ctx),
        built.default_namespace.clone(),
        cfg.health_poll_interval,
        tx.clone(),
    );
    let metadata_handle = spawn_metadata_refresh_loop(
        weak_inner.clone(),
        Arc::clone(&conn_ctx),
        built.default_namespace.clone(),
        cfg.metadata_refresh_interval,
        tx,
    );

    if let Some(inner) = weak_inner.upgrade() {
        let mut active = inner.active_connections.write();
        if let Some(entry) = active.get_mut(&cluster_id)
            && entry.generation == generation
            && !token.is_cancelled()
        {
            entry.tasks.push(health_handle);
            entry.tasks.push(metadata_handle);
        } else {
            health_handle.abort();
            metadata_handle.abort();
        }
    } else {
        health_handle.abort();
        metadata_handle.abort();
    }
}

fn spawn_health_poll_loop(
    weak_inner: Weak<ClusterManagerInner>,
    conn_ctx: Arc<ClusterConnectionContext>,
    context_default_ns: Option<String>,
    interval: Duration,
    tx: mpsc::Sender<ConnectionUpdate>,
) -> JoinHandle<()> {
    let poll_interval = interval.max(Duration::from_millis(10));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick (initial health check already ran).
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = conn_ctx.cancellation_token.cancelled() => break,
                _ = ticker.tick() => {
                    let health = check_cluster_health_with_timeout(
                        &conn_ctx.kube_client,
                        conn_ctx.request_timeout,
                    )
                    .await;
                    if conn_ctx.cancellation_token.is_cancelled() {
                        break;
                    }
                    let accessible = apply_health_result(
                        &conn_ctx.state,
                        &conn_ctx.metadata,
                        &conn_ctx.cancellation_token,
                        &health,
                        &tx,
                    );

                    // If cluster just recovered to accessible and discovery has not completed yet,
                    // populate accessibility & metadata immediately.
                    let needs_initial_discovery = accessible && !conn_ctx.state.read().ready;
                    if needs_initial_discovery {
                        let _ = refresh_accessibility_and_metadata(
                            &weak_inner,
                            &conn_ctx,
                            context_default_ns.as_deref(),
                            health.git_version.as_deref(),
                            &tx,
                        )
                        .await;
                    }
                }
            }
        }
    })
}

fn spawn_metadata_refresh_loop(
    weak_inner: Weak<ClusterManagerInner>,
    conn_ctx: Arc<ClusterConnectionContext>,
    context_default_ns: Option<String>,
    interval: Duration,
    tx: mpsc::Sender<ConnectionUpdate>,
) -> JoinHandle<()> {
    let refresh_interval = interval.max(Duration::from_millis(20));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(refresh_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = conn_ctx.cancellation_token.cancelled() => break,
                _ = ticker.tick() => {
                    let is_available = conn_ctx.state.read().is_available();
                    if !is_available {
                        continue;
                    }
                    let known_ver = conn_ctx.metadata.read().version.clone();
                    let _ = refresh_accessibility_and_metadata(
                        &weak_inner,
                        &conn_ctx,
                        context_default_ns.as_deref(),
                        known_ver.as_deref(),
                        &tx,
                    )
                    .await;
                }
            }
        }
    })
}

fn emit_client_build_error(
    state_arc: &Arc<RwLock<ClusterState>>,
    token: &CancellationToken,
    tx: &mpsc::Sender<ConnectionUpdate>,
    err: &KubeError,
) {
    let classified = classify_health_error(err);
    let new_state = {
        let mut st = state_arc.write();
        if token.is_cancelled() {
            return;
        }
        st.online = classified.online;
        st.accessible = classified.accessible;
        st.ready = false;
        st.phase = st.derive_phase(false);
        st.clone()
    };
    if let Some(msg) = classified.error_message {
        send_update(tx, ConnectionUpdate::error(msg));
    }
    send_update(tx, ConnectionUpdate::StateChanged(new_state));
}

fn apply_health_result(
    state_arc: &Arc<RwLock<ClusterState>>,
    metadata_arc: &Arc<RwLock<ClusterMetadata>>,
    token: &CancellationToken,
    health: &crate::discovery::HealthCheckResult,
    tx: &mpsc::Sender<ConnectionUpdate>,
) -> bool {
    let state_changed = {
        let mut st = state_arc.write();
        if token.is_cancelled() {
            return false;
        }
        let prev = st.clone();
        st.online = health.online;
        st.accessible = health.accessible;
        if !health.accessible {
            st.ready = false;
        }
        st.phase = st.derive_phase(false);
        if *st != prev {
            Some(st.clone())
        } else {
            None
        }
    };

    if let Some(err_msg) = &health.error_message {
        send_update(tx, ConnectionUpdate::error(err_msg.clone()));
    }
    if let Some(st) = state_changed {
        send_update(tx, ConnectionUpdate::StateChanged(st));
    }

    if health.accessible {
        let updated_meta = {
            let mut meta = metadata_arc.write();
            if token.is_cancelled() {
                return false;
            }
            if let Some(ref v) = health.git_version {
                meta.version = Some(v.clone());
            }
            if let Some(ref ts) = health.last_seen {
                meta.last_seen = Some(ts.clone());
            }
            meta.clone()
        };
        send_update(tx, ConnectionUpdate::MetadataChanged(updated_meta));
    }

    health.accessible
}

async fn refresh_accessibility_and_metadata(
    weak_inner: &Weak<ClusterManagerInner>,
    conn_ctx: &ClusterConnectionContext,
    context_default_ns: Option<&str>,
    known_git_version: Option<&str>,
    tx: &mpsc::Sender<ConnectionUpdate>,
) -> bool {
    let accessible_namespaces = weak_inner
        .upgrade()
        .and_then(|inner| {
            inner
                .clusters
                .read()
                .get(&conn_ctx.cluster_id)
                .map(|c| c.model.accessible_namespaces.clone())
        })
        .unwrap_or_default();

    let prior_allowed_namespaces = conn_ctx.state.read().allowed_namespaces.clone();
    let timeout = conn_ctx.request_timeout;

    let (ssar_res, ns_res, api_disc_res) = tokio::join!(
        tokio::time::timeout(
            timeout,
            check_ssar_permissions_detailed(&conn_ctx.kube_client)
        ),
        tokio::time::timeout(
            timeout,
            discover_namespaces_detailed(
                &conn_ctx.kube_client,
                &accessible_namespaces,
                context_default_ns,
            ),
        ),
        tokio::time::timeout(timeout, discover_api_resources(&conn_ctx.kube_client)),
    );

    if conn_ctx.cancellation_token.is_cancelled() {
        return false;
    }

    let ssar = match ssar_res {
        Ok(detailed) => {
            if let Some(ref warn_msg) = detailed.warning {
                send_update(tx, ConnectionUpdate::warning(warn_msg.clone()));
            }
            detailed
        }
        Err(_) => {
            tracing::warn!(cluster_id = %conn_ctx.cluster_id, "SSAR permissions probe timed out");
            send_update(
                tx,
                ConnectionUpdate::warning(format!(
                    "Permissions check (SelfSubjectAccessReview) timed out after {}ms",
                    timeout.as_millis()
                )),
            );
            DetailedSsarPermissions::default()
        }
    };

    let (effective_namespaces, ns_list_forbidden) = match ns_res {
        Ok(detailed) => {
            if detailed.result.list_forbidden {
                (detailed.result.namespaces, true)
            } else if let Some(err_msg) = detailed.transient_error {
                tracing::warn!(
                    cluster_id = %conn_ctx.cluster_id,
                    error = %err_msg,
                    "namespace discovery failed transiently"
                );
                send_update(
                    tx,
                    ConnectionUpdate::warning(format!("Namespace discovery failed: {err_msg}")),
                );
                if !prior_allowed_namespaces.is_empty() {
                    (prior_allowed_namespaces, false)
                } else {
                    (detailed.result.namespaces, false)
                }
            } else {
                (detailed.result.namespaces, false)
            }
        }
        Err(_) => {
            tracing::warn!(cluster_id = %conn_ctx.cluster_id, "namespace discovery timed out");
            send_update(
                tx,
                ConnectionUpdate::warning(format!(
                    "Namespace discovery timed out after {}ms",
                    timeout.as_millis()
                )),
            );
            if !prior_allowed_namespaces.is_empty() {
                (prior_allowed_namespaces, false)
            } else {
                let fallback = context_default_ns
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .into_iter()
                    .collect();
                (fallback, false)
            }
        }
    };

    let api_discovery = match api_disc_res {
        Ok(res) => res,
        Err(_) => Err(KubeError::Timeout(format!(
            "API discovery timed out after {}ms",
            timeout.as_millis()
        ))),
    };

    if ns_list_forbidden {
        send_update(
            tx,
            ConnectionUpdate::NamespaceListForbidden {
                cluster_id: conn_ctx.cluster_id.clone(),
                fallback_namespace: context_default_ns
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            },
        );
    }

    let (known_resources, discovered_groups) = match api_discovery {
        Ok(outcome) => {
            for warning in outcome.warnings {
                send_update(tx, ConnectionUpdate::warning(warning));
            }
            let resources = outcome.resolver.known_resources().to_vec();
            let groups = outcome.resolver.api_groups().clone();
            {
                let mut resolver = conn_ctx.api_resolver.write();
                if conn_ctx.cancellation_token.is_cancelled() {
                    return false;
                }
                *resolver = outcome.resolver;
            }
            (resources, Some(groups))
        }
        Err(err) => {
            tracing::warn!(error = %err, "root /api or /apis discovery failed");
            // Retain prior discovery cache if non-empty (drop guard before awaiting).
            let cached = {
                let prior = conn_ctx.api_resolver.read();
                if prior.is_populated() && !prior.known_resources().is_empty() {
                    Some((
                        prior.known_resources().to_vec(),
                        Some(prior.api_groups().clone()),
                    ))
                } else {
                    None
                }
            };
            if let Some(prev) = cached {
                prev
            } else {
                send_update(
                    tx,
                    ConnectionUpdate::error(format!(
                        "Failed to list kube API resources, please reconnect: {err}"
                    )),
                );
                (Vec::new(), None)
            }
        }
    };

    let (ssrr_res, meta_res) = tokio::join!(
        tokio::time::timeout(
            timeout,
            compute_resources_to_show(
                &conn_ctx.kube_client,
                &effective_namespaces,
                &known_resources,
            ),
        ),
        tokio::time::timeout(
            timeout,
            detect_cluster_metadata(
                &conn_ctx.kube_client,
                &conn_ctx.http_client,
                &conn_ctx.api_base_url,
                &conn_ctx.context_name,
                known_git_version,
                discovered_groups.as_ref(),
            ),
        ),
    );

    if conn_ctx.cancellation_token.is_cancelled() {
        return false;
    }

    let computed_resources = match ssrr_res {
        Ok(resources) => Some(resources),
        Err(_) => {
            tracing::warn!(cluster_id = %conn_ctx.cluster_id, "SSRR rules review timed out");
            send_update(
                tx,
                ConnectionUpdate::warning(format!(
                    "Resource permissions check (SelfSubjectRulesReview) timed out after {}ms",
                    timeout.as_millis()
                )),
            );
            None
        }
    };
    let detected_meta = meta_res.unwrap_or_else(|_| {
        tracing::warn!(cluster_id = %conn_ctx.cluster_id, "cluster metadata detection timed out");
        ClusterMetadata::default()
    });

    let ready = !known_resources.is_empty();
    let updated_state = {
        let mut st = conn_ctx.state.write();
        if conn_ctx.cancellation_token.is_cancelled() {
            return false;
        }
        // On periodic refresh (`st.ready == true`), retain prior SSAR flags across transient
        // timeouts/5xx failures rather than silently downgrading to `false`.
        match ssar.is_admin {
            Some(is_admin) => st.is_admin = is_admin,
            None if !st.ready => st.is_admin = false,
            None => {}
        }
        match ssar.is_global_watch_enabled {
            Some(is_global_watch_enabled) => st.is_global_watch_enabled = is_global_watch_enabled,
            None if !st.ready => st.is_global_watch_enabled = false,
            None => {}
        }
        st.allowed_namespaces = effective_namespaces;
        match computed_resources {
            Some(resources_to_show) => {
                st.resources_to_show = resources_to_show;
            }
            None => {
                // On SSRR timeout:
                // - Retain prior non-empty `resources_to_show` during periodic refreshes so a
                //   transient timeout never wipes an active cluster's sidebar.
                // - If empty (initial connect timeout), fall back to all discovered primary
                //   resource keys (consistent with `discovery.rs` SSRR failure fallback).
                if st.resources_to_show.is_empty() && !known_resources.is_empty() {
                    let fallback_keys: BTreeSet<String> = known_resources
                        .iter()
                        .filter(|r| !r.api_name.contains('/'))
                        .map(|r| format_sidebar_resource_key(&r.group, &r.api_name))
                        .collect();
                    st.resources_to_show = fallback_keys.into_iter().collect();
                }
            }
        }
        st.ready = ready;
        st.phase = st.derive_phase(false);
        st.clone()
    };

    let updated_meta = {
        let mut meta = conn_ctx.metadata.write();
        if conn_ctx.cancellation_token.is_cancelled() {
            return false;
        }
        // Merge in place so M2C `prometheus` metadata and extension `extra` entries are
        // ALWAYS preserved across initial connect and periodic 15m refreshes.
        let detected_has_version = detected_meta.version.is_some();
        if let Some(version) = detected_meta.version {
            meta.version = Some(version);
        }
        if let Some(cluster_id) = detected_meta.cluster_id {
            meta.cluster_id = Some(cluster_id);
        }
        if detected_meta.distribution != ClusterDistribution::Unknown || detected_has_version {
            meta.distribution = detected_meta.distribution;
        }
        if let Some(nodes_count) = detected_meta.nodes_count {
            meta.nodes_count = Some(nodes_count);
        }
        if let Some(last_seen) = detected_meta.last_seen {
            meta.last_seen = Some(last_seen);
        }
        meta.clone()
    };

    send_update(tx, ConnectionUpdate::StateChanged(updated_state));
    send_update(tx, ConnectionUpdate::MetadataChanged(updated_meta));

    ready
}

/// Helpers on [`ClusterConnectionContext`].
impl ClusterConnectionContext {
    /// Returns the path to this cluster's temporary `0o600` CLI kubeconfig file.
    pub fn temp_kubeconfig(&self) -> &Path {
        self.temp_kubeconfig_path.as_path()
    }

    /// Build a [`reqwest::RequestBuilder`] pre-populated with all resolved auth and multi-value
    /// impersonation headers (preserving every `impersonate-group` header identically to `kube_client`).
    pub fn http_request(
        &self,
        method: reqwest::Method,
        url: impl reqwest::IntoUrl,
    ) -> reqwest::RequestBuilder {
        self.http_client
            .request(method, url)
            .headers(self.default_headers.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_token_parent_propagates_to_child() {
        let parent = CancellationToken::new();
        let child = parent.child_token();
        let grandchild = child.child_token();
        assert!(!parent.is_cancelled());
        assert!(!child.is_cancelled());
        assert!(!grandchild.is_cancelled());

        let waiter = tokio::spawn({
            let g = grandchild.clone();
            async move {
                g.cancelled().await;
            }
        });

        parent.cancel();
        assert!(parent.is_cancelled());
        assert!(child.is_cancelled());
        assert!(grandchild.is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("grandchild waiter should finish immediately")
            .expect("task should not panic");

        // Child derived from an already-cancelled parent is immediately cancelled.
        let late_child = parent.child_token();
        assert!(late_child.is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), late_child.cancelled())
            .await
            .expect("late child cancelled() should resolve immediately");
    }

    #[tokio::test]
    async fn cancellation_token_child_cancel_does_not_cancel_parent() {
        let parent = CancellationToken::new();
        let child_a = parent.child_token();
        let child_b = parent.child_token();

        child_a.cancel();
        assert!(child_a.is_cancelled());
        assert!(!parent.is_cancelled());
        assert!(!child_b.is_cancelled());
    }

    #[tokio::test]
    async fn cancellation_token_child_select_drop_leaks_zero_tasks() {
        let parent = CancellationToken::new();
        let child = parent.child_token();

        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        for _ in 0..500 {
            tokio::select! {
                biased;
                _ = child.cancelled() => unreachable!("token not cancelled"),
                _ = tokio::task::yield_now() => {}
            }
        }
        let after_selects = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        assert_eq!(
            after_selects, before,
            "dropping child.cancelled() inside tokio::select! must spawn and leak ZERO tasks"
        );

        let waiter = tokio::spawn({
            let c = child.clone();
            async move {
                c.cancelled().await;
            }
        });
        parent.cancel();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("child must still wake after 500 dropped select! futures")
            .expect("waiter must not panic");
    }
}
