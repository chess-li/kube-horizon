//! Kubernetes backend engine for Kube Horizon (Milestone M2).
//!
//! Sub-Milestone M2A provides:
//! - Unified error & HTTP/Kubernetes status classification ([`error`]).
//! - Kubeconfig YAML validation, context splitting, relative path resolution, atomic `0o600`
//!   cluster addition, context-safe deletion, and temp `0o600` CLI kubeconfig writer
//!   ([`kubeconfig`]).
//! - Real-time `notify 9.0.1` kubeconfig sync watcher with OpenLens upstream guards ([`sync`]).
//! - Multi-cluster `kube::Client` + `reqwest::Client` auth/TLS/CA/proxy builder excluding expired
//!   `DST Root CA X3` ([`client_builder`]).
//! - Cluster health checks, metadata & 19-distro detectors, SSAR/SSRR RBAC discovery, and
//!   multi-version [`ApiResourceResolver`] with `fallbackApiBases` ([`discovery`]).
//! - Multi-cluster lifecycle management via [`ClusterManager`] and [`ClusterConnectionContext`]
//!   ([`manager`]).

pub mod client;
pub mod client_builder;
pub mod discovery;
pub mod error;
pub mod kubeconfig;
pub mod manager;
pub mod metrics;
pub mod port_forward;
pub mod sync;
pub mod watch;

/// Crate package version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use client::{
    AppliedObject, ClusterClient, CrdDefinition, CrdPrinterColumn, DrainNodeOptions,
    EDIT_RESOURCE_VERSION_ANNOTATION, PodLogQuery, compute_json_patch,
    eval_printer_column_jsonpath,
};
pub use client_builder::{
    BuiltClusterClients, ClientBuildOptions, DEFAULT_REQUEST_TIMEOUT, DST_ROOT_CA_X3_SHA256,
    EXEC_PLUGIN_TIMEOUT, build_cluster_clients, extract_subject_common_names,
    filter_out_dst_root_ca_x3, is_dst_root_ca_x3, load_filtered_os_ca_certs, matches_no_proxy,
    parse_pem_certificates, resolve_effective_proxy,
};
pub use discovery::{
    ApiDiscoveryOutcome, ApiResourceResolver, ClusterHealthStatus, DISCOVERY_CONCURRENCY_LIMIT,
    DiscoveredApiResource, DiscoveredSubresource, HealthCheckResult, NamespaceDiscoveryResult,
    ResolvedApiResource, SSRR_CONCURRENCY_LIMIT, SsarPermissions, check_cluster_health,
    check_cluster_health_with_timeout, check_ssar_permissions, classify_health_error,
    compute_resources_to_show, detect_cluster_metadata, discover_api_resources,
    discover_namespaces, format_sidebar_resource_key, sha256_bytes, sha256_hex,
};
pub use error::{KubeError, KubeResult};
pub use kubeconfig::{
    AddedKubeconfig, ClusterSpec, DeleteContextOutcome, EMPTY_CONTEXTS_ERROR,
    KubeconfigValidationResult, SplitKubeconfigContext, ValidatedContextSummary,
    add_cluster_from_yaml, delete_cluster_context, delete_cluster_context_in,
    remove_temp_cli_kubeconfig, split_kubeconfig, split_kubeconfig_with_internal,
    temp_kubeconfig_path, validate_kubeconfig_yaml, write_temp_cli_kubeconfig,
};
pub use manager::{
    CancellationToken, ClusterConnectionContext, ClusterManager, ClusterManagerConfig,
    ConnectionLogLevel, ConnectionUpdate, DEFAULT_HEALTH_POLL_INTERVAL,
    DEFAULT_MANAGER_REQUEST_TIMEOUT, DEFAULT_METADATA_REFRESH_INTERVAL, DisconnectHook,
};
pub use metrics::{
    ClusterOverviewMetrics, DEFAULT_METRIC_POINTS, MetricsClient, PROMETHEUS_MAX_RETRIES,
    PrometheusTarget, ResourceMetricsBundle, parse_k8s_bytes, parse_k8s_cpu_cores,
};
pub use port_forward::{ActivePortForward, PortForwardManager, PortForwardSpec};
pub use sync::{
    DEFAULT_SYNC_DEBOUNCE_MS, FILE_SYNC_MAX_FILE_BYTES, FOLDER_SYNC_MAX_FILE_BYTES,
    KubeconfigSyncConfig, KubeconfigSyncService, SyncEvent,
};
pub use watch::{
    StoreDelta, WATCH_CHANNEL_CAPACITY, WATCH_CLIENT_WATCHDOG_TIMEOUT, WATCH_SERVER_TIMEOUT_SECS,
    WatchHandle, WatchKey, WatchMultiplexer,
};
