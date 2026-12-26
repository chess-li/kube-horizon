//! Core domain models, process memory telemetry, Lens Dark/Light design tokens,
//! catalog/hotbar models, native extension management, two-tier persistent JSON
//! storage, YAML templates, command palette registry, `lens://` deep-link router,
//! cluster resources/sidebar tree, toast notifications, and bounded ring buffers
//! for Kube Horizon.

pub mod buffers;
pub mod catalog;
pub mod commands;
pub mod deep_link;
pub mod extensions;
pub mod hotbar;
pub mod memory;
pub mod notifications;
pub mod persistence;
pub mod resources;
pub mod templates;
pub mod theme;

pub use buffers::{
    BoundedLogBuffer, DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_LINES, DEFAULT_METRIC_RING_CAPACITY,
    LogLine, LogMatch, MetricSeriesRing, strip_ansi_codes,
};
pub use catalog::{
    BROWSE_ALL_CATEGORY_ID, BUILTIN_DISTRIBUTION_COUNT, CATALOG_BROWSE_TAB,
    CATALOG_CATEGORY_API_VERSION, CATALOG_ENTITY_UID, CATEGORY_GENERAL,
    CATEGORY_KUBERNETES_CLUSTERS, CATEGORY_WEB_LINKS, CatalogCategory, CatalogCategoryColumn,
    CatalogCategoryMetadata, CatalogCategoryNames, CatalogCategorySpec, CatalogEntity,
    CatalogEntityIcon, CatalogEntityKind, CatalogEntityMetadata, CatalogEntitySpec,
    CatalogEntityStatus, CatalogRegistry, ClusterDistribution, ClusterId, ClusterMetadata,
    ClusterMetricsResourceType, ClusterModel, ClusterPreferences, ClusterPrometheusMetadata,
    ClusterPrometheusPreferences, ClusterPrometheusProvider, ClusterState, ClusterStatusPhase,
    DEFAULT_NODE_SHELL_IMAGE, ENTITY_API_VERSION, KubernetesClusterEntitySpec,
    PREFERENCES_ENTITY_UID, WELCOME_PAGE_ENTITY_UID, WebLinkModel, catalog_entity,
    default_weblinks,
};
pub use commands::{
    BUILTIN_COMMAND_COUNT, CommandAction, CommandContext, CommandDescriptor, CommandRegistry,
    CommandScope, CommandSearchMatch, HotbarSwitchOption, SubCommandKind, hotbar_switch_actions,
};
pub use deep_link::{DEEP_LINK_HOST, DEEP_LINK_SCHEME, DeepLinkError, DeepLinkRoute};
pub use extensions::{
    ActiveExtensionHooks, DeclarativeHooks, ExtensionCommandHook, ExtensionCommandScope,
    ExtensionEngines, ExtensionError, ExtensionInstallInput, ExtensionManager, ExtensionManifest,
    ExtensionRecord, ExtensionSidebarItemHook, ExtensionStatus, ExtensionStatusBarItemHook,
    ExtensionWebLinkHook, ExtensionYamlTemplateHook, HOST_LENS_VERSION, KH_MANIFEST_FILE,
    MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_FILE_BYTES, MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    PACKAGE_JSON_FILE, PrereleaseIdent, SemVer, StatusBarPosition, is_lens_engine_compatible,
    is_upstream_openlens_compatible, load_manifest_from_dir,
};
pub use hotbar::{
    DEFAULT_HOTBAR_NAME, HOTBAR_SLOTS, Hotbar, HotbarError, HotbarItem, HotbarItemEntity,
    HotbarStore, normalize_items,
};
pub use memory::{
    BYTES_PER_KIB, KIB_PER_MIB, MEMORY_BUDGET_BYTES, MEMORY_BUDGET_KIB, MEMORY_BUDGET_MIB,
    MemoryReadError, ProcessMemoryStats, read_process_memory,
};
pub use notifications::{
    DEFAULT_MAX_NOTIFICATIONS, DEFAULT_NOTIFICATION_TIMEOUT_MS, NotificationAction,
    NotificationItem, NotificationStatus, NotificationStore,
};
pub use persistence::{
    APP_STORAGE_SCOPE, CLUSTER_STORE_FILE, CONFIG_DIR_ENV_VAR, ClusterOverviewStorage,
    ClusterStoreData, ClusterStoreState, DEFAULT_EXTENSION_REGISTRY_URL, DockStorageState,
    DockTabKind, DockTabRecord, DrawerStorageState, EXTENSIONS_DIR_NAME, EXTENSIONS_STORE_FILE,
    EditResourceTabData, EditorConfiguration, EditorLineNumbers, EditorMinimapConfig,
    ExtensionRegistryLocation, ExtensionRegistryUrl, ExtensionsStoreData, ExtensionsStoreState,
    HOTBAR_STORE_FILE, InstallChartTabData, ItemListLayoutStorage, KUBECONFIGS_DIR_NAME,
    KUBECTL_MIRROR_CHINA_URL, KUBECTL_MIRROR_DEFAULT_URL, KubeconfigSyncEntry,
    KubectlDownloadMirror, LOCAL_STORAGE_DIR_NAME, LocalStorageData, MAX_SCOPE_LEN, MinimapSide,
    OverviewMetricType, OverviewNodeRole, PERSISTENCE_MIGRATIONS_VERSION,
    PERSISTENCE_SCHEMA_VERSION, PersistedExtensionState, PersistedPortForward, PersistenceError,
    PersistenceManager, PodLogOwnerRef, PodLogsTabData, PortForwardStatus, SidebarStorageState,
    SortOrder, StoreInternalMeta, StoreMigrationsMeta, TEMPLATES_DIR_NAME, TableSettingsStorage,
    TableSortParams, TerminalConfiguration, USER_STORE_FILE, UpdateChannel, UpgradeChartTabData,
    UserPreferences, UserStoreData, UserStoreState, VersionedEnvelope, WEBLINK_STORE_FILE,
    WINDOW_STATE_FILE, WebLinkStoreData, WebLinkStoreState, WindowState, default_kube_dir,
    resolve_config_dir, resolve_config_dir_with_env, validate_scope,
};
pub use resources::{
    ALL_BUILTIN_RESOURCES, BUILTIN_RESOURCE_COUNT, CrdSidebarEntry, LAST_APPLIED_ANNOTATION_KEY,
    MANAGED_FIELDS_KEY, OwnerRefSummary, ResourceKind, ResourceSummary, SIDEBAR_ACCESS_CONTROL_ID,
    SIDEBAR_CLUSTER_ID, SIDEBAR_CONFIG_ID, SIDEBAR_CUSTOM_RESOURCES_ID, SIDEBAR_EVENTS_ID,
    SIDEBAR_HELM_ID, SIDEBAR_NAMESPACES_ID, SIDEBAR_NETWORK_ID, SIDEBAR_NODES_ID,
    SIDEBAR_STORAGE_ID, SIDEBAR_WORKLOADS_ID, SidebarIcon, SidebarNode, StatusSeverity,
    build_sidebar_tree, build_sidebar_tree_with_extensions, default_cluster_start_route,
    format_crd_group_title, format_crd_kind, is_resource_allowed, strip_heavy_metadata,
};
pub use templates::{
    BUILTIN_TEMPLATE_COUNT, BUILTIN_TEMPLATE_GROUP, DEFAULT_EXTENSION_TEMPLATE_GROUP,
    MAX_TEMPLATE_DIR_DEPTH, MAX_TEMPLATE_FILES, MAX_TEMPLATE_FILE_BYTES, MAX_TEMPLATE_TOTAL_BYTES,
    ParsedK8sDocument, TemplateError, TemplateGroup, TemplateSource, UNGROUPED_TEMPLATE_GROUP,
    YamlTemplate, builtin_templates, collect_all_templates, default_template_dirs,
    default_user_templates_dir, find_builtin_template, load_user_templates_from_dirs,
    parse_k8s_yaml_documents, validate_yaml_template,
};
pub use theme::{
    AnsiPalette, BRICK_FAILED_ICON, ColorParseError, ContainerBrickColors, ContainerBrickStyle,
    LensTheme, LensThemeId, RgbaColor, TerminalThemePreference, ThemePreference, UiPalette,
    WorkloadStatusKind, parse_hex_color, status_color,
};
