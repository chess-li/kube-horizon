//! Central GPUI application state (`KubeHorizonApp`), routes, modals, dock tabs,
//! cluster lifecycle, lazy watches, and persistence wiring.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::input::{EditorState, InputState};
use gpui_kit::{AppContext, Context, Entity, FocusHandle, Window};
use kh_core::{
    ActiveExtensionHooks, BoundedLogBuffer, CATALOG_ENTITY_UID, CATEGORY_GENERAL,
    CATEGORY_KUBERNETES_CLUSTERS, CATEGORY_WEB_LINKS, CatalogEntity, CatalogEntityKind,
    CatalogEntitySpec, CatalogRegistry, ClusterId, ClusterModel, ClusterState, ClusterStatusPhase,
    CommandContext, CommandRegistry, CrdSidebarEntry, DeepLinkRoute, ExtensionManager,
    HOTBAR_SLOTS, HotbarStore, LogLine, NotificationItem, NotificationStatus, NotificationStore,
    PersistenceManager, ProcessMemoryStats, ResourceKind, ResourceSummary, SidebarNode,
    ThemePreference, UserPreferences, UserStoreState, WELCOME_PAGE_ENTITY_UID, WebLinkModel,
    WebLinkStoreState, WindowState, YamlTemplate, build_sidebar_tree_with_extensions,
    builtin_templates, default_weblinks, read_process_memory,
};
use kh_helm::{
    HelmChartSummary, HelmConfig, HelmReleaseDetails, HelmReleaseRevision, HelmReleaseSummary,
    HelmRepo, HelmService,
};
use kh_kube::{
    ActivePortForward, CancellationToken, ClusterClient, ClusterManager, ClusterManagerConfig,
    ClusterOverviewMetrics, ConnectionUpdate, CrdDefinition, KubeconfigSyncConfig,
    KubeconfigSyncService, PodLogQuery, ResourceMetricsBundle, StoreDelta, SyncEvent,
    WatchHandle,
};
use kh_terminal::{
    NodeShellConfig, NodeShellSession, PodAttachConfig, PodExecConfig, TerminalEvent,
    TerminalGrid, TerminalGridSnapshot, TerminalSession, TerminalSpawnConfig,
};
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::mpsc;

/// Unified live handle for local/pod PTY sessions and privileged NodeShell sessions.
pub enum ActiveTerminalHandle {
    Pty(Arc<TerminalSession>),
    Node(Arc<NodeShellSession>),
}

use crate::CliOptions;
use crate::theme_bridge::ThemeColors;
use crate::tokio_bridge::TokioBridge;

/// Active top-level navigation route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppRoute {
    Welcome,
    Catalog {
        category: String,
    },
    AddCluster,
    Preferences {
        tab: PreferencesTab,
    },
    Extensions,
    EntitySettings {
        entity_id: String,
        tab: EntitySettingsTab,
    },
    ClusterView {
        cluster_id: ClusterId,
        kind: ResourceKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreferencesTab {
    App,
    Proxy,
    Kubernetes,
    Editor,
    Terminal,
    Telemetry,
}

impl PreferencesTab {
    pub const ALL: [Self; 6] = [
        Self::App,
        Self::Proxy,
        Self::Kubernetes,
        Self::Editor,
        Self::Terminal,
        Self::Telemetry,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::App => "App",
            Self::Proxy => "Proxy",
            Self::Kubernetes => "Kubernetes",
            Self::Editor => "Editor",
            Self::Terminal => "Terminal",
            Self::Telemetry => "Telemetry",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitySettingsTab {
    General,
    Proxy,
    Terminal,
    Namespace,
    Metrics,
    NodeShell,
}

impl EntitySettingsTab {
    pub const ALL: [Self; 6] = [
        Self::General,
        Self::Proxy,
        Self::Terminal,
        Self::Namespace,
        Self::Metrics,
        Self::NodeShell,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Proxy => "Proxy",
            Self::Terminal => "Terminal",
            Self::Namespace => "Namespace",
            Self::Metrics => "Metrics",
            Self::NodeShell => "Node Shell",
        }
    }
}

/// Right slide-over Drawer target.
#[derive(Debug, Clone)]
pub enum DrawerTarget {
    CatalogEntity { uid: String },
    KubeObject {
        cluster_id: ClusterId,
        kind: ResourceKind,
        namespace: Option<String>,
        name: String,
    },
    HelmChart { repo: String, name: String },
    HelmRelease { namespace: String, name: String },
}

/// State of the right slide-over details drawer.
pub struct DrawerState {
    pub open: bool,
    pub width: f32,
    pub target: Option<DrawerTarget>,
    pub raw_object: Option<Value>,
    pub events: Vec<Value>,
    pub metrics: Option<ResourceMetricsBundle>,
    pub loading: bool,
    pub error: Option<String>,
    pub secret_revealed: BTreeSet<String>,
    pub inline_editor: Option<Entity<EditorState>>,
    pub helm_chart_versions: Vec<String>,
    pub helm_chart_selected_version: Option<String>,
    pub helm_chart_readme: Option<String>,
    pub helm_release_details: Option<HelmReleaseDetails>,
    pub helm_release_revisions: Vec<HelmReleaseRevision>,
}

impl Default for DrawerState {
    fn default() -> Self {
        Self {
            open: false,
            width: 620.0,
            target: None,
            raw_object: None,
            events: Vec::new(),
            metrics: None,
            loading: false,
            error: None,
            secret_revealed: BTreeSet::new(),
            inline_editor: None,
            helm_chart_versions: Vec::new(),
            helm_chart_selected_version: None,
            helm_chart_readme: None,
            helm_release_details: None,
            helm_release_revisions: Vec::new(),
        }
    }
}

/// All 20 built-in modal dialogs.
#[derive(Debug, Clone)]
pub enum ActiveModal {
    Confirm {
        title: String,
        body: String,
        action: ConfirmAction,
    },
    DeleteCluster {
        cluster_id: ClusterId,
        name: String,
        kubeconfig_path: String,
        context_name: String,
        remaining_contexts: Vec<String>,
        selected_replacement: Option<String>,
    },
    WeblinkAdd,
    KubeConfigDialog {
        title: String,
        kubeconfig_yaml: String,
    },
    LogsDialog {
        title: String,
        lines: Vec<String>,
    },
    ScaleWorkload {
        kind: ResourceKind,
        namespace: String,
        name: String,
        current: u32,
        target: u32,
    },
    CronJobTrigger {
        namespace: String,
        name: String,
        job_name: String,
    },
    PortForward {
        kind: String,
        namespace: String,
        name: String,
        remote_port: u16,
        local_port: u16,
        protocol: String,
    },
    AddNamespace,
    AddResourceQuota {
        namespace: String,
    },
    AddSecret {
        namespace: String,
    },
    CreateServiceAccount {
        namespace: String,
    },
    AddRole {
        namespace: String,
    },
    AddClusterRole,
    RoleBinding {
        namespace: String,
    },
    ClusterRoleBinding,
    HelmReleaseRollback {
        namespace: String,
        name: String,
        revisions: Vec<HelmReleaseRevision>,
        selected_revision: u32,
    },
    AddCustomHelmRepo,
    DrainNodeConfirm {
        node_name: String,
        ignore_daemon_sets: bool,
        delete_emptydir_data: bool,
    },
    UpdateNotice {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    DeleteResource {
        kind: ResourceKind,
        namespace: Option<String>,
        name: String,
    },
    BulkDelete {
        kind: ResourceKind,
        items: Vec<(Option<String>, String)>,
    },
    EvictPod {
        namespace: String,
        name: String,
    },
    UninstallHelmRelease {
        namespace: String,
        name: String,
    },
    RemoveHelmRepo {
        name: String,
    },
    UninstallExtension {
        id: String,
    },
    ResetPreferences,
}

/// Interactive contents of one bottom Dock tab (all 6 Lens Dock tab kinds).
pub enum DockTabContent {
    Terminal {
        session: Option<ActiveTerminalHandle>,
        grid: Arc<Mutex<TerminalGrid>>,
        snapshot: TerminalGridSnapshot,
        exited: Option<i32>,
        error: Option<String>,
        spawn_kind: TerminalTabKind,
        cwd: Option<String>,
    },
    PodLogs {
        cluster_id: ClusterId,
        namespace: String,
        pod_name: String,
        container: Option<String>,
        containers: Vec<String>,
        timestamps: bool,
        previous: bool,
        follow: bool,
        buffer: BoundedLogBuffer,
        search_query: String,
        active_match: usize,
        tail_lines: usize,
        cancel: Option<CancellationToken>,
        rx: Option<mpsc::Receiver<LogLine>>,
    },
    CreateResource {
        selected_template: String,
        editor: Entity<EditorState>,
    },
    EditResource {
        cluster_id: ClusterId,
        kind: ResourceKind,
        namespace: Option<String>,
        name: String,
        original_json: Option<Value>,
        pending_yaml: Option<String>,
        editor: Entity<EditorState>,
        loading: bool,
        error: Option<String>,
    },
    InstallChart {
        repo: String,
        chart_name: String,
        version: String,
        versions: Vec<String>,
        namespace: String,
        release_name: String,
        editor: Entity<EditorState>,
        completed_notes: Option<String>,
        error: Option<String>,
    },
    UpgradeChart {
        namespace: String,
        release_name: String,
        chart: String,
        version: String,
        versions: Vec<String>,
        editor: Entity<EditorState>,
        completed_output: Option<String>,
        error: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum TerminalTabKind {
    Local,
    PodExec {
        namespace: String,
        pod: String,
        container: Option<String>,
    },
    PodAttach {
        namespace: String,
        pod: String,
        container: Option<String>,
    },
    NodeShell {
        node: String,
    },
}

/// One tab inside the bottom Dock.
pub struct DockTab {
    pub id: String,
    pub title: String,
    pub content: DockTabContent,
}

impl DockTab {
    pub fn kind_badge(&self) -> &'static str {
        match &self.content {
            DockTabContent::Terminal { spawn_kind, .. } => match spawn_kind {
                TerminalTabKind::Local => "SH",
                TerminalTabKind::PodExec { .. } => "EX",
                TerminalTabKind::PodAttach { .. } => "AT",
                TerminalTabKind::NodeShell { .. } => "ND",
            },
            DockTabContent::PodLogs { .. } => "LOG",
            DockTabContent::CreateResource { .. } => "NEW",
            DockTabContent::EditResource { .. } => "YML",
            DockTabContent::InstallChart { .. } => "INS",
            DockTabContent::UpgradeChart { .. } => "UPG",
        }
    }
}

/// Bottom Dock container state.
pub struct DockState {
    pub open: bool,
    pub fullsize: bool,
    pub height: f32,
    pub tabs: Vec<DockTab>,
    pub active_tab_id: Option<String>,
    pub new_tab_menu_open: bool,
}

impl Default for DockState {
    fn default() -> Self {
        Self {
            open: false,
            fullsize: false,
            height: 300.0,
            tabs: Vec::new(),
            active_tab_id: None,
            new_tab_menu_open: false,
        }
    }
}

/// Async result delivered back from the Tokio bridge to the GPUI UI thread.
pub enum AsyncEvent {
    Sync(SyncEvent),
    ClusterUpdate {
        cluster_id: ClusterId,
        update: ConnectionUpdate,
    },
    ClusterMetadataLoaded {
        cluster_id: ClusterId,
        crds: Vec<CrdDefinition>,
        namespaces: Vec<String>,
    },
    OverviewMetrics(ClusterOverviewMetrics),
    HelmRepos(Result<Vec<HelmRepo>, String>),
    HelmCharts(Result<Vec<HelmChartSummary>, String>),
    HelmReleases(Result<Vec<HelmReleaseSummary>, String>),
    DrawerLoaded {
        target_key: String,
        raw_object: Option<Value>,
        events: Vec<Value>,
        metrics: Option<ResourceMetricsBundle>,
        error: Option<String>,
    },
    HelmChartDrawer {
        versions: Vec<String>,
        readme: Option<String>,
        values: Option<String>,
        error: Option<String>,
    },
    HelmReleaseDrawer {
        details: Result<HelmReleaseDetails, String>,
        revisions: Vec<HelmReleaseRevision>,
    },
    EditYamlLoaded {
        tab_id: String,
        yaml: Result<String, String>,
        original_json: Option<Value>,
    },
    TerminalEvent {
        tab_id: String,
        event: TerminalEvent,
    },
    PodLogsBatch {
        tab_id: String,
        lines: Vec<LogLine>,
        replace: bool,
    },
    ChartInstallDone {
        tab_id: String,
        result: Result<String, String>,
    },
    ChartUpgradeDone {
        tab_id: String,
        result: Result<String, String>,
    },
    ActionToast {
        status: NotificationStatus,
        message: String,
    },
    KubeConfigReady {
        title: String,
        yaml: String,
    },
    PortForwardsUpdated(Vec<ActivePortForward>),
    RefreshCurrentList,
}

/// Sort column state for KubeObject tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Namespace,
    Status,
    Age,
}

/// Full Kube Horizon application view model rendered inside GPUI `Root`.
pub struct KubeHorizonApp {
    pub tokio: Arc<TokioBridge>,
    pub cli: CliOptions,
    pub persistence: PersistenceManager,
    pub user_prefs: UserPreferences,
    pub theme: ThemeColors,
    pub catalog: CatalogRegistry,
    pub hotbars: HotbarStore,
    pub extensions: ExtensionManager,
    pub commands: CommandRegistry,
    pub notifications: NotificationStore,
    pub clusters: HashMap<ClusterId, ClusterModel>,
    pub cluster_states: HashMap<ClusterId, ClusterState>,
    pub cluster_logs: HashMap<ClusterId, Vec<String>>,
    pub cluster_manager: Arc<ClusterManager>,
    pub sync_service: Option<KubeconfigSyncService>,
    pub helm: Arc<HelmService>,

    // Active cluster session (dropped on disconnect/switch to reclaim RAM!)
    pub active_cluster_id: Option<ClusterId>,
    pub active_client: Option<Arc<ClusterClient>>,
    pub active_watch: Option<WatchHandle>,
    pub active_crds: Vec<CrdDefinition>,
    pub active_namespaces: Vec<String>,
    pub selected_namespaces: BTreeSet<String>,
    pub current_rows: Vec<Arc<ResourceSummary>>,
    pub watch_error: Option<String>,
    pub port_forwards: Vec<ActivePortForward>,
    pub overview_metrics: ClusterOverviewMetrics,
    pub helm_repos: Vec<HelmRepo>,
    pub helm_charts: Vec<HelmChartSummary>,
    pub helm_releases: Vec<HelmReleaseSummary>,
    pub templates: Vec<YamlTemplate>,

    // Navigation & layout state
    pub route: AppRoute,
    pub history_back: Vec<AppRoute>,
    pub history_forward: Vec<AppRoute>,
    pub sidebar_width: f32,
    pub sidebar_expanded: BTreeSet<String>,
    pub app_menu_open: bool,
    pub catalog_add_menu_open: bool,
    pub cluster_menu_open: bool,
    pub ns_dropdown_open: bool,
    pub hotbar_selector_open: bool,

    // Table interaction state
    pub search_query: String,
    pub catalog_search: String,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub selected_uids: BTreeSet<String>,
    pub hidden_columns: BTreeMap<String, BTreeSet<String>>,

    // Overlays
    pub drawer: DrawerState,
    pub dock: DockState,
    pub modal: Option<ActiveModal>,
    pub command_palette_open: bool,
    pub command_query: String,
    pub command_selected_idx: usize,

    // Shared GPUI Input/Editor entities (created lazily)
    pub search_input: Entity<InputState>,
    pub catalog_search_input: Entity<InputState>,
    pub palette_input: Entity<InputState>,
    pub add_cluster_editor: Entity<EditorState>,
    pub modal_input_a: Entity<InputState>,
    pub modal_input_b: Entity<InputState>,
    pub modal_input_c: Entity<InputState>,
    pub ext_install_input: Entity<InputState>,
    pub add_cluster_error: Option<String>,
    pub focus_handle: FocusHandle,
    pub terminal_focus: FocusHandle,

    // Live memory telemetry
    pub last_memory: Option<ProcessMemoryStats>,
    pub tick_counter: u64,

    // Event channel from Tokio workers -> UI thread
    pub event_tx: mpsc::UnboundedSender<AsyncEvent>,
    pub event_rx: Arc<Mutex<mpsc::UnboundedReceiver<AsyncEvent>>>,

    // Pending initial deep-link
    pub pending_open_url: Option<String>,
    pub has_polled: bool,
}

impl KubeHorizonApp {
    pub fn new(cli: CliOptions, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let tokio = Arc::new(TokioBridge::new().expect("tokio runtime init"));
        let config_dir = kh_core::resolve_config_dir(cli.config_dir.as_deref())
            .unwrap_or_else(|_| std::env::temp_dir().join("kube-horizon"));
        let persistence = PersistenceManager::open(&config_dir)
            .unwrap_or_else(|_| PersistenceManager::new(&config_dir));

        let user_store = persistence.load_user_store();
        let user_prefs = user_store.preferences;
        let theme = ThemeColors::from_preference(user_prefs.color_theme, true);
        theme.sync_gpui_theme(cx);

        let mut hotbars = persistence.load_hotbar_store();
        if hotbars.hotbars.is_empty() {
            hotbars = HotbarStore::new();
        }
        let extensions = ExtensionManager::new(persistence.clone());
        let commands = CommandRegistry::new();
        let notifications = NotificationStore::new();

        // Populate Catalog with built-in General entities + Web Links + persisted clusters
        let mut catalog = CatalogRegistry::new();
        let wl_store = persistence.load_weblink_store();
        let weblinks: Vec<WebLinkModel> = if wl_store.weblinks.is_empty() {
            default_weblinks()
        } else {
            wl_store.weblinks
        };
        for wl in weblinks {
            catalog.upsert_entity(CatalogEntity::from_weblink(&wl, "local"));
        }

        let mut clusters = HashMap::new();
        let mut cluster_states = HashMap::new();
        for cmodel in persistence.load_cluster_store().clusters {
            let state = ClusterState::default();
            catalog.upsert_entity(CatalogEntity::from_cluster(&cmodel, Some(&state)));
            cluster_states.insert(cmodel.id.clone(), state);
            clusters.insert(cmodel.id.clone(), cmodel);
        }

        let helm_cfg = HelmConfig {
            repository_config: Some(config_dir.join("helm/repositories.yaml")),
            repository_cache: Some(config_dir.join("helm/cache")),
            https_proxy: user_prefs.https_proxy.clone(),
            ..HelmConfig::default()
        };
        let helm = Arc::new(HelmService::new(helm_cfg));

        let cluster_manager = Arc::new(ClusterManager::new(ClusterManagerConfig {
            temp_dir: config_dir.join("temp-kubeconfigs"),
            config_dir: Some(config_dir.clone()),
            global_preferences: user_prefs.clone(),
            ..ClusterManagerConfig::default()
        }));
        for cmodel in clusters.values() {
            cluster_manager.register_cluster(cmodel.clone());
        }

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        // Start KubeconfigSyncService respecting --kubeconfig / --disable-default-kube-sync
        let mut sync_paths = user_prefs.sync_kubeconfig_entries.clone();
        for extra in &cli.kubeconfigs {
            sync_paths.push(kh_core::KubeconfigSyncEntry::new(
                extra.to_string_lossy().to_string(),
            ));
        }
        let sync_cfg = KubeconfigSyncConfig {
            config_dir: config_dir.clone(),
            disable_default_kube_sync: cli.disable_default_kube_sync,
            sync_entries: sync_paths,
            ..KubeconfigSyncConfig::new(&config_dir)
        };
        let sync_service = {
            let _guard = tokio.handle().enter();
            match KubeconfigSyncService::start(sync_cfg) {
                Ok((svc, mut rx)) => {
                    let tx_clone = event_tx.clone();
                    tokio.spawn(async move {
                        while let Some(ev) = rx.recv().await {
                            if tx_clone.send(AsyncEvent::Sync(ev)).is_err() {
                                break;
                            }
                        }
                    });
                    Some(svc)
                }
                Err(e) => {
                    tracing::warn!("kubeconfig sync failed to start: {e}");
                    None
                }
            }
        };

        let mut templates = builtin_templates();
        for group in kh_core::load_user_templates_from_dirs(&[persistence.templates_dir()]) {
            templates.extend(group.templates);
        }

        let mut sidebar_expanded = BTreeSet::new();
        for id in [
            kh_core::SIDEBAR_WORKLOADS_ID,
            kh_core::SIDEBAR_CONFIG_ID,
            kh_core::SIDEBAR_NETWORK_ID,
            kh_core::SIDEBAR_STORAGE_ID,
            kh_core::SIDEBAR_HELM_ID,
            kh_core::SIDEBAR_ACCESS_CONTROL_ID,
            kh_core::SIDEBAR_CUSTOM_RESOURCES_ID,
        ] {
            sidebar_expanded.insert(id.to_string());
        }

        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("Search..."));
        let catalog_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search Catalog..."));
        let palette_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Type a command..."));
        let add_cluster_editor = cx.new(|cx| EditorState::new(window, cx).language("yaml"));
        let modal_input_a = cx.new(|cx| InputState::new(window, cx));
        let modal_input_b = cx.new(|cx| InputState::new(window, cx));
        let modal_input_c = cx.new(|cx| InputState::new(window, cx));
        let ext_install_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Path, .tgz, or URL..."));

        let focus_handle = cx.focus_handle();
        let terminal_focus = cx.focus_handle();
        let last_memory = read_process_memory().ok();
        let pending_open_url = cli.open_url.clone();

        let mut app = Self {
            tokio,
            cli,
            persistence,
            user_prefs,
            theme,
            catalog,
            hotbars,
            extensions,
            commands,
            notifications,
            clusters,
            cluster_states,
            cluster_logs: HashMap::new(),
            cluster_manager,
            sync_service,
            helm,
            active_cluster_id: None,
            active_client: None,
            active_watch: None,
            active_crds: Vec::new(),
            active_namespaces: Vec::new(),
            selected_namespaces: BTreeSet::new(),
            current_rows: Vec::new(),
            watch_error: None,
            port_forwards: Vec::new(),
            overview_metrics: ClusterOverviewMetrics::default(),
            helm_repos: Vec::new(),
            helm_charts: Vec::new(),
            helm_releases: Vec::new(),
            templates,
            route: AppRoute::Welcome,
            history_back: Vec::new(),
            history_forward: Vec::new(),
            sidebar_width: 235.0,
            sidebar_expanded,
            app_menu_open: false,
            catalog_add_menu_open: false,
            cluster_menu_open: false,
            ns_dropdown_open: false,
            hotbar_selector_open: false,
            search_query: String::new(),
            catalog_search: String::new(),
            sort_col: SortColumn::Name,
            sort_asc: true,
            selected_uids: BTreeSet::new(),
            hidden_columns: BTreeMap::new(),
            drawer: DrawerState::default(),
            dock: DockState::default(),
            modal: None,
            command_palette_open: false,
            command_query: String::new(),
            command_selected_idx: 0,
            search_input,
            catalog_search_input,
            palette_input,
            add_cluster_editor,
            modal_input_a,
            modal_input_b,
            modal_input_c,
            ext_install_input,
            add_cluster_error: None,
            focus_handle,
            terminal_focus,
            last_memory,
            tick_counter: 0,
            event_tx,
            event_rx: Arc::new(Mutex::new(event_rx)),
            pending_open_url,
            has_polled: false,
        };

        if let Some(url) = app.pending_open_url.take() {
            app.dispatch_deep_link(&url, window, cx);
        }

        // Start 50ms coalesced UI polling loop (≤ 20 FPS, ultra-low CPU & RSS churn).
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;
                let ok = this
                    .update(cx, |app, cx| {
                        app.poll_background(cx);
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        })
        .detach();

        app
    }

    /// Saves global user preferences to disk.
    pub fn persist_user_prefs(&self) {
        let state = UserStoreState {
            preferences: self.user_prefs.clone(),
        };
        let _ = self.persistence.save_user_store(&state);
        self.cluster_manager
            .update_global_preferences(self.user_prefs.clone());
    }

    pub fn persist_hotbars(&self) {
        let _ = self.persistence.save_hotbar_store(&self.hotbars);
    }

    pub fn persist_window_state(&self, width: u32, height: u32) {
        let ws = WindowState {
            x: None,
            y: None,
            width,
            height,
            maximized: false,
            full_screen: false,
        };
        let _ = self.persistence.save_window_state(&ws);
    }

    pub fn persist_weblinks(&self) {
        let weblinks: Vec<WebLinkModel> = self
            .catalog
            .entities()
            .iter()
            .filter_map(|e| match &e.spec {
                CatalogEntitySpec::WebLink { url } => {
                    Some(WebLinkModel::new(e.metadata.name.clone(), url.clone()))
                }
                _ => None,
            })
            .collect();
        let _ = self
            .persistence
            .save_weblink_store(&WebLinkStoreState { weblinks });
    }

    pub fn set_theme_preference(&mut self, pref: ThemePreference, cx: &mut Context<Self>) {
        self.user_prefs.color_theme = pref;
        self.theme = ThemeColors::from_preference(pref, true);
        self.theme.sync_gpui_theme(cx);
        for tab in &mut self.dock.tabs {
            if let DockTabContent::Terminal { grid, snapshot, .. } = &mut tab.content {
                *snapshot = grid.lock().snapshot(self.theme.ansi());
            }
        }
        self.persist_user_prefs();
        cx.notify();
    }

    pub fn toggle_theme(&mut self, cx: &mut Context<Self>) {
        let next = if self.theme.is_dark() {
            ThemePreference::Light
        } else {
            ThemePreference::Dark
        };
        self.set_theme_preference(next, cx);
    }

    pub fn notify(&mut self, status: NotificationStatus, message: impl Into<String>) {
        self.notifications
            .add(NotificationItem::new(status, message));
    }

    pub fn navigate(&mut self, target: AppRoute, cx: &mut Context<Self>) {
        if self.route == target {
            return;
        }
        if !matches!(target, AppRoute::ClusterView { .. }) {
            self.drawer.open = false;
            self.drawer.target = None;
        }
        let prev = std::mem::replace(&mut self.route, target.clone());
        self.history_back.push(prev);
        if self.history_back.len() > 64 {
            self.history_back.remove(0);
        }
        self.history_forward.clear();
        self.selected_uids.clear();
        self.app_menu_open = false;
        self.catalog_add_menu_open = false;
        self.cluster_menu_open = false;
        self.ns_dropdown_open = false;
        self.on_route_entered(&target);
        cx.notify();
    }

    pub fn navigate_back(&mut self, cx: &mut Context<Self>) {
        if let Some(prev) = self.history_back.pop() {
            let cur = std::mem::replace(&mut self.route, prev.clone());
            self.history_forward.push(cur);
            self.selected_uids.clear();
            self.on_route_entered(&prev);
            cx.notify();
        }
    }

    pub fn navigate_forward(&mut self, cx: &mut Context<Self>) {
        if let Some(next) = self.history_forward.pop() {
            let cur = std::mem::replace(&mut self.route, next.clone());
            self.history_back.push(cur);
            self.selected_uids.clear();
            self.on_route_entered(&next);
            cx.notify();
        }
    }

    pub fn on_route_entered(&mut self, route: &AppRoute) {
        if let AppRoute::ClusterView { cluster_id, kind } = route {
            if self.active_cluster_id.as_ref() != Some(cluster_id) {
                self.activate_cluster(cluster_id.clone());
            }
            self.start_watch_for_kind(kind.clone());
            if matches!(kind, ResourceKind::ClusterOverview) {
                self.refresh_overview_metrics();
            } else if matches!(kind, ResourceKind::HelmCharts) {
                self.refresh_helm_repos();
                self.refresh_helm_charts();
            } else if matches!(kind, ResourceKind::HelmReleases) {
                self.refresh_helm_releases();
            } else if matches!(kind, ResourceKind::PortForwarding)
                && let Some(client) = &self.active_client
            {
                self.port_forwards = client.port_forwards().list();
            }
        } else if matches!(route, AppRoute::Preferences { .. }) {
            self.refresh_helm_repos();
        }
    }

    pub fn activate_cluster(&mut self, cluster_id: ClusterId) {
        // Disconnect/drop previous active cluster watchers to stay strictly < 500 MB RSS.
        self.active_watch = None;
        self.current_rows.clear();
        self.watch_error = None;
        self.active_crds.clear();
        self.active_namespaces.clear();
        self.selected_namespaces.clear();
        self.port_forwards.clear();
        self.drawer.open = false;
        self.drawer.target = None;

        if let Some(prev_client) = self.active_client.take() {
            prev_client.shutdown();
        }

        self.active_cluster_id = Some(cluster_id.clone());
        if !self.clusters.contains_key(&cluster_id) && self.sync_service.is_some() {
            return;
        }
        let rx_res = {
            let _guard = self.tokio.handle().enter();
            self.cluster_manager.connect(&cluster_id)
        };
        match rx_res {
            Ok(mut rx) => {
                let tx = self.event_tx.clone();
                let cid = cluster_id.clone();
                self.tokio.spawn(async move {
                    while let Some(update) = rx.recv().await {
                        if tx
                            .send(AsyncEvent::ClusterUpdate {
                                cluster_id: cid.clone(),
                                update,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            Err(e) => {
                self.notify(
                    NotificationStatus::Error,
                    format!("Failed to connect cluster: {e}"),
                );
            }
        }
    }

    pub fn disconnect_active_cluster(&mut self, cx: &mut Context<Self>) {
        self.active_watch = None;
        self.current_rows.clear();
        if let Some(client) = self.active_client.take() {
            client.shutdown();
        }
        if let Some(cid) = self.active_cluster_id.take() {
            {
                let _guard = self.tokio.handle().enter();
                let _ = self.cluster_manager.disconnect(&cid);
            }
            self.cluster_states
                .entry(cid)
                .or_default()
                .phase = ClusterStatusPhase::Disconnected;
        }
        self.navigate(
            AppRoute::Catalog {
                category: CATEGORY_KUBERNETES_CLUSTERS.to_string(),
            },
            cx,
        );
    }

    pub fn start_watch_for_kind(&mut self, kind: ResourceKind) {
        self.active_watch = None;
        self.watch_error = None;
        self.current_rows.clear();
        if matches!(
            kind,
            ResourceKind::ClusterOverview
                | ResourceKind::WorkloadsOverview
                | ResourceKind::HelmCharts
                | ResourceKind::HelmReleases
                | ResourceKind::PortForwarding
        ) {
            return;
        }
        let Some(client) = &self.active_client else {
            return;
        };
        let namespaces: Vec<String> = self.selected_namespaces.iter().cloned().collect();
        let handle = {
            let _guard = self.tokio.handle().enter();
            client.watches().subscribe(kind, namespaces)
        };
        self.current_rows = handle.snapshot();
        self.active_watch = Some(handle);
    }

    pub fn refresh_overview_metrics(&self) {
        let Some(client) = self.active_client.clone() else {
            return;
        };
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let metrics = client.metrics().query_cluster_overview(3600).await;
            let _ = tx.send(AsyncEvent::OverviewMetrics(metrics));
        });
    }

    pub fn refresh_helm_repos(&self) {
        let helm = Arc::clone(&self.helm);
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let res = helm.list_repos().await.map_err(|e| e.to_string());
            let _ = tx.send(AsyncEvent::HelmRepos(res));
        });
    }

    pub fn refresh_helm_charts(&self) {
        let helm = Arc::clone(&self.helm);
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let res = helm
                .list_charts(&kh_helm::ChartFilter::default())
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AsyncEvent::HelmCharts(res));
        });
    }

    pub fn refresh_helm_releases(&self) {
        let Some(client) = self.active_client.clone() else {
            return;
        };
        let helm = Arc::clone(&self.helm);
        let kc = client.context().temp_kubeconfig().to_path_buf();
        let namespaces: Vec<String> = self.selected_namespaces.iter().cloned().collect();
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let res = helm
                .list_releases(&kc, &namespaces)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AsyncEvent::HelmReleases(res));
        });
    }

    pub fn active_sidebar_nodes(&self) -> Vec<SidebarNode> {
        let crd_entries: Vec<CrdSidebarEntry> = self
            .active_crds
            .iter()
            .map(CrdDefinition::to_sidebar_entry)
            .collect();
        let hooks: ActiveExtensionHooks = self.extensions.active_hooks();
        build_sidebar_tree_with_extensions(None, &crd_entries, &hooks.sidebar_items)
    }

    pub fn filtered_sorted_rows(&self) -> Vec<Arc<ResourceSummary>> {
        let q = self.search_query.trim().to_ascii_lowercase();
        let mut rows: Vec<Arc<ResourceSummary>> = self
            .current_rows
            .iter()
            .filter(|r| {
                if !self.selected_namespaces.is_empty()
                    && let Some(ns) = r.namespace.as_deref()
                    && !self.selected_namespaces.contains(ns)
                {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                r.name.to_ascii_lowercase().contains(&q)
                    || r.namespace
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&q))
                    || r.status.to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect();

        rows.sort_by(|a, b| {
            let ord = match self.sort_col {
                SortColumn::Name => a.name.cmp(&b.name),
                SortColumn::Namespace => a.namespace.cmp(&b.namespace),
                SortColumn::Status => a.status.cmp(&b.status),
                SortColumn::Age => a.created_at.cmp(&b.created_at),
            };
            if self.sort_asc { ord } else { ord.reverse() }
        });
        rows
    }

    pub fn filtered_catalog_entities(&self, category: &str) -> Vec<CatalogEntity> {
        let q = self.catalog_search.trim().to_ascii_lowercase();
        let mut items: Vec<CatalogEntity> = self
            .catalog
            .entities()
            .iter()
            .filter(|e| {
                if category != kh_core::BROWSE_ALL_CATEGORY_ID {
                    match category {
                        CATEGORY_KUBERNETES_CLUSTERS
                            if !matches!(e.kind, CatalogEntityKind::KubernetesCluster) =>
                        {
                            return false;
                        }
                        CATEGORY_WEB_LINKS
                            if !matches!(e.kind, CatalogEntityKind::WebLink) =>
                        {
                            return false;
                        }
                        CATEGORY_GENERAL
                            if !matches!(e.kind, CatalogEntityKind::General) =>
                        {
                            return false;
                        }
                        _ => {}
                    }
                }
                if q.is_empty() {
                    return true;
                }
                e.metadata.name.to_ascii_lowercase().contains(&q)
                    || e.metadata
                        .description
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        items
    }

    pub fn command_context(&self) -> CommandContext {
        let (uid, kind, name, has_settings) = match &self.route {
            AppRoute::ClusterView { cluster_id, .. } => {
                let cname = self
                    .clusters
                    .get(cluster_id)
                    .map(|c| c.display_name().to_string());
                (
                    Some(cluster_id.0.clone()),
                    Some(CatalogEntityKind::KubernetesCluster),
                    cname,
                    true,
                )
            }
            _ => (None, None, None, false),
        };
        CommandContext {
            active_entity_uid: uid,
            active_entity_kind: kind,
            active_entity_name: name,
            active_entity_has_settings: has_settings,
            hotbar_count: self.hotbars.hotbars.len(),
        }
    }

    pub fn dispatch_deep_link(&mut self, url: &str, _window: &mut Window, cx: &mut Context<Self>) {
        match DeepLinkRoute::parse(url) {
            Ok(DeepLinkRoute::Home | DeepLinkRoute::Landing) => {
                self.navigate(
                    AppRoute::Catalog {
                        category: kh_core::BROWSE_ALL_CATEGORY_ID.to_string(),
                    },
                    cx,
                );
            }
            Ok(DeepLinkRoute::Preferences { .. }) => {
                self.navigate(
                    AppRoute::Preferences {
                        tab: PreferencesTab::App,
                    },
                    cx,
                );
            }
            Ok(DeepLinkRoute::CatalogCategory { kind, .. }) => {
                let cat = match kind.as_str() {
                    "KubernetesCluster" => CATEGORY_KUBERNETES_CLUSTERS,
                    "WebLink" => CATEGORY_WEB_LINKS,
                    "General" => CATEGORY_GENERAL,
                    _ => kh_core::BROWSE_ALL_CATEGORY_ID,
                };
                self.navigate(
                    AppRoute::Catalog {
                        category: cat.to_string(),
                    },
                    cx,
                );
            }
            Ok(DeepLinkRoute::AddCluster) => self.navigate(AppRoute::AddCluster, cx),
            Ok(DeepLinkRoute::EntitySettings { entity_id, .. }) => {
                self.navigate(
                    AppRoute::EntitySettings {
                        entity_id,
                        tab: EntitySettingsTab::General,
                    },
                    cx,
                );
            }
            Ok(DeepLinkRoute::ClusterSettings { cluster_id, .. }) => {
                self.navigate(
                    AppRoute::EntitySettings {
                        entity_id: cluster_id.0,
                        tab: EntitySettingsTab::General,
                    },
                    cx,
                );
            }
            Ok(DeepLinkRoute::Extensions) => self.navigate(AppRoute::Extensions, cx),
            Ok(DeepLinkRoute::Cluster { cluster_id }) => {
                self.navigate(
                    AppRoute::ClusterView {
                        cluster_id,
                        kind: ResourceKind::ClusterOverview,
                    },
                    cx,
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.notify(NotificationStatus::Error, format!("Invalid deep link: {e}"));
            }
        }
    }

    pub fn open_catalog_entity(&mut self, uid: &str, cx: &mut Context<Self>) {
        if uid == CATALOG_ENTITY_UID {
            self.navigate(
                AppRoute::Catalog {
                    category: kh_core::BROWSE_ALL_CATEGORY_ID.to_string(),
                },
                cx,
            );
            return;
        }
        if uid == WELCOME_PAGE_ENTITY_UID {
            self.navigate(AppRoute::Welcome, cx);
            return;
        }
        let cid = ClusterId(uid.to_string());
        if self.clusters.contains_key(&cid) {
            self.navigate(
                AppRoute::ClusterView {
                    cluster_id: cid,
                    kind: ResourceKind::ClusterOverview,
                },
                cx,
            );
            return;
        }
        if let Some(ent) = self.catalog.entities().iter().find(|e| e.metadata.uid == uid) {
            if let CatalogEntitySpec::WebLink { url } = &ent.spec {
                self.notify(NotificationStatus::Info, format!("Opening URL: {url}"));
            } else {
                self.drawer.open = true;
                self.drawer.target = Some(DrawerTarget::CatalogEntity {
                    uid: uid.to_string(),
                });
                cx.notify();
            }
        }
    }

    /// Opens the right slide-over Details Drawer for a Kubernetes object and fetches full YAML + events.
    pub fn open_kube_drawer(
        &mut self,
        kind: ResourceKind,
        namespace: Option<String>,
        name: String,
        cx: &mut Context<Self>,
    ) {
        let Some(cid) = self.active_cluster_id.clone() else {
            return;
        };
        let Some(client) = self.active_client.clone() else {
            return;
        };
        let target_key = format!(
            "{}:{}:{}:{}",
            cid.0,
            kind.display_name(),
            namespace.as_deref().unwrap_or(""),
            name
        );
        self.drawer = DrawerState {
            open: true,
            width: self.drawer.width,
            target: Some(DrawerTarget::KubeObject {
                cluster_id: cid,
                kind: kind.clone(),
                namespace: namespace.clone(),
                name: name.clone(),
            }),
            loading: true,
            ..DrawerState::default()
        };
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let obj_res = client
                .get_raw_object(&kind, namespace.as_deref(), &name)
                .await;
            let (raw_object, error) = match obj_res {
                Ok(v) => (Some(v), None),
                Err(e) => (None, Some(e.to_string())),
            };
            let kind_name = raw_object
                .as_ref()
                .and_then(|v| v.get("kind").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            let events = client
                .list_resource_events(namespace.as_deref(), &kind_name, &name)
                .await
                .unwrap_or_default();
            let label = kind.display_name().into_owned();
            let metrics = if matches!(
                kind,
                ResourceKind::Nodes
                    | ResourceKind::Pods
                    | ResourceKind::Deployments
                    | ResourceKind::StatefulSets
                    | ResourceKind::DaemonSets
                    | ResourceKind::PersistentVolumeClaims
                    | ResourceKind::Ingresses
                    | ResourceKind::Namespaces
            ) {
                Some(
                    client
                        .metrics()
                        .query_resource_metrics(&label, namespace.as_deref(), &name, 3600)
                        .await,
                )
            } else {
                None
            };
            let _ = tx.send(AsyncEvent::DrawerLoaded {
                target_key,
                raw_object,
                events,
                metrics,
                error,
            });
        });
        cx.notify();
    }

    pub fn open_helm_chart_drawer(&mut self, repo: String, name: String, cx: &mut Context<Self>) {
        self.drawer = DrawerState {
            open: true,
            width: self.drawer.width,
            target: Some(DrawerTarget::HelmChart {
                repo: repo.clone(),
                name: name.clone(),
            }),
            loading: true,
            ..DrawerState::default()
        };
        let helm = Arc::clone(&self.helm);
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let versions = helm
                .chart_versions(&repo, &name)
                .await
                .map(|vs| vs.into_iter().map(|v| v.version).collect::<Vec<_>>())
                .unwrap_or_default();
            let first = versions.first().cloned();
            let readme = match first.as_deref() {
                Some(ver) => helm.chart_readme(&repo, &name, Some(ver)).await.ok(),
                None => None,
            };
            let values = match first.as_deref() {
                Some(ver) => helm.chart_values(&repo, &name, Some(ver)).await.ok(),
                None => None,
            };
            let _ = tx.send(AsyncEvent::HelmChartDrawer {
                versions,
                readme,
                values,
                error: None,
            });
        });
        cx.notify();
    }

    pub fn open_helm_release_drawer(
        &mut self,
        namespace: String,
        name: String,
        cx: &mut Context<Self>,
    ) {
        let Some(client) = self.active_client.clone() else {
            return;
        };
        self.drawer = DrawerState {
            open: true,
            width: self.drawer.width,
            target: Some(DrawerTarget::HelmRelease {
                namespace: namespace.clone(),
                name: name.clone(),
            }),
            loading: true,
            ..DrawerState::default()
        };
        let helm = Arc::clone(&self.helm);
        let kc = client.context().temp_kubeconfig().to_path_buf();
        let tx = self.event_tx.clone();
        self.tokio.spawn(async move {
            let details = helm
                .release_details(&kc, &namespace, &name, false)
                .await
                .map_err(|e| e.to_string());
            let revisions = helm
                .release_history(&kc, &namespace, &name)
                .await
                .unwrap_or_default();
            let _ = tx.send(AsyncEvent::HelmReleaseDrawer { details, revisions });
        });
        cx.notify();
    }

    /// Spawns a new Terminal Dock tab (`Local`, `PodExec`, `PodAttach`, or `NodeShell`).
    pub fn open_terminal_tab(
        &mut self,
        title: String,
        kind: TerminalTabKind,
        cx: &mut Context<Self>,
    ) {
        let tab_id = uuid::Uuid::new_v4().to_string();
        let grid = Arc::new(Mutex::new(TerminalGrid::new(100, 24, 5_000)));
        let snapshot = grid.lock().snapshot(self.theme.ansi());

        let kubeconfig_path = self
            .active_client
            .as_ref()
            .map(|c| c.context().temp_kubeconfig().to_path_buf());
        let cwd = None::<String>;
        let tx = self.event_tx.clone();
        let tid = tab_id.clone();
        let kind_clone = kind.clone();
        let handle = self.tokio.handle().clone();

        let (session_opt, error_opt) = {
            let spawn_res: Result<(ActiveTerminalHandle, mpsc::Receiver<TerminalEvent>), String> =
                match kind_clone {
                    TerminalTabKind::Local => TerminalSession::spawn_local(TerminalSpawnConfig {
                        kubeconfig_path,
                        cwd: cwd.clone(),
                        cols: 100,
                        rows: 24,
                        ..TerminalSpawnConfig::default()
                    })
                    .map(|(s, r)| (ActiveTerminalHandle::Pty(Arc::new(s)), r))
                    .map_err(|e| e.to_string()),
                    TerminalTabKind::PodExec {
                        namespace,
                        pod,
                        container,
                    } => {
                        let mut cfg = PodExecConfig::new("kubectl", namespace, pod);
                        cfg.kubeconfig_path = kubeconfig_path;
                        cfg.container = container;
                        cfg.cols = 100;
                        cfg.rows = 24;
                        TerminalSession::spawn_pod_exec(cfg)
                            .map(|(s, r)| (ActiveTerminalHandle::Pty(Arc::new(s)), r))
                            .map_err(|e| e.to_string())
                    }
                    TerminalTabKind::PodAttach {
                        namespace,
                        pod,
                        container,
                    } => {
                        let mut cfg = PodAttachConfig::new("kubectl", namespace, pod);
                        cfg.kubeconfig_path = kubeconfig_path;
                        cfg.container = container;
                        cfg.cols = 100;
                        cfg.rows = 24;
                        TerminalSession::spawn_pod_attach(cfg)
                            .map(|(s, r)| (ActiveTerminalHandle::Pty(Arc::new(s)), r))
                            .map_err(|e| e.to_string())
                    }
                    TerminalTabKind::NodeShell { node } => {
                        let image = self
                            .active_cluster_id
                            .as_ref()
                            .and_then(|id| self.clusters.get(id))
                            .map(|c| c.preferences.node_shell_image.clone());
                        let mut cfg = NodeShellConfig::new(node, "kubectl");
                        cfg.kubeconfig_path = kubeconfig_path;
                        cfg.node_shell_image = image;
                        cfg.cols = 100;
                        cfg.rows = 24;
                        handle
                            .block_on(TerminalSession::spawn_node_shell(cfg))
                            .map(|(s, r)| (ActiveTerminalHandle::Node(Arc::new(s)), r))
                            .map_err(|e| e.to_string())
                    }
                };

            match spawn_res {
                Ok((sess, mut rx)) => {
                    let tx_ev = tx.clone();
                    let tid_ev = tid.clone();
                    self.tokio.spawn(async move {
                        while let Some(ev) = rx.recv().await {
                            if tx_ev
                                .send(AsyncEvent::TerminalEvent {
                                    tab_id: tid_ev.clone(),
                                    event: ev,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    (Some(sess), None)
                }
                Err(e) => (None, Some(e)),
            }
        };

        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title,
            content: DockTabContent::Terminal {
                session: session_opt,
                grid,
                snapshot,
                exited: None,
                error: error_opt,
                spawn_kind: kind,
                cwd,
            },
        });
        cx.notify();
    }

    /// Opens a Pod Logs Dock tab backed by `BoundedLogBuffer` (`10,000` lines / `8 MiB`).
    pub fn open_pod_logs_tab(
        &mut self,
        namespace: String,
        pod_name: String,
        container: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(cid) = self.active_cluster_id.clone() else {
            return;
        };
        let Some(client) = self.active_client.clone() else {
            return;
        };
        let tab_id = uuid::Uuid::new_v4().to_string();
        let cancel = CancellationToken::new();
        let (log_tx, log_rx) = mpsc::channel(256);

        let query = PodLogQuery {
            namespace: namespace.clone(),
            pod_name: pod_name.clone(),
            container: container.clone(),
            tail_lines: Some(500),
            timestamps: false,
            previous: false,
            ..PodLogQuery::default()
        };

        let tx_bg = self.event_tx.clone();
        let tid_bg = tab_id.clone();
        let client_fetch = Arc::clone(&client);
        let q_fetch = query.clone();
        let cancel_stream = cancel.clone();
        self.tokio.spawn(async move {
            if let Ok(lines) = client_fetch.fetch_pod_logs(&q_fetch).await {
                let _ = tx_bg.send(AsyncEvent::PodLogsBatch {
                    tab_id: tid_bg,
                    lines,
                    replace: true,
                });
            }
            let _ = client_fetch.stream_pod_logs(q_fetch, log_tx, cancel_stream);
        });

        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title: format!("Logs: {pod_name}"),
            content: DockTabContent::PodLogs {
                cluster_id: cid,
                namespace,
                pod_name,
                container,
                containers: Vec::new(),
                timestamps: false,
                previous: false,
                follow: true,
                buffer: BoundedLogBuffer::default(),
                search_query: String::new(),
                active_match: 0,
                tail_lines: 500,
                cancel: Some(cancel),
                rx: Some(log_rx),
            },
        });
        cx.notify();
    }

    /// Opens a Create Resource Dock tab with all 21 built-in + user YAML templates.
    pub fn open_create_resource_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab_id = uuid::Uuid::new_v4().to_string();
        let default_tpl = self.templates.first().cloned();
        let selected_name = default_tpl
            .as_ref()
            .map(|t| t.name.clone())
            .unwrap_or_default();
        let content = default_tpl.map(|t| t.content).unwrap_or_default();
        let editor = cx.new(|cx| {
            let mut e = EditorState::new(window, cx).language("yaml");
            e.set_value(content, window, cx);
            e
        });
        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title: "Create resource".to_string(),
            content: DockTabContent::CreateResource {
                selected_template: selected_name,
                editor,
            },
        });
        cx.notify();
    }

    /// Opens an Edit Resource Dock tab loading full live YAML on demand.
    pub fn open_edit_resource_tab(
        &mut self,
        kind: ResourceKind,
        namespace: Option<String>,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(cid) = self.active_cluster_id.clone() else {
            return;
        };
        let Some(client) = self.active_client.clone() else {
            return;
        };
        let tab_id = uuid::Uuid::new_v4().to_string();
        let editor = cx.new(|cx| EditorState::new(window, cx).language("yaml"));
        let tx = self.event_tx.clone();
        let tid = tab_id.clone();
        let k = kind.clone();
        let ns = namespace.clone();
        let nm = name.clone();
        self.tokio.spawn(async move {
            let orig = client.get_raw_object(&k, ns.as_deref(), &nm).await.ok();
            let yaml = client
                .get_raw_yaml(&k, ns.as_deref(), &nm)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AsyncEvent::EditYamlLoaded {
                tab_id: tid,
                yaml,
                original_json: orig,
            });
        });

        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title: format!("Edit: {name}"),
            content: DockTabContent::EditResource {
                cluster_id: cid,
                kind,
                namespace,
                name,
                original_json: None,
                pending_yaml: None,
                editor,
                loading: true,
                error: None,
            },
        });
        cx.notify();
    }

    /// Opens an Install Helm Chart Dock tab.
    pub fn open_install_chart_tab(
        &mut self,
        repo: String,
        chart_name: String,
        version: String,
        versions: Vec<String>,
        values_yaml: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = uuid::Uuid::new_v4().to_string();
        let editor = cx.new(|cx| {
            let mut e = EditorState::new(window, cx).language("yaml");
            e.set_value(values_yaml, window, cx);
            e
        });
        let ns = self
            .selected_namespaces
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| "default".to_string());
        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title: format!("Install: {chart_name}"),
            content: DockTabContent::InstallChart {
                repo,
                release_name: chart_name.clone(),
                chart_name,
                version,
                versions,
                namespace: ns,
                editor,
                completed_notes: None,
                error: None,
            },
        });
        cx.notify();
    }

    /// Opens an Upgrade Helm Release Dock tab.
    pub fn open_upgrade_chart_tab(
        &mut self,
        namespace: String,
        release_name: String,
        chart: String,
        version: String,
        values_yaml: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = uuid::Uuid::new_v4().to_string();
        let editor = cx.new(|cx| {
            let mut e = EditorState::new(window, cx).language("yaml");
            e.set_value(values_yaml, window, cx);
            e
        });
        self.dock.open = true;
        self.dock.active_tab_id = Some(tab_id.clone());
        self.dock.tabs.push(DockTab {
            id: tab_id,
            title: format!("Upgrade: {release_name}"),
            content: DockTabContent::UpgradeChart {
                namespace,
                release_name,
                chart,
                version: version.clone(),
                versions: vec![version],
                editor,
                completed_output: None,
                error: None,
            },
        });
        cx.notify();
    }

    pub fn close_dock_tab(&mut self, tab_id: &str, cx: &mut Context<Self>) {
        if let Some(pos) = self.dock.tabs.iter().position(|t| t.id == tab_id) {
            let removed = self.dock.tabs.remove(pos);
            match removed.content {
                DockTabContent::Terminal { session, .. } => match session {
                    Some(ActiveTerminalHandle::Pty(sess)) => sess.close(),
                    Some(ActiveTerminalHandle::Node(sess)) => {
                        self.tokio.spawn(async move {
                            let _ = sess.close().await;
                        });
                    }
                    None => {}
                },
                DockTabContent::PodLogs { cancel, .. } => {
                    if let Some(c) = cancel {
                        c.cancel();
                    }
                }
                _ => {}
            }
            if self.dock.active_tab_id.as_deref() == Some(tab_id) {
                self.dock.active_tab_id = self.dock.tabs.last().map(|t| t.id.clone());
            }
            if self.dock.tabs.is_empty() {
                self.dock.open = false;
                self.dock.fullsize = false;
            }
            cx.notify();
        }
    }

    /// Layered Escape key dismissal matching OpenLens Appendix C precedence.
    pub fn handle_escape(&mut self, cx: &mut Context<Self>) {
        if self.command_palette_open {
            self.command_palette_open = false;
        } else if self.modal.is_some() {
            self.modal = None;
        } else if self.drawer.open {
            self.drawer.open = false;
        } else if matches!(
            self.route,
            AppRoute::Preferences { .. }
                | AppRoute::Extensions
                | AppRoute::EntitySettings { .. }
                | AppRoute::AddCluster
        ) {
            self.navigate_back(cx);
            return;
        } else if self.dock.open {
            self.dock.open = false;
        }
        cx.notify();
    }

    /// Periodic 50ms drain of background watch deltas, log streams, terminal frames, and RSS telemetry.
    pub fn poll_background(&mut self, cx: &mut Context<Self>) {
        self.tick_counter += 1;
        let mut dirty = false;

        // 1. Drain async events
        let mut events = Vec::new();
        {
            let mut rx = self.event_rx.lock();
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }
        for ev in events {
            dirty = true;
            self.apply_async_event(ev);
        }

        // 2. Drain active watch deltas (coalesced!)
        let mut watch_updated = false;
        if let Some(handle) = &mut self.active_watch {
            let mut latest_err = None;
            while let Ok(delta) = handle.try_recv() {
                match delta {
                    StoreDelta::Reset(_) | StoreDelta::Upsert(_) | StoreDelta::Remove { .. } => {
                        watch_updated = true;
                    }
                    StoreDelta::Error(msg) | StoreDelta::Halted(msg) => {
                        latest_err = Some(msg);
                    }
                }
            }
            if watch_updated {
                self.current_rows = handle.snapshot();
                self.watch_error = None;
            }
            if let Some(e) = latest_err {
                self.watch_error = Some(e);
            }
            if watch_updated || self.watch_error.is_some() {
                dirty = true;
            }
        }

        // 3. Drain live Pod Log channels into bounded ring buffers
        for tab in &mut self.dock.tabs {
            if let DockTabContent::PodLogs { buffer, rx, .. } = &mut tab.content
                && let Some(receiver) = rx
            {
                let mut added = false;
                while let Ok(line) = receiver.try_recv() {
                    buffer.push(line.timestamp, line.text);
                    added = true;
                }
                if added {
                    dirty = true;
                }
            }
        }

        // 4. Sync text inputs
        let new_q = self.search_input.read(cx).value().to_string();
        if new_q != self.search_query {
            self.search_query = new_q;
            dirty = true;
        }
        let new_cq = self.catalog_search_input.read(cx).value().to_string();
        if new_cq != self.catalog_search {
            self.catalog_search = new_cq;
            dirty = true;
        }
        let new_pq = self.palette_input.read(cx).value().to_string();
        if new_pq != self.command_query {
            self.command_query = new_pq;
            self.command_selected_idx = 0;
            dirty = true;
        }

        // 5. Auto-expire toasts & refresh process RSS every 2s
        if self.tick_counter.is_multiple_of(40) {
            if let Ok(stats) = read_process_memory() {
                self.last_memory = Some(stats);
                dirty = true;
            }
            if !self.notifications.tick(2000).is_empty() {
                dirty = true;
            }
        }

        self.has_polled = true;
        if dirty {
            cx.notify();
        }
    }

    fn apply_async_event(&mut self, ev: AsyncEvent) {
        match ev {
            AsyncEvent::Sync(SyncEvent::Upsert(spec)) => {
                let model = ClusterModel::new(
                    spec.kubeconfig_path.to_string_lossy().to_string(),
                    spec.context_name.clone(),
                );
                let state = self
                    .cluster_states
                    .entry(model.id.clone())
                    .or_default()
                    .clone();
                self.catalog
                    .upsert_entity(CatalogEntity::from_cluster(&model, Some(&state)));
                let upserted_id = model.id.clone();
                self.cluster_manager.register_cluster(model.clone());
                self.clusters.insert(model.id.clone(), model);
                if self.active_cluster_id.as_ref() == Some(&upserted_id)
                    && self.active_client.is_none()
                    && self
                        .cluster_states
                        .get(&upserted_id)
                        .is_none_or(|s| {
                            !s.ready && matches!(s.phase, ClusterStatusPhase::Disconnected)
                        })
                {
                    self.activate_cluster(upserted_id);
                }
            }
            AsyncEvent::Sync(SyncEvent::Remove(id)) => {
                self.catalog.remove_entity(&id.0);
                self.clusters.remove(&id);
                self.cluster_states.remove(&id);
                let _ = self.cluster_manager.remove_cluster(&id);
            }
            AsyncEvent::ClusterUpdate { cluster_id, update } => match update {
                ConnectionUpdate::Log { message, .. } => {
                    let logs = self.cluster_logs.entry(cluster_id).or_default();
                    if logs.len() >= 200 {
                        logs.remove(0);
                    }
                    logs.push(message);
                }
                ConnectionUpdate::StateChanged(new_state) => {
                    let became_ready =
                        new_state.ready && self.active_cluster_id.as_ref() == Some(&cluster_id);
                    self.cluster_states.insert(cluster_id.clone(), new_state.clone());
                    if let Some(model) = self.clusters.get(&cluster_id) {
                        self.catalog
                            .upsert_entity(CatalogEntity::from_cluster(model, Some(&new_state)));
                    }
                    if became_ready
                        && self.active_client.is_none()
                        && let Some(ctx) = self.cluster_manager.connection_context(&cluster_id)
                    {
                        let client = Arc::new(ClusterClient::new(ctx));
                        self.active_client = Some(Arc::clone(&client));
                        let route_kind = match &self.route {
                            AppRoute::ClusterView { kind, .. } => Some(kind.clone()),
                            _ => None,
                        };
                        if let Some(k) = route_kind {
                            self.start_watch_for_kind(k.clone());
                            if matches!(k, ResourceKind::ClusterOverview) {
                                self.refresh_overview_metrics();
                            } else if matches!(k, ResourceKind::HelmCharts) {
                                self.refresh_helm_repos();
                                self.refresh_helm_charts();
                            } else if matches!(k, ResourceKind::HelmReleases) {
                                self.refresh_helm_releases();
                            }
                        }
                        let tx = self.event_tx.clone();
                        let cid = cluster_id.clone();
                        self.tokio.spawn(async move {
                            let crds = client.list_crds().await.unwrap_or_default();
                            let namespaces = client
                                .list_resource(&ResourceKind::Namespaces, &[])
                                .await
                                .map(|ns| ns.into_iter().map(|n| n.name.clone()).collect())
                                .unwrap_or_default();
                            let _ = tx.send(AsyncEvent::ClusterMetadataLoaded {
                                cluster_id: cid,
                                crds,
                                namespaces,
                            });
                        });
                    }
                }
                ConnectionUpdate::MetadataChanged(meta) => {
                    if let Some(model) = self.clusters.get_mut(&cluster_id) {
                        model.metadata = meta;
                        let state = self.cluster_states.get(&cluster_id).cloned().unwrap_or_default();
                        self.catalog
                            .upsert_entity(CatalogEntity::from_cluster(model, Some(&state)));
                    }
                }
                ConnectionUpdate::NamespaceListForbidden { .. } => {}
            },
            AsyncEvent::ClusterMetadataLoaded {
                cluster_id,
                crds,
                namespaces,
            } => {
                if self.active_cluster_id.as_ref() == Some(&cluster_id) {
                    self.active_crds = crds;
                    self.active_namespaces = namespaces;
                }
            }
            AsyncEvent::OverviewMetrics(m) => {
                self.overview_metrics = m;
            }
            AsyncEvent::HelmRepos(Ok(r)) => self.helm_repos = r,
            AsyncEvent::HelmRepos(Err(e)) => {
                self.notify(NotificationStatus::Error, format!("Helm repos error: {e}"));
            }
            AsyncEvent::HelmCharts(Ok(c)) => self.helm_charts = c,
            AsyncEvent::HelmCharts(Err(e)) => {
                self.notify(NotificationStatus::Error, format!("Helm charts error: {e}"));
            }
            AsyncEvent::HelmReleases(Ok(r)) => self.helm_releases = r,
            AsyncEvent::HelmReleases(Err(e)) => {
                self.notify(NotificationStatus::Error, format!("Helm releases error: {e}"));
            }
            AsyncEvent::DrawerLoaded {
                raw_object,
                events,
                metrics,
                error,
                ..
            } => {
                self.drawer.loading = false;
                self.drawer.raw_object = raw_object;
                self.drawer.events = events;
                self.drawer.metrics = metrics;
                self.drawer.error = error;
            }
            AsyncEvent::HelmChartDrawer {
                versions,
                readme,
                error,
                ..
            } => {
                self.drawer.loading = false;
                self.drawer.helm_chart_selected_version = versions.first().cloned();
                self.drawer.helm_chart_versions = versions;
                self.drawer.helm_chart_readme = readme;
                self.drawer.error = error;
            }
            AsyncEvent::HelmReleaseDrawer { details, revisions } => {
                self.drawer.loading = false;
                match details {
                    Ok(d) => self.drawer.helm_release_details = Some(d),
                    Err(e) => self.drawer.error = Some(e),
                }
                self.drawer.helm_release_revisions = revisions;
            }
            AsyncEvent::EditYamlLoaded {
                tab_id,
                yaml,
                original_json,
            } => {
                if let Some(tab) = self.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                    && let DockTabContent::EditResource {
                        loading,
                        error,
                        original_json: orig,
                        pending_yaml,
                        ..
                    } = &mut tab.content
                {
                    *loading = false;
                    *orig = original_json;
                    match yaml {
                        Ok(text) => {
                            *error = None;
                            *pending_yaml = Some(text);
                        }
                        Err(e) => *error = Some(e),
                    }
                }
            }
            AsyncEvent::TerminalEvent { tab_id, event } => {
                if let Some(tab) = self.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                    && let DockTabContent::Terminal {
                        grid,
                        snapshot,
                        exited,
                        error,
                        ..
                    } = &mut tab.content
                {
                    match event {
                        TerminalEvent::Output(bytes) => {
                            let mut g = grid.lock();
                            g.process(&bytes);
                            *snapshot = g.snapshot(self.theme.ansi());
                        }
                        TerminalEvent::Exited { code, .. } => {
                            *exited = code;
                        }
                        TerminalEvent::Error(msg) => {
                            *error = Some(msg);
                        }
                    }
                }
            }
            AsyncEvent::PodLogsBatch {
                tab_id,
                lines,
                replace,
            } => {
                if let Some(tab) = self.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                    && let DockTabContent::PodLogs { buffer, .. } = &mut tab.content
                {
                    if replace {
                        buffer.clear();
                    }
                    for line in lines {
                        buffer.push(line.timestamp, line.text);
                    }
                }
            }
            AsyncEvent::ChartInstallDone { tab_id, result } => {
                if let Some(tab) = self.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                    && let DockTabContent::InstallChart {
                        completed_notes,
                        error,
                        ..
                    } = &mut tab.content
                {
                    match result {
                        Ok(notes) => {
                            *completed_notes = Some(notes);
                            *error = None;
                            self.notify(NotificationStatus::Ok, "Helm chart installed");
                        }
                        Err(e) => {
                            *error = Some(e.clone());
                            self.notify(NotificationStatus::Error, format!("Install failed: {e}"));
                        }
                    }
                }
            }
            AsyncEvent::ChartUpgradeDone { tab_id, result } => {
                if let Some(tab) = self.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                    && let DockTabContent::UpgradeChart {
                        completed_output,
                        error,
                        ..
                    } = &mut tab.content
                {
                    match result {
                        Ok(out) => {
                            *completed_output = Some(out);
                            *error = None;
                            self.notify(NotificationStatus::Ok, "Helm release upgraded");
                        }
                        Err(e) => {
                            *error = Some(e.clone());
                            self.notify(NotificationStatus::Error, format!("Upgrade failed: {e}"));
                        }
                    }
                }
            }
            AsyncEvent::ActionToast { status, message } => {
                self.notify(status, message);
            }
            AsyncEvent::KubeConfigReady { title, yaml } => {
                self.modal = Some(ActiveModal::KubeConfigDialog {
                    title,
                    kubeconfig_yaml: yaml,
                });
            }
            AsyncEvent::PortForwardsUpdated(list) => {
                self.port_forwards = list;
            }
            AsyncEvent::RefreshCurrentList => {
                if let AppRoute::ClusterView { kind, .. } = self.route.clone() {
                    if matches!(kind, ResourceKind::HelmReleases) {
                        self.refresh_helm_releases();
                    } else if matches!(kind, ResourceKind::HelmCharts) {
                        self.refresh_helm_charts();
                    } else if matches!(kind, ResourceKind::PortForwarding)
                        && let Some(client) = &self.active_client
                    {
                        self.port_forwards = client.port_forwards().list();
                    }
                }
            }
        }
    }

    pub fn execute_command(&mut self, action: kh_core::CommandAction, window: &mut Window, cx: &mut Context<Self>) {
        self.command_palette_open = false;
        match action {
            kh_core::CommandAction::OpenPreferences => {
                self.navigate(
                    AppRoute::Preferences {
                        tab: PreferencesTab::App,
                    },
                    cx,
                );
            }
            kh_core::CommandAction::NavigateEntitySettings { entity_id } => {
                self.navigate(
                    AppRoute::EntitySettings {
                        entity_id,
                        tab: EntitySettingsTab::General,
                    },
                    cx,
                );
            }
            kh_core::CommandAction::OpenClusterTerminal => {
                self.open_terminal_tab("Terminal".to_string(), TerminalTabKind::Local, cx);
            }
            kh_core::CommandAction::NavigateClusterResource(kind) => {
                if let Some(cid) = self.active_cluster_id.clone() {
                    self.navigate(
                        AppRoute::ClusterView {
                            cluster_id: cid,
                            kind,
                        },
                        cx,
                    );
                } else {
                    self.notify(NotificationStatus::Info, "Connect to a cluster first");
                }
            }
            kh_core::CommandAction::SwitchHotbar { hotbar_id } => {
                let _ = self.hotbars.switch_to(&hotbar_id);
                self.persist_hotbars();
            }
            kh_core::CommandAction::OpenSubCommand(sub) => {
                self.notify(NotificationStatus::Info, format!("Opened sub-command: {sub:?}"));
                let _ = window;
            }
            kh_core::CommandAction::ExtensionAction { action, .. } => {
                self.dispatch_deep_link(&action, window, cx);
            }
        }
        cx.notify();
    }

    pub fn hotbar_slot_entities(&self) -> Vec<Option<(String, String, Option<ClusterState>)>> {
        let items = &self.hotbars.active_hotbar().items;
        let mut slots = Vec::with_capacity(HOTBAR_SLOTS);
        for i in 0..HOTBAR_SLOTS {
            if let Some(Some(item)) = items.get(i) {
                let uid = item.entity.uid.clone();
                let name = item.entity.name.clone();
                let st = self.cluster_states.get(&ClusterId(uid.clone())).cloned();
                slots.push(Some((uid, name, st)));
            } else {
                slots.push(None);
            }
        }
        slots
    }
}
