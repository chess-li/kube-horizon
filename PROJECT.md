# Project: Kube Horizon (GPUI + Rust OpenLens)

- **Reference Specification**: `https://github.com/lensapp/lens` (`master` branch, commit `f1a960fd785b62a118acd8b1525d879f39917e21`, OpenLens `v6.5.0`)
- **Target Stack**: Rust (`rustc 1.100.0`) + GPUI (`gpui-kit 1.1.0`: `gpui 0.3.0`, `gpui_platform 0.3.0`, `gpui-component 1.1.0`, `gpui-kit-assets 1.1.0`, `tree-sitter`, `tree-sitter-yaml`) + `kube 5.3.0` + `k8s-openapi 0.29.0` (`v1_33`) + `tokio 1.55.0` + `reqwest 0.13.5` + `portable-pty 0.9.0` + `vt100 0.18.1` + `serde-saphyr 2.2` + `rusqlite 0.44.0` + `notify 9.0.1` + `mimalloc 3.7.3`
- **Hard Performance Requirement**: Production `--release` resident memory strictly **`< 500 MB` (`VmRSS < 512,000 kB` and `VmHWM < 512,000 kB`)** under active multi-cluster workload.
- **Original Request**: `/home/antigravity/chess-li/kube-horizon/.agents/teamwork/ORIGINAL_REQUEST.md`
- **Survey Evidence**:
  - Technical/Env/GPUI Survey: `.agents/teamwork/teamwork_preview_explorer_survey_1/handoff.md`
  - Upstream Core K8s/Helm/Dock Spec: `.agents/teamwork/teamwork_preview_spec_miner_survey_2/handoff.md`
  - Upstream UI/UX/Shell/Tokens Spec: `.agents/teamwork/teamwork_preview_spec_miner_survey_3/handoff.md`

---

## Architecture

### System Overview & Data Flow
Kube Horizon replaces OpenLens's multi-process Electron + per-cluster Chromium `<iframe>` + Go `lens-k8s-proxy` architecture with a **single-process Rust + GPUI desktop application** divided into 5 Cargo workspace crates:

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  kh-app (GPUI + gpui-kit 1.1.0 UI Process, mimalloc Global Allocator)    │
│  ┌──────────┬──────────────────────────────────────────────────────────┐ │
│  │ Hotbar   │ TopBar (40px)                                            │ │
│  │ (75px,   ├────────────┬──────────────────────────────┬──────────────┤ │
│  │ 12 slots │ Cluster    │ Main Content:                │ Slide-Over   │ │
│  │ +Switch) │ Sidebar    │ Welcome / Catalog / Overview │ Details      │ │
│  │          │ (150-400px)│ / SiblingsInTabLayout +      │ Drawer       │ │
│  │          │            │ Virtualized KubeObject Table │ (300px-90vw) │ │
│  │          │            ├──────────────────────────────┴──────────────┤ │
│  │          │            │ Bottom Dock (100px..max, 6 Tab Kinds)       │ │
│  ├──────────┴────────────┴─────────────────────────────────────────────┤ │
│  │ StatusBar (21px)  + Overlays: SettingLayout / CommandPalette /      │ │
│  │                               Modal Dialogs / Top-Right Toasts      │ │
│  └──────────────────────────┬──────────────────────────────────────────┘ │
│                             │ TokioBridge (2-4 worker threads, channels) │
├─────────────────────────────┼────────────────────────────────────────────┤
│  kh-kube                    │  kh-helm               │  kh-terminal      │
│  • Kubeconfig Sync/Watch    │  • Helm CLI Bridge     │  • portable-pty   │
│  • Multi-Cluster Auth/TLS   │  • Repo & Index Cache  │  • vt100 Grid     │
│  • Lazy Watch Multiplexer   │  • Chart Inspector     │    (5k cap)       │
│  • CRUD / Patch / Actions   │  • Release CRUD &      │  • Kubectl Mgr    │
│  • PortForward / Pod Logs   │    Rollback / Upgrade  │  • NodeShell &    │
│  • 5 Prometheus Providers   │                        │    Pod Exec       │
├─────────────────────────────┴────────────────────────┴───────────────────┤
│  kh-core                                                                 │
│  • Domain Models (43 Views, Catalog, Hotbar, Sidebar Tree, Commands)     │
│  • Exact Lens Dark & Light Themes (109 UI + 21 ANSI Tokens)              │
│  • Two-Tier Persistent JSON Stores + Bounded Ring Buffers + Extensions   │
│  • 21 Built-in YAML Templates + lens:// Router + /proc/self/statm RSS    │
└──────────────────────────────────────────────────────────────────────────┘
```

### Product Parity & Improvement Decisions (Verified from Upstream `master` v6.5.0)
1. **Built-in Node & Pod Operational Actions**: OpenLens 6.5.0 `master` kept the core Dock `POD_LOGS`, `NodeShellSession`, `podApi.evict()`, and `terminalStore.sendCommand()` engines while moving Pod/Node menu items out of core menus. Kube Horizon implements ALL core engines **and** exposes built-in UI menu/toolbar triggers for **Pods** (`Logs`, `Shell`, `Attach`, `Evict`, inline `Port Forward`, `Edit`, `Delete`), **Nodes** (`Shell`, `Cordon`/`Uncordon`, `Drain`, `Edit`, `Delete`), and **Workloads** (`Pod Logs` via workload logs tab).
2. **Upstream Bug Fixes**: Fixes verified upstream `master` defects: (a) `HotbarSwitchCommand` displays `"Remove hotbar ..."` iff `hotbars.len() > 1`; (b) `Cluster: View NetworkPolicies` invokes navigation properly; (c) unified GPUI window eliminates broken iframe IPC on `Shift+Cmd/Ctrl+P`; (d) trims trailing whitespace on Lens Light ANSI red (`#cd3734`); (e) labels disabled extension action `"Enable"` instead of `"Enabled"`.
3. **Native Extension Manager**: `/extensions` supports drag-and-drop `.tar`/`.tgz`, local directory/path, and URL installation of manifest-driven extensions (`package.json` / `kube-horizon-extension.json`), checking version compatibility (`Enabled`/`Disabled`/`Incompatible`), persisting state in `lens-extensions.json`, and activating native declarative hooks (catalog weblinks, command palette commands, status-bar items, sidebar links, custom YAML templates).

### `< 500 MB` Resident Memory (RSS) Architecture Guardrails
- **Global Allocator**: `mimalloc 3.7.3` (`#[global_allocator]` in `kh-app`) to aggressively return freed watch/JSON/log pages to OS (avoiding glibc arena bloat).
- **Release Profile**: `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `opt-level = "s"` (or `3`), **no `driver` feature** in production release binary.
- **Lazy Cluster & View Watchers**: Only active cluster maintains live watches; switching/disconnecting drops inactive watchers/caches and releases memory. Resource-type watches start lazily on view open (only lightweight core watchers — Nodes, Pods, Events, Namespaces — stay active for Overview).
- **Ingest Stripping & Compact Summaries**: Strip `metadata.managedFields` and `kubectl.kubernetes.io/last-applied-configuration` immediately on ingest; table stores hold compact `Arc<ResourceSummary>` with `SharedString`; fetch full YAML on demand only when opening Details Drawer or Edit Resource tab.
- **Strictly Virtualized Rendering**: All resource tables, Catalog, Events, ClusterIssues, and Pod Logs use virtualized `DataTable` / `VirtualList` (zero off-screen GPUI elements).
- **Hard-Bounded Buffers**:
  - Pod Logs ring buffer: max `10,000` lines / `8 MiB` per tab, FIFO eviction, batched UI flush (≤ 20 FPS).
  - Terminal scrollback: `vt100::Parser` capped at `5,000` lines per tab; PTY + parser dropped immediately on tab close.
  - Metrics time-series: fixed `VecDeque<(i64, f32)>` window (`120` points per series).
  - YAML Editor / Tree-sitter parse trees: created only for open editor tabs, dropped immediately on close; only `tree-sitter` (JSON) + `tree-sitter-yaml` enabled.
  - Tokio worker threads capped at `2..=4`.
- **Live Telemetry**: `kh-core::memory::read_process_memory()` reads `/proc/self/status` (`VmRSS`, `VmHWM`, `RssAnon`, `RssFile`) for diagnostics and automated release RSS acceptance gating.

---

## Code Layout

```text
kube-horizon/
├── Cargo.toml                      # Workspace manifest, [patch.crates-io] (Zed calloop & khronos-egl), [profile.release]  [Owner: M1]
├── .cargo/config.toml              # clang + mold fast Linux linker                                                      [Owner: M1]
├── PROJECT.md                      # Global source-of-truth (Orchestrator)
├── TEST_INFRA.md                   # E2E test architecture & feature matrix (E2E Testing Orchestrator)
├── TEST_READY.md                   # E2E completion signal & coverage summary (E2E Testing Orchestrator)
├── crates/
│   ├── kh-core/                    # Domain models, themes, persistence, catalog, hotbar, templates, extensions, memory  [Owner: M1]
│   ├── kh-kube/                    # Kubeconfig sync/watch, multi-cluster client, RBAC, watches, CRUD, logs, PF, metrics [Owner: M2]
│   ├── kh-helm/                    # Helm CLI bridge, repos, chart index/readme/values, release CRUD/upgrade/rollback    [Owner: M3]
│   ├── kh-terminal/                # PTY manager, bounded vt100 grid, kubectl manager, NodeShell & Pod exec/attach       [Owner: M3]
│   └── kh-app/                     # GPUI desktop app (`kube-horizon` binary + lib):
│       ├── src/main.rs, lib.rs, app_state.rs, tokio_bridge.rs, theme_bridge.rs                                           [Owner: M4]
│       ├── src/{shell,catalog,hotbar,welcome,preferences,extensions,command_palette,notifications,dialogs/common.rs}/    [Owner: M4]
│       ├── src/{views,drawer,dialogs/kube_dialogs.rs}/                                                                   [Owner: M5]
│       └── src/dock/                                                                                                     [Owner: M6]
└── tests/                          # Opaque-box E2E test suite (Tiers 1–4 + Tier 5 adversarial tests + RSS gate)         [Owner: E2E Track]
```

---

## Feature Inventory

Every feature discovered in Surveys 1, 2, and 3 is assigned to an explicit Milestone (zero unassigned entries):

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F01 | Workspace, Toolchain & Memory Profile | Multi-crate Cargo workspace (`kh-core`, `kh-kube`, `kh-helm`, `kh-terminal`, `kh-app`), `clang+mold`, Zed `calloop`/`khronos-egl` patches, `mimalloc`, stripped release profile, `/proc/self/status` RSS reader | M1 | Survey 1 §1.4–1.8, §4.1–4.3 |
| F02 | Lens Dark & Light Themes + System Sync | Complete 109 UI color tokens + 21 xterm ANSI colors (trimmed `#cd3734`) for Lens Dark & Lens Light, OS system theme sync, typography & geometry tokens | M1 (tokens) / M4 (GPUI theme) | Survey 3 #27, Appendix B |
| F03 | Two-Tier Persistent JSON Storage | Tier 1 Global stores (`lens-user-store`, `lens-hotbar-store`, `lens-cluster-store`, `lens-weblink-store`, `lens-extensions`, `window-state`); Tier 2 per-cluster/app local storage (`sidebar`, `drawer`, `dock`, `table_settings`, `selected_namespaces`, `item_list_layout`, `cluster_overview`, `port_forwards`, `catalog-previous-active-tab`, 5 dock data stores) with atomic debounced writes & corrupt-file fallback | M1 | Survey 3 #30 |
| F04 | Catalog Entity & Category Domain Model | `CatalogEntity`/`CatalogCategory` models, 3 built-in categories (`Web Links` with 6 pre-seeded links, `Kubernetes Clusters`, `General` with `Catalog` & `Welcome Page`), deterministic `md5(path:context)` Cluster IDs | M1 | Survey 2 #2 / Survey 3 #9–10 |
| F05 | Hotbar Domain & Multi-Hotbar Model | 12-slot fixed hotbars (`Default` initialized with Catalog/Welcome), `restack(from, to)`, 12-item overflow guard, last-hotbar deletion guard, add/remove/rename/switch operations | M1 | Survey 3 #5, EC#1, EC#5–6 |
| F06 | 21 Built-in & User YAML Templates | All 21 built-in Create-Resource YAML templates + `~/.k8slens/templates` directory loader | M1 | Survey 2 #23 / Survey 3 #22 |
| F07 | Native Extension Manager Core | `.tar`/`.tgz`/dir/URL manifest installation, compatibility checking (`Enabled`/`Disabled`/`Incompatible`), persistence, declarative hooks (weblinks, commands, status-bar, sidebar, templates) | M1 | Survey 3 #26 |
| F08 | Command Registry, `lens://` Router & Bounded Buffers | All 29 built-in commands (with upstream bug fixes), fuzzy search, `lens://app/...` deep-link route parser, `BoundedLogBuffer`, `MetricSeriesRing`, Notification stack state (`ok`/`info`/`error`), compact `ResourceSummary` & Appendix A sidebar tree model | M1 | Survey 1 §4.2 / Survey 2 #16 / Survey 3 #23–24, #28, App A |
| F09 | Kubeconfig Sync & File Watcher | Watches `~/.kube`, `<configDir>/kubeconfigs`, and user file/folder paths via `notify`; ignores `*.lock`/`*.swp`/`.DS_Store`; 2MiB dir / 32MiB file & UTF-8 guards; dedup by `md5(path:context)`; pasted YAML validation & standalone `0o600` save; context-safe Delete Cluster rewrite | M2 | Survey 2 #2–3, #8, EC#1–4, EC#6 |
| F10 | Multi-Cluster Connection, Auth, TLS & Proxy | Native `kube-rs` auth (client certs, bearer/basic, `exec` credential plugins, OIDC, custom/OS system CAs excl. DST Root CA X3, `insecure-skip-tls-verify`), global & per-cluster `httpsProxy`, `allowUntrustedCAs`, temp `0o600` proxy kubeconfig, 30s health poll, 15m metadata refresh, live connection log stream, 19-distro & cluster metadata detectors | M2 | Survey 2 #4–6 |
| F11 | RBAC Discovery & API Version Fallback | `SelfSubjectAccessReview` (`isAdmin`/`isGlobalWatchEnabled`), namespace listing with 403 fallback + `accessibleNamespaces`, `/api` & `/apis` preferred version negotiation with `fallbackApiBases`, concurrency-limited `SelfSubjectRulesReview` for sidebar `resourcesToShow` | M2 | Survey 2 #5, #25, EC#5 |
| F12 | Lazy Watch Multiplexer & Memory-Safe Reflector | Reference-counted watchers (active cluster only, lazy per view), global vs per-namespace watches, 660s watchdog, `410 Gone` auto-reload, `401`/`404` halt, strips `managedFields` & `last-applied-configuration` on ingest, on-demand full YAML fetch | M2 | Survey 1 §4.2 / Survey 2 #25, EC#16 |
| F13 | Complete K8s Resource CRUD, Patch & Operational APIs | Multi-doc YAML create/apply, RFC 6902 JSON Patch edit (`k8slens-edit-resource-version`), delete & bulk delete, Scale (`Deployment`/`StatefulSet`/`ReplicaSet`), Restart (`Deployment`/`DaemonSet`/`StatefulSet`), CronJob (`Trigger`/`Suspend`/`Resume`), ConfigMap/Secret inline save, ResourceQuota edit, IngressClass `Set as default`, Namespace create & HNC anchor-first delete, ServiceAccount Kubeconfig generator, RBAC create/binding ops, Node `Cordon`/`Uncordon`/`Drain`, Pod `Evict`, Pod Logs tail/+500/poll/download, Dynamic CRD API + JSONPath printer columns | M2 | Survey 2 #12–17, #22–23, EC#10–13, EC#15, EC#17 |
| F14 | Port-Forward Manager Engine | Pod & Service port-forward lifecycle (local port or random `0`, `http`/`https`, Start/Stop/Edit/Remove, persisted auto-restart on cluster load) | M2 | Survey 2 #14 |
| F15 | Prometheus Metrics Engine (5 Providers + 12 Resource Types) | Auto-detect & manual config for `lens`, `helm`, `helm14`, `operator`, `stacklight` via K8s Service Proxy; 5x linear retry (no retry on 4xx); query deduplication; Cluster Overview & 12 resource metric queries (+ optional `metrics-server` fallback) | M2 | Survey 2 #9–10, EC#8–9 |
| F16 | Helm Repositories, Charts & Releases Engine | `helm` CLI bridge, `helm env`, Artifact Hub public repo list + custom auth/TLS repo add/remove + auto `bitnami` bootstrap, cached `index.yaml` chart browse/search/versions/README/values, `helm ls` reactive to `helm.sh/release.v1` secrets, install/upgrade/history/rollback/uninstall + manifest resource extraction | M3 | Survey 2 #18, #24, EC#14 |
| F17 | Local/Cluster PTY Terminal, `vt100` Grid & Kubectl Manager | `portable-pty` session (`xterm-256color`, 80×30, resize, clean `KUBECONFIG` & `PATH`/`NO_PROXY`/`HTTPS_PROXY` env, login shell init, CWD fallback, 15s exit auto-close, restart/reconnect), bounded 5,000-line `vt100::Parser` grid + URL detection, version-matched `kubectl` manager (`Default`/`China` mirrors + fallback) | M3 | Survey 2 #20, EC#18–19 |
| F18 | Node Shell & Pod Exec/Attach Backend | `NodeShellSession` (`node-shell-<uuid>` privileged `nsenter` pod in `kube-system`, `nodeShellImage` + `imagePullSecret`, 2m readiness wait, auto-cleanup on close/error) + Pod `exec` / `attach` PTY/stream session | M3 | Survey 2 #21, EC#20 |
| F19 | Application Shell, Window/Splash, TopBar, Hotbar & StatusBar | GPUI `ClusterManager` root grid, persistent window bounds (`1440x900`, min `700x500`) + splash boot, `TopBar` (`40px`: menu, home, back, forward, double-click maximize, OS window controls), `Hotbar` (`75px`, 12 slots, drag-and-drop `restack`, avatars, online LED, right-click menu, `<HotbarSelector>`), `StatusBar` (`21px`, default/warning/error) | M4 | Survey 3 #1–5 |
| F20 | Welcome Screen & Catalog UI | `/welcome` landing page; `/catalog` with Browse All + 3 category tabs, virtualized table, search, column visibility, Distro/Version columns, click modality (run vs drawer), 3-dot row menu, SpeedDial `+` button, `CatalogEntityDetails` drawer, `/add-cluster` YAML page, `WeblinkAddCommand`, `DeleteClusterDialog` | M4 | Survey 3 #8, #10–12, #14, EC#7 |
| F21 | `SettingLayout`, Preferences (6 Tabs), Entity Settings (6 Tabs) & Extensions UI | Full-screen `SettingLayout` (`ESC` close, `#hash` scroll); Preferences (`App`, `Proxy`, `Kubernetes` [Kubectl/Kubeconfig Sync/Helm Repos], `Editor`, `Terminal`, `Telemetry`); Entity Settings (`General`, `Proxy`, `Terminal`, `Namespace`, `Metrics`, `Node Shell`); Extensions page (drag-drop `.tar`/`.tgz`, path/URL/name install, list, enable/disable/uninstall) | M4 | Survey 3 #7, #13, #25–26, EC#8, EC#15 |
| F22 | Command Palette, Global Shortcuts, App Menu, `lens://` & Toast Notifications | `Shift+Cmd/Ctrl+P` Command Palette (29 commands + nested sub-commands), all Appendix C keyboard shortcuts + layered `Escape` order, App Menu actions, `lens://` deep-links, top-right Toast stack (`ok`/`info`/`error`, hover pause, clickable actions) | M4 | Survey 3 #23–24, #28, App C, EC#1–3, EC#13 |
| F23 | Cluster Frame, `ClusterStatus`, Resizable Sidebar & `SiblingsInTabLayout` | `ClusterStatus` live connecting/error/reconnect screen, `MainLayout` with resizable `Sidebar` (`150..400px`, double-click reset `200px`), `SidebarCluster` dropdown menu, full Appendix A 11-category/43-view tree + dynamic CRD groups, `SiblingsInTabLayout` top tabs | M4 | Survey 3 #6, #15, App A, EC#18 |
| F24 | Shared `KubeObjectListLayout`, `NamespaceSelectFilter`, Virtualized Table & Details Drawer | Header with title/count/error icon/`NamespaceSelectFilter` (Cmd/Ctrl multi-select)/`SearchInput` (`Cmd/Ctrl+F`, 250ms debounce)/filter pills, column visibility, virtualized sortable table, multi-select + floating `-` Bulk Delete FAB, live `Age`, severity `StatusIcon`, 3-dot `KubeObjectMenu`; resizable right `Drawer` (`725px`, `300px..90vw`, copy title, `KubeObjectMeta`, cross-resource links, metrics, `KubeEventDetails`) | M5 | Survey 2 #11 / Survey 3 #16–19, EC#10–12 |
| F25 | Cluster Overview & Resource Metrics Charts UI | Cluster Overview page (Master/Worker + CPU/Mem BarChart, 3 Donut/Pie charts with over-limit warnings, `ClusterIssues` table) + Metrics chart panels for all 12 metric-enabled resource types | M5 | Survey 2 #9–10, EC#9 |
| F26 | Nodes & Workloads Views (10 Views) + Operational Actions | Nodes (progress bars, details, Shell/Cordon/Uncordon/Drain), Workloads Overview (7 status donuts + compact Events), Pods (status bricks, 31 volume types, inline Port Forward, Logs/Shell/Attach/Evict), Deployments (Scale/Restart/Revisions), DaemonSets (Restart), StatefulSets (Scale/Restart), ReplicaSets (Scale), ReplicationControllers, Jobs, CronJobs (Trigger/Suspend/Resume) | M5 | Survey 2 #12 / Survey 3 #19, EC#4, EC#14 |
| F27 | Config Views (12 Views incl. VPA) | ConfigMaps (inline YAML/text edit & save), Secrets (per-key base64 reveal/hide/edit/save + `AddSecretDialog`), ResourceQuotas (bars + `AddQuotaDialog`), LimitRanges, HPA, VPA, PDB, PriorityClasses, RuntimeClasses, Leases, Mutating & Validating Webhook Configs | M5 | Survey 2 #13, EC#10 |
| F28 | Network & Port Forwarding Views (6 Views) | Services (inline Port Forward), Endpoints, Ingresses (clickable routes + metrics), IngressClasses (`Set as default`), NetworkPolicies, Port Forwarding table/details + `PortForwardDialog` | M5 | Survey 2 #14 |
| F29 | Storage, Namespaces & Events Views (5 Views) | PVCs (Disk metrics, mounting pods), PVs, StorageClasses (default badge + PVs), Namespaces (`AddNamespaceDialog`, HNC tree view, anchor-first delete, metrics), Events (full & compact, involved object links) | M5 | Survey 2 #15, EC#11 |
| F30 | Helm Charts & Releases Views + Drawers | Helm Charts table + `HelmChartDetails` drawer (version picker, Markdown README, Install); Helm Releases table + `ReleaseDetailsDrawer` (inline Values editor/save, Notes, grouped Resource links, Upgrade, `HelmReleaseRollbackDialog`, Uninstall) | M5 | Survey 2 #18 / Survey 3 #20 |
| F31 | Access Control (6 Views incl. PSP) & Custom Resources (CRDs + Dynamic CRs) | ServiceAccounts (+ Create + `KubeConfigDialog`), ClusterRoles (+ Create), Roles (+ Create), ClusterRoleBindings (+ Create + inline subjects), RoleBindings (+ Create + inline subjects), PodSecurityPolicies; CRD Definitions + Dynamic Custom Resources with JSONPath columns & dynamic details | M5 | Survey 2 #16–17, EC#12–13 |
| F32 | Modal Dialogs Suite (All 20 Built-in Dialogs) | `ConfirmDialog`, `DeleteClusterDialog` (M4), `KubeConfigDialog`, `LogsDialog`, Scale Dialogs (Deployment/StatefulSet/ReplicaSet with high-scale warning), `CronJobTriggerDialog`, `PortForwardDialog`, `AddNamespaceDialog`, `AddResourceQuotaDialog`, `AddSecretDialog`, `CreateServiceAccountDialog`, `AddRoleDialog`, `AddClusterRoleDialog`, `RoleBindingDialog`, `ClusterRoleBindingDialog`, `HelmReleaseRollbackDialog`, `AddCustomHelmRepoDialog`, `DrainNodeConfirmDialog`/`UpdateNoticeDialog` | M4 & M5 | Survey 3 #29, EC#13–14 |
| F33 | Bottom Dock Container & All 6 Dock Tab Kinds | Resizable Dock (`100px..max`, auto-collapse below `100px`), fullsize toggle, `+` menu, multi-tab bar + context menu + shortcuts (`Shift+Esc`, `Ctrl/Cmd+W`, `Ctrl+.`, `Ctrl+,`); (1) `Terminal` GPUI canvas (`vt100`, ANSI colors, copy-on-select, URL links, `Ctrl+C`/`Ctrl+W`/`Cmd+K`, Restart, Node Shell & Pod Exec/Attach wiring); (2) `Pod Logs` virtualized ANSI viewer (selectors, search `active/total`, +500 scroll-up, timestamps, previous, download Visible/All); (3) `Create Resource` (21+ user templates, Tree-sitter YAML editor, multi-doc apply); (4) `Edit Resource` (live YAML, RFC6902 patch); (5) `Install Chart` (values YAML + completion + `Show Notes`); (6) `Upgrade Chart` (version select + values YAML) | M6 | Survey 2 #19–24 / Survey 3 #21–22, EC#16–17 |
| F34 | Full Opaque-Box E2E Suite (Tiers 1–4), `< 500 MB` Release RSS Gate & Tier 5 Adversarial Hardening | Requirement-driven E2E test infrastructure (`TEST_INFRA.md`, Tiers 1–4 covering all 34 features, live X11/Lavapipe driver + screenshot smoke, clean `--release` high-load `VmRSS < 500 MB` & `VmHWM < 500 MB` leak gate, optional `k3d` smoke) + Tier 5 white-box adversarial hardening | E2E Track & M7 | ORIGINAL_REQUEST.md, Survey 1 §4.4 |

*Feature Inventory Cross-Check Result*: **34 / 34 features assigned** (0 unassigned).

---

## Milestones

| # | Name | Scope | Dependencies | Status | Sub-orch Conv ID |
|---|------|-------|--------------|--------|------------------|
| E2E | E2E Testing Track | Opaque-box requirement-driven E2E infra (`TEST_INFRA.md`), Mock K8s/Prometheus/Helm harnesses, `450` verified tests across Tiers 1–4 (`204` T1 + `204` T2 + `24` T3 + `18` T4, `34/34` features), live X11/Lavapipe + `< 500 MB` release RSS gate (`S17`), `TEST_READY.md` published (`--self-test --strict-coverage` PASS) | none | DONE | ab62f9bdd6de9c29a11c503e958541b1 |
| M1 | Workspace & Core Domain (`kh-core`) | Cargo workspace setup + `.cargo/config.toml` + crate stubs; full `kh-core` (F01–F08): Lens Dark/Light themes (110 UI + 21 ANSI), 2-tier JSON persistence, Catalog/Hotbar models, 21 YAML templates, Extensions core, Command Palette registry, `lens://` router, bounded buffers, RSS reader (`103/103` tests, `0` warnings) | none | DONE | 609c0b295e5625ee4ff22e402f0b2ca8 |
| M2 | Kubernetes Backend Engine (`kh-kube`) | Full `kh-kube` (F09–F15): Kubeconfig sync/watch/add/delete, multi-cluster auth/TLS/proxy, RBAC & API version fallback, lazy memory-safe watch multiplexer, all K8s CRUD/patch/scale/restart/cordon/drain/evict/logs/CRD APIs, Port-Forward manager, 5 Prometheus providers + mock-K8s integration tests | M1 | IN_PROGRESS | b0aefd46068ca0045498af465f95a67b |
| M3 | Helm & Terminal Engines (`kh-helm` + `kh-terminal`) | Full `kh-helm` & `kh-terminal` (F16–F18): Helm CLI bridge/repos/charts/releases/upgrade/rollback, PTY manager, bounded 5k-line `vt100` grid, `kubectl` version manager, `NodeShellSession` & Pod exec/attach + integration tests | M1 | IN_PROGRESS | 44cfb36de477ecd713e36875d032f5f0 |
| M4 | GPUI App Shell, Catalog, Hotbar, Settings & Palette (`kh-app` Shell) | `kh-app` core shell (F19–F23): `mimalloc`, `TokioBridge`, GPUI theme bridge, TopBar, Hotbar (12 slots + switcher + DnD), StatusBar, Welcome, Catalog + Add Cluster + Delete Cluster, `SettingLayout`, Preferences (6 tabs), Entity Settings (6 tabs), Extensions UI, Command Palette (29 cmds), Shortcuts, `lens://`, Notifications, ClusterFrame + Resizable Sidebar + `SiblingsInTabLayout` | M1, M2, M3 | PLANNED | TBD |
| M5 | GPUI Cluster Views, Overview, Drawers & Dialogs (`kh-app` Views) | `kh-app` views & dialogs (F24–F32): Shared `KubeObjectListLayout`, `NamespaceSelectFilter`, virtualized sortable tables, Bulk Delete, Details `Drawer` + cross-links, Cluster Overview & 12 Metrics charts, all 43 K8s/Helm/CRD resource views, all 20 Modal Dialogs | M4 | PLANNED | TBD |
| M6 | GPUI Bottom Dock & Full Wiring (`kh-app` Dock) | `kh-app` Dock (F33): Resizable multi-tab Dock container + shortcuts + all 6 tabs (Terminal GPUI canvas, Pod Logs virtualized viewer, Create Resource, Edit Resource, Install Chart, Upgrade Chart) + end-to-end trigger wiring from M5 + memory reclamation checks | M5 | PLANNED | TBD |
| M7 | Final Milestone — E2E Tiers 1–4, `< 500 MB` RSS Gate & Tier 5 Hardening | Phase 1: Wait for `TEST_READY.md`, run Tiers 1 → 2 → 3 → 4 sequentially until 100% pass (including clean `--release` `VmRSS < 500 MB` & `VmHWM < 500 MB` stress gate). Phase 2: Tier 5 Challenger-led adversarial hardening until zero gaps remain. | M6, E2E (`TEST_READY.md`) | PLANNED | TBD |

---

## Interface Contracts

### 1. External CLI, Environment & Binary Entry-Point Contract (Implementation ↔ E2E Testing Track)
- **Workspace binary crate**: `crates/kh-app` produces binary `kube-horizon` (`cargo build --release -p kh-app` → `target/release/kube-horizon`; GUI automation build `cargo build -p kh-app --features driver` → `target/debug/kube-horizon`).
- **CLI Flags & Environment Variables**:
  - `--config-dir <PATH>` (env: `KUBE_HORIZON_CONFIG_DIR`): Root directory for all persistent JSON stores, `lens-local-storage/`, `kubeconfigs/`, and installed extensions (default: XDG config dir `~/.config/kube-horizon`). Enables 100% isolated E2E test runs.
  - `--kubeconfig <PATH>` (env: `KUBECONFIG`): Additional kubeconfig file or directory to sync on startup.
  - `--disable-default-kube-sync` (env: `KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC=1`): Disables auto-watching `~/.kube` during isolated tests.
  - `--open-url <lens://app/...>`: Dispatches a deep-link route immediately on launch.
  - `--smoke-headless-check`: Optional fast non-GUI health/config/version validation flag if helpful; normal launch opens full GPUI window.
  - `--version` / `--help`: Prints version (`kube-horizon 0.1.0 (OpenLens 6.5.0 parity)`) / usage and exits `0`.
- **GUI Automation Driver Contract** (when compiled with `--features driver`):
  - Honors `GPUI_KIT_DRIVER=stdin` (and `GPUI_KIT_DRIVER_SIZE=1280x800`) on `DISPLAY=:99` with `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json`.
  - Key interactive elements expose predictable semantic accessibility labels/roles so `GPUI_KIT_DRIVER=stdin` (`find`, `click`, `type`, `key`, `quit`) can drive every core journey:
    - TopBar: `Home`, `Back`, `Forward`, `Application Menu`
    - Hotbar: `Hotbar Slot 1`..`Hotbar Slot 12`, `Previous Hotbar`, `Next Hotbar`, `Hotbar Switcher`
    - Welcome: `Browse Clusters in Catalog`
    - Catalog: `Browse`, `Web Links`, `Clusters`, `General`, `Add`, `Search Catalog`
    - Sidebar: exact Appendix A display labels (`Cluster`, `Nodes`, `Workloads`, `Overview`, `Pods`, `Deployments`, `Daemon Sets`, `Stateful Sets`, `Replica Sets`, `Replication Controllers`, `Jobs`, `Cron Jobs`, `Config`, `Config Maps`, `Secrets`, `Resource Quotas`, `Limit Ranges`, `Horizontal Pod Autoscalers`, `Vertical Pod Autoscalers`, `Pod Disruption Budgets`, `Priority Classes`, `Runtime Classes`, `Leases`, `Mutating Webhook Configs`, `Validating Webhook Configs`, `Network`, `Services`, `Endpoints`, `Ingresses`, `Ingress Classes`, `Network Policies`, `Port Forwarding`, `Storage`, `Persistent Volume Claims`, `Persistent Volumes`, `Storage Classes`, `Namespaces`, `Events`, `Helm`, `Charts`, `Releases`, `Access Control`, `Service Accounts`, `Cluster Roles`, `Roles`, `Cluster Role Bindings`, `Role Bindings`, `Pod Security Policies`, `Custom Resources`, `Definitions`)
    - Common Controls: `Search`, `Namespace Filter`, `Close Drawer`, `Copy Title`, `Open Dock`, `Close Dock`, `New Dock Tab`, `Command Palette`, `Preferences`, `Extensions`
- **Production `< 500 MB` RSS Acceptance Contract**:
  - Must be measured on clean **`cargo build --release -p kh-app`** (WITHOUT `driver` or `test-support` features!).
  - Launched on `DISPLAY=:99` with `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json`, connected to a high-load Kubernetes API (≥ 5,000 objects across Pods/Deployments/ConfigMaps/Events + active log stream + active terminal + open YAML editor + view/cluster switching).
  - Read `/proc/<pid>/status`: **`VmRSS < 512000` kB (`500 MiB`) AND `VmHWM < 512000` kB (`500 MiB`)** across 30–60s sustained operation, with non-growing RSS after closing tabs and disconnecting clusters.
- **E2E Suite Runner Contract** (`tests/e2e/run_e2e.sh`):
  - Executable runner supporting `--tier 1`, `--tier 2`, `--tier 3`, `--tier 4`, and `--tier all` (default), exiting `0` iff all selected tests pass.

### 2. Internal Rust Crate Interface Contracts

#### `kh-core` ↔ All Crates
- **Identity & Models**:
  - `ClusterId(String)` — deterministic `md5("${canonical_path}:${context_name}")`
  - `CatalogEntity`, `CatalogCategory`, `CatalogEntityKind` (`KubernetesCluster`, `WebLink`, `General`)
  - `ClusterModel`, `ClusterPreferences`, `ClusterMetadata`, `ClusterState`, `ClusterDistribution` (19 variants + `Custom`/`Unknown`)
  - `Hotbar`, `HotbarItem`, `HotbarStore` (`HOTBAR_SLOTS = 12`, `restack`, `add_item`, `remove_item`, `add_hotbar`, `remove_hotbar`, `rename_hotbar`)
  - `UserPreferences` (all 19 Lens preferences + `hidden_table_columns: HashMap<String, Vec<String>>` + `update_channel`)
  - `LensTheme` (`LensThemeId::Dark | Light | System`, `UiPalette` [109 fields], `AnsiPalette` [21 fields])
  - `ResourceKind` (enum of all 43 built-in views + `Custom { group, version, plural, kind, namespaced }`)
  - `ResourceSummary` (compact memory-safe representation: `uid`, `kind`, `api_version`, `name`, `namespace`, `created_at`, `labels`, `annotations_count`, `status`, `status_severity`, `owner_refs`, `columns: SmallVec`/typed extra struct — **never** holds `managedFields`!)
  - `SidebarNode` & `build_sidebar_tree(allowed_resources, crds) -> Vec<SidebarNode>`
  - `BoundedLogBuffer` (`max_lines: usize`, `max_bytes: usize`, FIFO `VecDeque<LogLine>`, case-insensitive search returning match offsets)
  - `MetricSeriesRing` (`capacity: usize`, `VecDeque<(i64, f32)>`)
  - `PersistenceManager` (config_dir-scoped Tier 1 & Tier 2 JSON load/save with atomic rename & fallback)
  - `ExtensionManager` (install `.tar`/`.tgz`/dir/URL, list, enable/disable, uninstall, collect active hooks)
  - `CommandRegistry` (all 29 commands + dynamic filtering by active entity & fuzzy search)
  - `DeepLinkRoute::parse("lens://app/...")`
  - `memory::ProcessMemoryStats::read_self()` (`/proc/self/status` parser)

#### `kh-core` ↔ `kh-kube`
- `KubeconfigSyncService`: watches `~/.kube`, `<config_dir>/kubeconfigs`, and `sync_entries`; emits `SyncEvent::Upsert(ClusterSpec) | Remove(ClusterId)`. Validates pasted YAML (`validate_kubeconfig_yaml`), writes standalone `0o600` file (`add_cluster_from_yaml`), deletes context safely (`delete_cluster_context`).
- `ClusterManager`: `connect(ClusterId) -> Receiver<ConnectionUpdate>`, `disconnect(ClusterId)`, `state(ClusterId) -> ClusterState`, `temp_kubeconfig_path(ClusterId) -> PathBuf`.
- `ClusterClient` (per connected cluster):
  - `watch_resource(kind, namespaces) -> WatchHandle` (reference-counted, strips `managedFields`, streams batched `StoreDelta<Arc<ResourceSummary>>`)
  - `get_raw_yaml(kind, namespace, name) -> Result<String>` (on-demand full YAML fetch, honors `k8slens-edit-resource-version`)
  - `apply_yaml_documents(yaml) -> Result<Vec<AppliedObject>>`
  - `patch_json_rfc6902(kind, namespace, name, original_json, modified_json) -> Result<Value>`
  - `delete_resource(kind, namespace, name) -> Result<()>` / `delete_namespace_hnc_aware(name)`
  - `scale_workload(kind, namespace, name, replicas)` / `restart_workload(kind, namespace, name)` / `trigger_cronjob(ns, name, job_name)` / `set_cronjob_suspend(ns, name, suspend)`
  - `cordon_node(name, unschedulable)` / `drain_node(name, options)` / `evict_pod(ns, name)`
  - `set_default_ingress_class(name)` / `generate_service_account_kubeconfig(ns, name)`
  - `fetch_pod_logs(PodLogQuery) -> Result<Vec<LogLine>>`
  - `list_crds() -> Result<Vec<CrdDefinition>>` / `eval_printer_column_jsonpath(obj, path) -> String`
- `PortForwardManager`: `start(PortForwardSpec) -> Result<ActivePortForward>`, `stop(id)`, `edit(id, spec)`, `remove(id)`, `list()`.
- `MetricsClient`: `detect_provider(client) -> Option<PrometheusTarget>`, `query_cluster_overview(role, range)`, `query_resource_metrics(resource_type, target, range)`.

#### `kh-core` ↔ `kh-helm`
- `HelmService`:
  - `list_repos()`, `fetch_public_repos()`, `add_repo(HelmRepoSpec)`, `remove_repo(name)`, `update_repos()`
  - `list_charts(filter)` (mtime-cached `index.yaml`), `chart_versions(repo, name)`, `chart_readme(repo, name, ver)`, `chart_values(repo, name, ver)`
  - `list_releases(kubeconfig, namespaces)`, `release_details(kubeconfig, ns, name, user_supplied_only)`, `release_history(kubeconfig, ns, name)`
  - `install_chart(kubeconfig, InstallChartReq) -> Result<HelmInstallResult>`
  - `upgrade_release(kubeconfig, UpgradeReleaseReq) -> Result<String>`
  - `rollback_release(kubeconfig, ns, name, revision) -> Result<String>`
  - `uninstall_release(kubeconfig, ns, name) -> Result<String>`

#### `kh-core` ↔ `kh-terminal`
- `TerminalSession`: `spawn_local(TerminalSpawnConfig)`, `spawn_pod_exec(PodExecConfig)`, `spawn_node_shell(NodeShellConfig)` -> async stream of `TerminalEvent::Output | Exited(code) | Error(msg)` + methods `write_input(&[u8])`, `resize(cols, rows)`, `clear_scrollback()`, `snapshot() -> TerminalGridSnapshot` (bounded `vt100` rows/cells/colors/cursor/URLs), `close()`.
- `KubectlManager`: `resolve_kubectl_path(cluster_version, prefs) -> PathBuf` (with mirror download + fallback).

#### `kh-app` Internal Boundaries (M4 ↔ M5 ↔ M6)
- `AppState` (M4): owns `PersistenceManager`, `ClusterManager`, `HelmService`, `ExtensionManager`, `CommandRegistry`, `NotificationStore`, active `Route`, `HotbarState`, `ClusterFrameState` (`SidebarState`, `DrawerState`, `DockState`), and `TokioBridge`.
- M4 defines clean view-router hooks `render_cluster_route(route, cx)` (implemented by M5) and `render_cluster_dock(cluster_id, cx)` (implemented by M6), plus `DockAction` dispatch (`OpenTerminal`, `OpenPodLogs`, `OpenPodShell`, `OpenPodAttach`, `OpenNodeShell`, `OpenCreateResource`, `OpenEditResource`, `OpenInstallChart`, `OpenUpgradeChart`) so M5 and M6 integrate cleanly without modifying M4 shell internals.
