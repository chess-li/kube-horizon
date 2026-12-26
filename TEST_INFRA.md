# Kube Horizon — Opaque-Box E2E Test Infrastructure (`TEST_INFRA.md`)

- **Target Application**: Kube Horizon (GPUI + Rust re-engineering of OpenLens `v6.5.0`, upstream `lensapp/lens@f1a960fd785b62a118acd8b1525d879f39917e21`)
- **Primary Performance Requirement**: Production clean `--release` resident memory strictly **`< 500 MB`** (`VmRSS < 512,000 kB` **AND** `VmHWM < 512,000 kB`) under active high-load multi-cluster operation (`ORIGINAL_REQUEST.md`, `PROJECT.md`).
- **Specifications Governed**: `ORIGINAL_REQUEST.md`, `PROJECT.md`, and `.agents/teamwork/sub_orch_e2e_track/SCOPE.md`.

---

## 1. Test Philosophy & Integrity Guardrails

1. **Strictly Opaque-Box & Requirement-Driven**: Every test in Tiers 1–4 validates **Kube Horizon** solely through its documented external contracts (`PROJECT.md § Interface Contracts 1`) — CLI flags/env vars, `GPUI_KIT_DRIVER=stdin` semantic UI interactions, X11 rendered pixels (`DISPLAY=:99` via `Xlib + PIL`), isolated `--config-dir` Tier 1/Tier 2 JSON files, HTTP/HTTPS/WebSocket requests observed by local mock Kubernetes/Prometheus/Helm servers, and authentic Linux `/proc/<pid>/status` + `smaps_rollup` memory telemetry. Tests NEVER inspect internal Rust modules or private crate state.
2. **Progressive Testability (4-Tier Architecture)**:
   - **Tier 1 (Feature Coverage — Happy Path)**: Validates core positive requirements for every feature `F01`–`F34` (`>= 5` tests/feature).
   - **Tier 2 (Boundary & Corner Cases)**: Validates malformed inputs, HTTP 4xx/5xx/410/422/429 errors, RBAC restrictions, empty/corrupt stores, limits, and upstream OpenLens bug fixes for every feature `F01`–`F34` (`>= 5` tests/feature).
   - **Tier 3 (Cross-Feature Pairwise Interactions)**: Validates multi-feature integration flows across shell, K8s backend, views, drawers, dock tabs, Helm, CRDs, and Prometheus (`>= 24` pairwise tests).
   - **Tier 4 (Real-World End-User Scenarios)**: Validates full user workflows end-to-end (`18` scenarios), culminating in **Scenario 17** (mandatory clean `--release` `< 500 MB` RSS stress & leak gate) and **Scenario 18** (optional live `k3d` real-cluster smoke test).
3. **Anti-Tautology & Fail-Loud Policy**:
   - **Zero Stubs or Fake Passes**: Every Tier 1–4 test executes the real compiled `kube-horizon` binary (`resolve_driver_binary()` / `resolve_release_binary()`).
   - **Fail-Loud on Missing Binary or Empty Tier**: Missing binaries raise `AssertionError` immediately (never auto-skip or pass). `run_e2e.sh --tier <t>` exits non-zero if a tier directory is missing or matches `0` tests. Only **Scenario 18** (`k3d` live smoke) may skip cleanly when `k3d`/Docker cannot launch a live cluster (or `KUBE_HORIZON_SKIP_K3D=1`).
   - **Self-Test Separation**: `tests/e2e/harness/self_test.py` validates the harness itself before the Rust binary exists (using an internal temporary echo double and short-lived Python child ONLY inside `self_test.py`), verifies negative fail-loud behavior against non-existent binary paths, and audits exact `F01`–`F34` coverage thresholds under `--strict-coverage`.
4. **Clean `--release` Memory Measurement Separation**: The `< 500 MB` RSS acceptance gate (`rss_gate.py`) statically verifies via ELF header inspection that the tested binary is a clean production `cargo build --release -p kh-app` executable outside `/debug/` containing **zero** `gpui-kit` driver markers (`gpui-kit-driver`, `gpui-kit driver:`, `GPUI_KIT_DRIVER_SIZE`), and strips all `GPUI_KIT_DRIVER*` variables before launch.
5. **Zero Uninstalled Python Dependencies**: The entire harness and E2E suite uses strictly Python 3.12 stdlib (`unittest`, `http.server`, `ssl`, `tarfile`, `socket`, `subprocess`, `select`, etc.) + verified system packages (`Xlib` `python-xlib 0.33`, `PIL` `pillow 13.0.0`, `openssl 3.0.13`). It has **zero** dependency on `PyYAML`, `pytest`, or `websockets`.

---

## 2. Complete Feature Inventory (`F01`–`F34`) & Tier 1–4 Mapping

All **34 / 34** features from `PROJECT.md` are mapped across Tiers 1–4 with explicit sub-milestone ownership (`0` unassigned):

| ID | Feature Summary | Impl Milestone | Tier 1 Module (`>= 5` Happy-Path) | Tier 2 Module (`>= 5` Edge/Boundary) | Tier 1–2 Owner | Tier 3 Modules (`E2E-3`) | Tier 4 Scenarios (`E2E-3`) |
|---|---|---|---|---|---|---|---|
| **F01** | CLI Entrypoint (`--version`, `--help`, `--config-dir`, `--kubeconfig`, `--disable-default-kube-sync`, `--open-url`, `--smoke-headless-check`), Release Profile & RSS Telemetry | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube` | S1, S17 |
| **F02** | Lens Dark (`#1e2124`) & Light (`#f1f1f1`) Themes (109 UI + 21 ANSI Tokens, Trimmed `#cd3734`) & OS System Sync | M1 / M4 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube` | S4 |
| **F03** | Two-Tier Persistent JSON Storage (6 Tier 1 Global Stores + Tier 2 `lens-local-storage/<scope>.json` 14 Keys, Atomic Writes, Corrupt Fallback) | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube`, `views_drawer_dock` | S2, S4, S6 |
| **F04** | Catalog Entity & Category Domain Model (3 Categories: Web Links [6 Pre-Seeded], Clusters, General [Catalog, Welcome]; `md5(path:context)` IDs) | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube` | S1, S5 |
| **F05** | Hotbar Domain & Multi-Hotbar Model (12 Fixed Slots, `restack`, 12-Item Overflow & Last-Hotbar Guards) | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube` | S2, S6 |
| **F06** | 21 Built-In Create-Resource YAML Templates & `~/.k8slens/templates` User Template Loader | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `views_drawer_dock` | S5, S8 |
| **F07** | Native Extension Manager Core (`.tar`/`.tgz`/Dir/URL Install, Semver Compat `^6.5.0`, `Enabled`/`Disabled`/`Incompatible`, 5 Declarative Hooks) | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube` | S5 |
| **F08** | Command Registry (29 Built-In Commands w/ Upstream Bug Fixes), `lens://` Deep-Link Router, Bounded Buffers & Toast Stack | M1 | `tier1/test_core_platform.py` | `tier2/test_core_platform_edges.py` | E2E-2A | `shell_kube`, `views_drawer_dock` | S5, S16 |
| **F09** | Kubeconfig Sync & File Watcher (Ignore Globs `*.lock`/`*.swp`/`.DS_Store`, 2 MiB / 32 MiB / UTF-8 Guards, Dedup, `0o600` Paste, Context-Safe Delete) | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `shell_kube` | S1, S2, S6 |
| **F10** | Multi-Cluster Connection, Auth (Cert/Bearer/Basic/Exec/OIDC), TLS/CA, Proxy, Health Poll & 19-Distro Metadata Detectors | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `shell_kube` | S1, S3, S15, S18 |
| **F11** | RBAC Discovery (`SelfSubjectAccessReview`, `SelfSubjectRulesReview`), Namespace 403 Fallback & API Version Fallback | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `shell_kube`, `helm_crd_metrics` | S3, S13 |
| **F12** | Lazy Watch Multiplexer, `410`/`401`/`404` Watch Handling, Ingest `managedFields` Stripping & On-Demand Full YAML Fetch | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `views_drawer_dock`, `helm_crd_metrics` | S7, S16, S17 |
| **F13** | Complete K8s CRUD, Atomic RFC 6902 Patch, Scale/Restart/CronJob/ConfigMap/Secret/Quota/IngressClass/HNC/SA/Node/Pod/Logs/CRD APIs | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `views_drawer_dock`, `helm_crd_metrics` | S7–S11, S13, S15, S18 |
| **F14** | Port-Forward Manager Engine (Pod & Service, Explicit/Random `0` Port, `http`/`https`, Start/Stop/Edit/Remove, Auto-Restart) | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `views_drawer_dock` | S10 |
| **F15** | Prometheus Metrics Engine (5 Providers: `lens`, `helm`, `helm14`, `operator`, `stacklight`; Service Proxy; 5x Retry; 12 Resource Types) | M2 | `tier1/test_kube_backend.py` | `tier2/test_kube_backend_edges.py` | E2E-2A | `helm_crd_metrics` | S14 |
| **F16** | Helm Repositories, Charts & Releases Engine (`helm` CLI Bridge, Custom Auth/TLS Repos, Cached `index.yaml`, `helm.sh/release.v1` Reactivity) | M3 | `tier1/test_helm_terminal.py` | `tier2/test_helm_terminal_edges.py` | E2E-2A | `helm_crd_metrics` | S12, S18 |
| **F17** | Local/Cluster PTY Terminal, Bounded 5,000-Line `vt100` Grid & Kubectl Version Manager (`Default`/`China` Mirrors) | M3 | `tier1/test_helm_terminal.py` | `tier2/test_helm_terminal_edges.py` | E2E-2A | `helm_crd_metrics` | S15, S17, S18 |
| **F18** | Node Shell (`node-shell-<uuid>` Privileged `nsenter` Pod Lifecycle & Auto-Cleanup) & Pod Exec/Attach Backend | M3 | `tier1/test_helm_terminal.py` | `tier2/test_helm_terminal_edges.py` | E2E-2A | `helm_crd_metrics` | S15 |
| **F19** | Application Shell, Window Bounds/Splash, TopBar (`40px`), Hotbar (`75px`, 12 Slots, DnD, Switcher) & StatusBar (`21px`) | M4 | `tier1/test_shell_catalog_settings.py` | `tier2/test_shell_catalog_settings_edges.py` | E2E-2B | `shell_kube` | S1, S2, S4, S5 |
| **F20** | Welcome Screen & Catalog UI (Browse + 3 Category Tabs, Virtualized Table, Search, Click Modality, SpeedDial `+`, `/add-cluster`, `DeleteClusterDialog`) | M4 | `tier1/test_shell_catalog_settings.py` | `tier2/test_shell_catalog_settings_edges.py` | E2E-2B | `shell_kube` | S1, S6 |
| **F21** | `SettingLayout`, Preferences (6 Tabs), Entity Settings (6 Tabs) & Extensions UI (`ESC` Close, `#hash` Deep Scroll, Validation) | M4 | `tier1/test_shell_catalog_settings.py` | `tier2/test_shell_catalog_settings_edges.py` | E2E-2B | `shell_kube`, `views_drawer_dock`, `helm_crd_metrics` | S3, S4, S5, S12, S14, S15 |
| **F22** | Command Palette (`Shift+Ctrl+P`), Global Shortcuts, Layered `Escape` Priority, App Menu, `lens://` & Toast Notifications | M4 | `tier1/test_shell_catalog_settings.py` | `tier2/test_shell_catalog_settings_edges.py` | E2E-2B | `shell_kube`, `views_drawer_dock` | S16 |
| **F23** | Cluster Frame, `ClusterStatus` Live Logs/Reconnect, Resizable Sidebar (`150–400px`, Double-Click `200px`), `SidebarCluster` & `SiblingsInTabLayout` | M4 | `tier1/test_shell_catalog_settings.py` | `tier2/test_shell_catalog_settings_edges.py` | E2E-2B | `shell_kube`, `helm_crd_metrics` | S1, S3, S13, S16 |
| **F24** | Shared `KubeObjectListLayout`, `NamespaceSelectFilter` (`Ctrl+Click`), Virtualized Table, Bulk Delete FAB & Right Details Drawer (`300px..90vw`) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `views_drawer_dock`, `helm_crd_metrics` | S7, S8, S16 |
| **F25** | Cluster Overview (Master/Worker + CPU/Mem BarChart, 3 Donut/Pie Charts, Over-Limit Warning, `ClusterIssues`) & 12 Metrics Charts UI | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `views_drawer_dock`, `helm_crd_metrics` | S7, S14 |
| **F26** | Nodes & Workloads Views (10 Views: Nodes, Workloads Overview, Pods, Deployments, DaemonSets, StatefulSets, ReplicaSets, RC, Jobs, CronJobs) + Actions | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `views_drawer_dock`, `helm_crd_metrics` | S7, S8, S15 |
| **F27** | Config Views (12 Views incl. VPA, ConfigMap Inline Edit, Secret Per-Key Base64 Reveal/Hide & Save, Quota Bars, Webhooks) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `views_drawer_dock` | S9 |
| **F28** | Network & Port Forwarding Views (6 Views: Services w/ Inline PF, Endpoints, Ingresses, IngressClasses Default, NetworkPolicies, Port Forwarding) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `views_drawer_dock` | S10 |
| **F29** | Storage, Namespaces & Events Views (5 Views: PVCs, PVs, StorageClasses, Namespaces incl. HNC Tree & Anchor Delete, Events Full & Compact) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `helm_crd_metrics` | S11 |
| **F30** | Helm Charts & Releases Views + Drawers (`HelmChartDetails` Markdown README/Versions, `ReleaseDetailsDrawer` Values/Notes/Linked Resources) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `helm_crd_metrics` | S12 |
| **F31** | Access Control (6 Views incl. PSP & SA `KubeConfigDialog`) & Custom Resources (CRD Definitions + Dynamic CRs w/ JSONPath Printer Columns) | M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `helm_crd_metrics` | S11, S13 |
| **F32** | Modal Dialogs Suite (All 20 Built-In Dialogs: Confirm, DeleteCluster, KubeConfig, Logs, 3 Scale, CronJobTrigger, PortForward, Config/RBAC/Helm/Drain) | M4 & M5 | `tier1/test_cluster_views_dialogs.py` | `tier2/test_cluster_views_dialogs_edges.py` | E2E-2B | `shell_kube`, `views_drawer_dock`, `helm_crd_metrics` | S6, S8–S12, S15 |
| **F33** | Bottom Dock Container (`100px..max`, Auto-Collapse, Shortcuts) & All 6 Dock Tab Kinds (Terminal, Pod Logs, Create, Edit, Install Chart, Upgrade Chart) | M6 | `tier1/test_dock_and_e2e_contract.py` | `tier2/test_dock_and_e2e_contract_edges.py` | E2E-2B | `views_drawer_dock`, `helm_crd_metrics` | S7, S8, S12, S15, S16, S17 |
| **F34** | E2E Suite Contract (`GPUI_KIT_DRIVER=stdin`, X11 Render Check, Clean `--release` `< 500 MB` RSS Gate, Optional `k3d` Smoke) | E2E & M7 | `tier1/test_dock_and_e2e_contract.py` | `tier2/test_dock_and_e2e_contract_edges.py` | E2E-1 + E2E-2B | `shell_kube` | S17, S18 |

---

## 3. Test Architecture & Harness Modules

```text
tests/e2e/
├── __init__.py
├── run_e2e.sh                             # Executable CLI runner (--tier, --self-test, --strict-coverage, --list, -k)
├── harness/
│   ├── __init__.py                        # Re-exports all public harness APIs for E2E-2A / E2E-2B / E2E-3
│   ├── mock_k8s.py                        # MockK8sServer + 43 built-in kinds + Watch + 4 Patches + 5 Prometheus providers
│   ├── fixtures.py                        # IsolatedTestEnv, dump_yaml, kubeconfigs, Tier 1/2 stores, MockHelmRepoServer, extensions
│   ├── driver.py                          # @e2e_test, registry, KubeHorizonDriver (gpui-kit 1.1.0), X11 Xlib+PIL capture
│   ├── rss_gate.py                        # Clean --release ELF verifier, /proc status/smaps sampler, OLS leak slope gate
│   └── self_test.py                       # Live harness self-test, --list, --run-tier, and --strict-coverage auditor
├── tier1/                                 # Feature Coverage (>= 5/feature => >= 170 tests) [E2E-2A & E2E-2B]
├── tier2/                                 # Boundary & Corner Cases (>= 5/feature => >= 170 tests) [E2E-2A & E2E-2B]
├── tier3/                                 # Cross-Feature Pairwise Interactions (>= 24 tests) [E2E-3]
└── tier4/                                 # Real-World Workflows (18 scenarios incl. <500MB RSS gate & k3d) [E2E-3]
```

### 3.1 Mock Kubernetes API & Prometheus Proxy (`tests/e2e/harness/mock_k8s.py`)
- **2-Cert TLS Chain via OpenSSL 3.x CLI**: `generate_tls_ca_and_leaf()` creates a Root CA (`CA:TRUE`, `keyCertSign,cRLSign`) and a CA-signed leaf cert (`CA:FALSE`, `serverAuth`, `SAN=IP:127.0.0.1,DNS:localhost[,extra_san_hosts...]`) in an ephemeral temp directory cleaned up on `stop()`. Worker-thread TLS wrapping prevents misbehaving TLS probes from blocking the accept loop.
- **All 43 Built-In K8s Resource Kinds**: 38 K8s sidebar kinds + `ComponentStatus`, `PodMetrics`, `SelfSubjectRulesReview`, `SelfSubjectAccessReview`, `Cluster` (plus bonus `NodeMetrics`, HNC `SubnamespaceAnchor`, and dynamic `Widget` CRD with `priority: 0` & `1` `additionalPrinterColumns`).
- **All 19 Distribution Signals**: `/version` dynamically parses `major`/`minor`/`gitVersion` across all 19 distributions (`rke`, `rancher-desktop`, `k3s`, `gke`, `eks`, `iks`, `aks`, `digitalocean`, `k0s`, `vmware`, `mirantis`, `alibaba`, `huawei`, `tencent`, `minikube`, `microk8s`, `kind`, `docker-desktop`, `openshift`, plus `custom`/`unknown`). `distribution_hints` supports `openshift=True` (`/apis/project.openshift.io` in `/` and `/apis`), `node_labels`, `provider_id`, and `extra_san_hosts`.
- **Discovery & RBAC**: Full `/`, `/version`, `/api`, `/api/v1`, `/apis`, `/apis/{group}`, `/apis/{group}/{version}`, `set_fallback_api_version()` (e.g., `networking.k8s.io/v1` → `extensions/v1beta1`), `SelfSubjectAccessReview`, `SelfSubjectRulesReview`, and `forbid_list_namespaces=True` (`403 Forbidden`).
- **Watch NDJSON Streaming**: Handles `?watch=true` and `?watch=1`, `resourceVersion`, `timeoutSeconds`, `allowWatchBookmarks`, `labelSelector` & `fieldSelector`, `emit_watch_event` (accepting tuple, `"plural"`, or `"group/version/plural"`), `set_watch_error` (`410` in-stream ERROR or HTTP 410, `401`, `404`, `500`), and instant unblock via `_stop_event` on `stop()`.
- **CRUD & All 4 Patch Strategies**: Genuine atomic **RFC 6902 JSON Patch** (`add`/`remove`/`replace`/`move`/`copy`/`test`, RFC 6901 `~1`-before-`~0` unescaping, `-` append, strict JSON equality, HTTP `422` atomic rollback), **RFC 7396 Merge Patch**, **Strategic Merge Patch** (keyed-list merges & `$patch: "delete"`), and **Server-Side Apply**.
- **Subresources**: `/scale` (`GET`/`PUT`/`PATCH` syncing `spec` & `status` replicas), `/eviction` (with `404` & PDB `disruptionsAllowed==0` → `429`), Node cordon/uncordon + `fieldSelector=spec.nodeName=...`, Pod `/log` (`container`, `tailLines`, `sinceTime`, `sinceSeconds`, `previous`, `timestamps`, `limitBytes`, `follow`, ANSI codes), Pod `/exec`/`/attach`/`/portforward` (request recording + pure-stdlib RFC 6455 WebSocket upgrade), HNC `SubnamespaceAnchor` namespaced & cluster-scoped delete compatibility, SA token Secret toggle, and dynamic CRD registration (`served=True|False`).
- **Mock Prometheus Service Proxy**: Matches `(GET|POST) /api/v1/namespaces/{ns}/services/{svc_spec}/proxy{prefix}/api/v1/{query_range,query}`, parses query string, `application/x-www-form-urlencoded`, AND `multipart/form-data`, seeds exact discovery Services for all 5 providers (`lens`, `helm`, `helm14`, `operator`, `stacklight`), serves realistic series across Cluster Overview & all 12 resource metric types, and supports `ok`, `over_limit`, `http_400`, `http_403`, `http_500`, and `flaky_500` (`fail_count`).
- **High-Load Seeder**: `seed_high_load(total_objects=5200, include_managed_fields=True)` deterministically seeds exact `total_objects` across 10 namespaces and 20 nodes with realistic `metadata.managedFields` (`FieldsV1`) and `kubectl.kubernetes.io/last-applied-configuration` annotations.

### 3.2 Isolated Fixtures, Helm Repo & Extensions (`tests/e2e/harness/fixtures.py`)
- **`IsolatedTestEnv`**: Provisions isolated `config/`, `config/kubeconfigs/`, `config/extensions/`, `config/lens-local-storage/`, `kubeconfigs/`, `helm/{cache,config,data,plugins}`, `home/.kube`, `home/.k8slens/templates`, and `extensions_staging/` with automatic cleanup.
- **Pure-Stdlib YAML (`dump_yaml`)**: Deterministic block YAML serializer with zero `PyYAML` dependency.
- **Kubeconfigs & Edge Cases**: `write_kubeconfig` (single/multi-context, TLS CA path/data, relative paths, `insecure-skip-tls-verify`, bearer, basic, client certs, `exec`, OIDC), `write_exec_plugin_kubeconfig` (executable `0o755` `ExecCredential` helper script with configurable relative command & exit code), `write_invalid_yaml`, `write_binary_file`, `write_oversized_file`, `write_ignored_file`, and deterministic `cluster_id_for()`.
- **Tier 1 & Tier 2 JSON Stores**: `seed_tier1_store` / `read_tier1_store` / `seed_corrupt_store` (for `lens-user-store.json`, `lens-hotbar-store.json`, `lens-cluster-store.json`, `lens-weblink-store.json`, `lens-extensions.json`, `window-state*.json`) and `seed_tier2_store` / `read_tier2_store` (`lens-local-storage/<app|cluster_id>.json`).
- **`MockHelmRepoServer`**: Threaded HTTP/HTTPS+TLS (via OpenSSL 3.x) + optional Basic Auth server serving valid `index.yaml` (all OpenLens Joi-required fields + exact SHA-256 `digest`) and real Helm v3-compatible `.tgz` archives (`sample-app` `1.1.0`, `1.0.0`, `0.9.0-deprecated` containing `Chart.yaml`, `values.yaml`, `README.md`, `templates/NOTES.txt`, and templates).
- **Extensions & Templates**: `build_extension_tgz()` (compatible `^6.5.0` with all 5 hook categories, incompatible `^99.0.0`, or corrupt bytes) and `BUILTIN_TEMPLATE_NAMES` (all 21 built-in template filenames including upstream `DeamonSet.yaml`).

### 3.3 GPUI Automation Driver & X11 Visual Verification (`tests/e2e/harness/driver.py`)
- **Exact `gpui-kit 1.1.0` `GPUI_KIT_DRIVER=stdin` Wire Protocol**:
  - **Client → App (`stdin`)**: Plain-text single-line commands (`windows`, `target`, `find`, `click`, `type "<escaped>"`, `key <combo>`, `wait`, `frame`, `resize`, `appearance`, `quit`).
  - **App → Client (`stdout`)**: Single-line JSON replies (`{"ok":true,...}` or `{"ok":false,"error":"..."}`). Non-JSON stdout diagnostic lines are skipped safely; stderr is drained continuously and included in every timeout/EOF/error message.
  - **Linux Exit-Code Trap Mitigation**: `wait_for()` polls via `find` (always `ok:true`), `click()` verifies a visible non-disabled match exists before issuing `click`, and `capture_screenshot()` captures directly from X11 (`DISPLAY=:99`) via `Xlib + PIL` (`ZPixmap` `BGRX` → `RGB`) and NEVER calls the unsupported Linux `screenshot` driver command.
- **Visual Theme Verification**: `assert_non_blank_render(img)` rejects uniform/solid-black Xvfb frames; `assert_theme_palette(img, expected="dark"|"light")` validates Lens Dark (`#1e2124..#36393e`, rejecting pure `(0,0,0)` black) vs Lens Light (`#e2e2e2..#ffffff`) interior luminance distributions.
- **Test Registry**: `@e2e_test(tier, features, summary="")` validates `tier in 1..4` and every feature in `F01..F34` so `collect_test_registry()` accurately audits coverage without fragile regex parsing.

### 3.4 Clean `--release` `< 500 MB` RSS Gate (`tests/e2e/harness/rss_gate.py`)
- **`verify_clean_release_binary(binary_path)`**: Validates file exists, is executable, starts with ELF magic `\x7fELF`, does NOT reside under `/debug/`, and contains **zero** occurrences of `b"gpui-kit-driver"`, `b"gpui-kit driver:"`, or `b"GPUI_KIT_DRIVER_SIZE"`.
- **`read_proc_memory(pid)`**: Parses real `/proc/<pid>/status` (`VmRSS`, `VmHWM`, `RssAnon`, `RssFile`, `RssShmem`, `Threads`) and `/proc/<pid>/smaps_rollup` (`Pss`).
- **`sample_process_memory(...)` & `run_release_rss_gate(...)`**: Always enforces `verify_clean_release_binary`, strips `GPUI_KIT_DRIVER*` from child env, launches on `DISPLAY=:99` with `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json`, samples continuously for `duration_secs` (default `35s`, overridable via `KUBE_HORIZON_RSS_DURATION_SECS`), computes OLS steady-state leak slope via `compute_leak_slope_kb_per_sec()`, asserts `max_rss_kb < 512000` AND `max_hwm_kb < 512000` AND `leak_slope <= 512.0 kB/s`, and dumps top 15 `/proc/<pid>/smaps` mappings on any violation.

---

## 4. Tier 3 Pairwise Matrix (`24` Tests) & Tier 4 Real-World Scenarios (`18` Scenarios)

### 4.1 Tier 3 Cross-Feature Pairwise Interactions (`24` Tests Across 3 Modules, Owner: `E2E-3`)

#### `tests/e2e/tier3/test_shell_kube_interactions.py` (8 tests)
| ID | Features | Interaction Verified |
|---|---|---|
| `T3-01` | `F04, F05, F09, F10` | Kubeconfig Sync → Catalog Entity (`md5` ID) → Hotbar Pin → Cluster Connect & Online Green LED |
| `T3-02` | `F02, F19, F21, F34` | Preferences Theme Switch (Dark → Light → Dark) + X11 Pixel Verification + Terminal ANSI Palette Sync |
| `T3-03` | `F11, F21, F23` | RBAC Namespace 403 → Entity Settings `accessibleNamespaces` → Sidebar Pruning & Start Route `/workloads` |
| `T3-04` | `F10, F21, F23` | Cluster Auth Failure (`ClusterStatus` error) → `"Manage Proxy Settings"` (`#proxy`) → Fix Proxy/CA → `Reconnect` |
| `T3-05` | `F04, F06, F07, F08, F19, F21` | Extension `.tgz` Install → Activates Catalog WebLink + Command Palette + StatusBar + Template → Disable Deactivates All |
| `T3-06` | `F01, F03, F08, F21` | `--open-url lens://app/preferences?highlight=editor` Deep-Link → Edit Settings → Tier 1 Persistence Across Restart |
| `T3-07` | `F05, F09, F20, F32` | Multi-Context Kubeconfig → `DeleteClusterDialog` Reassigns `current-context` → Rewrites File + Disconnects + Evicts Hotbar |
| `T3-08` | `F08, F22, F23` | Command Palette Active-Entity Context Filtering + `Cluster: View NetworkPolicies` (Fixed Bug) + History Back/Forward |

#### `tests/e2e/tier3/test_views_drawer_dock_interactions.py` (8 tests)
| ID | Features | Interaction Verified |
|---|---|---|
| `T3-09` | `F03, F24, F26` | `NamespaceSelectFilter` (`Ctrl+Click` Multi-Select) + `SearchInput` + Sort + Column Visibility → Tier 1 & Tier 2 Persistence |
| `T3-10` | `F14, F24, F26, F28, F32` | Pod Details Drawer → Cross-Resource Link to Node/Service → Inline `PortForwardDialog` → Port Forwarding Lifecycle |
| `T3-11` | `F12, F13, F25, F26, F32` | Deployment `Scale` & `Restart` → Watch `MODIFIED` Event → Live Table & Workloads Overview Donut Update |
| `T3-12` | `F13, F27, F33` | ConfigMap Inline Edit + Secret Base64 Reveal/Edit + `Edit Resource` Dock Tab RFC 6902 Patch (`k8slens-edit-resource-version`) |
| `T3-13` | `F12, F13, F24, F32` | Multi-Select Checkboxes + Bulk Delete `-` FAB + `ConfirmDialog` (>5 Truncation) → Watch `DELETED` Removes Rows |
| `T3-14` | `F06, F08, F13, F24, F33` | `Create Resource` Dock Tab (Built-In + User Template, Multi-Doc YAML) → Success Toast Click → Opens Created Object Drawer |
| `T3-15` | `F08, F13, F26, F33` | Pod `Logs` Trigger → `Pod Logs` Dock Tab Container Switch + Previous + Timestamps + Scroll +500 + Search + Download |
| `T3-16` | `F21, F22, F24, F32, F33` | Layered `Escape` Priority (Dialog → SearchInput → Command Palette → Drawer → SettingLayout) + Dock Shortcuts |

#### `tests/e2e/tier3/test_helm_crd_metrics_interactions.py` (8 tests)
| ID | Features | Interaction Verified |
|---|---|---|
| `T3-17` | `F16, F21, F30, F32, F33` | Preferences `AddCustomHelmRepoDialog` (Auth+TLS) → Helm Charts (`v0.9.0-deprecated` Disabled) → `Install Chart` Dock Tab → `Show Notes` |
| `T3-18` | `F12, F16, F30, F32, F33` | `helm.sh/release.v1` Secret Watch Reactivity → `ReleaseDetailsDrawer` Values Edit → `Upgrade Chart` → `HelmReleaseRollbackDialog` |
| `T3-19` | `F16, F24, F30` | `ReleaseDetailsDrawer` Grouped Managed Resources → Click Resource Link → Opens `KubeObjectDetails` Drawer |
| `T3-20` | `F11, F13, F23, F31` | CRD Registration → Dynamic Sidebar Group (`\u200b.`) → JSONPath `additionalPrinterColumns` Table & Details → Unserved Version Warning |
| `T3-21` | `F15, F25` | Prometheus Auto-Detection (`lens`/`helm`/`operator`) → Cluster Overview Bar/Pie Charts + Over-Limit Warning + 12 Resource Metrics Drawers |
| `T3-22` | `F15, F21, F25` | Entity Settings `hiddenMetrics` (`Hide all` / `Reset`) + Prometheus `flaky_500` (5x Retry Recovery) vs `http_400` (No Retry) |
| `T3-23` | `F13, F17, F18, F21, F26, F32, F33` | Entity Settings `Node Shell` Image/Secret → Node Shell Spawns `node-shell-<uuid>` + Cleanup on Close + Node Cordon/Drain |
| `T3-24` | `F13, F29, F31, F32` | HNC Namespace Tree + Anchor-First Delete (`SubnamespaceAnchor` before `Namespace`) + ServiceAccount `KubeConfigDialog` (Valid & 404) |

### 4.2 Tier 4 Real-World End-User Scenarios (`18` Scenarios Across 3 Modules, Owner: `E2E-3`)

#### `tests/e2e/tier4/test_workflows_lifecycle.py` (Scenarios 1–6)
1. **Scenario 1 — First-Launch Cold Start → Welcome → Catalog → Paste Multi-Context Kubeconfig → Pin & Connect** (`F01, F04, F09, F10, F19, F20, F23`)
2. **Scenario 2 — Multi-Cluster Switching, Multi-Hotbar Management & Restart Persistence** (`F03, F05, F09, F10, F19`)
3. **Scenario 3 — RBAC-Restricted Enterprise User Journey (Namespace 403 + SSRR Sidebar Pruning + `/workloads` Fallback)** (`F10, F11, F21, F23`)
4. **Scenario 4 — Full Preferences Configuration (All 6 Tabs), Dark↔Light X11 Pixel Audit & Restart Persistence** (`F02, F03, F19, F21`)
5. **Scenario 5 — Extension Lifecycle (`.tgz` Install, All 5 Declarative Hooks, Incompatible `^99.0.0`, Fixed `"Enable"` Label, Uninstall)** (`F04, F06, F07, F08, F19, F21`)
6. **Scenario 6 — Safe Cluster Deletion (Active Context Reassignment + File Rewrite) & Corrupt Tier 1/2 Storage Recovery** (`F03, F05, F09, F20, F32`)

#### `tests/e2e/tier4/test_workflows_operations.py` (Scenarios 7–16)
7. **Scenario 7 — Workload Incident Triage (`ClusterIssues` → Pod Details → `Pod Logs` Search/Timestamps/Previous/+500/Download → Evict)** (`F12, F13, F24, F25, F26, F33`)
8. **Scenario 8 — Full Workload Lifecycle (Built-In & User Templates → Multi-Doc Create → High-Scale Warning → Restart → RFC 6902 Edit → CronJob → Bulk Delete)** (`F06, F13, F24, F26, F32, F33`)
9. **Scenario 9 — Config & Secrets Operations Across All 12 Config Views (Secret Base64 Reveal/Invalid Guard, ConfigMap Inline Save, Quotas, VPA/HPA/Webhooks)** (`F13, F27, F32`)
10. **Scenario 10 — Networking, IngressClass Default & Auto-Restarting Port Forwards (Pod & Service, Random `0` Port, Persistence)** (`F13, F14, F28, F32`)
11. **Scenario 11 — Storage (PVC/PV/SC), HNC Sub-Namespaces (Tree + Anchor-First Delete) & Access Control (RBAC + SA Kubeconfig & 404)** (`F13, F29, F31, F32`)
12. **Scenario 12 — Full Helm Lifecycle Against Authenticated TLS `MockHelmRepoServer` (Browse, Deprecated Guard, Install, Notes, Values Edit, Upgrade, Rollback, Uninstall)** (`F16, F21, F30, F32, F33`)
13. **Scenario 13 — Custom Resources (CRDs) & Dynamic JSONPath CRUD (Dynamic Sidebar, `priority=0/1` Columns, `served: false` Warning)** (`F11, F13, F23, F31`)
14. **Scenario 14 — Multi-Provider Prometheus Observability (All 5 Providers, Overview Switchers, Over-Limit Warning, `hiddenMetrics`, `flaky_500` vs `http_400`)** (`F15, F21, F25`)
15. **Scenario 15 — Interactive Cluster Terminal (Isolated `KUBECONFIG`, 5k Scrollback Cap, Restart), Node Shell (`nsenter` Cleanup) & Node Cordon/Drain** (`F13, F17, F18, F21, F26, F32, F33`)
16. **Scenario 16 — Keyboard-Only Power-User Workflow (Command Palette 29 Cmds, Global Shortcuts, Layered `Escape`, `lens://` Deep-Links, `410 Gone` Watch Recovery)** (`F08, F12, F22, F23, F24, F33`)

#### `tests/e2e/tier4/test_rss_stress_and_k3d.py` (Scenarios 17–18)
17. **Scenario 17 (MANDATORY HARD GATE) — Clean `--release` `< 500 MB` Resident Memory Stress & Leak Gate** (`F01, F12, F17, F33, F34`):
    - Resolves `target/release/kube-horizon` (`KUBE_HORIZON_RELEASE_BIN`), runs `verify_clean_release_binary()`, connects to `MockK8sServer.seed_high_load(5200, include_managed_fields=True)` with background watch churn, samples `/proc/<pid>/status` + `smaps_rollup` for `>= 35s`, and enforces **`max_rss_kb < 512,000` kB (`500 MiB`)**, **`max_hwm_kb < 512,000` kB (`500 MiB`)**, and **`leak_slope_kb_per_s <= 512.0` kB/s** while verifying mock server request traffic (anti-tautology).
18. **Scenario 18 (OPTIONAL LIVE SMOKE) — Live `k3d` Real Kubernetes Cluster Smoke** (`F10, F13, F16, F17, F34`):
    - The **only** test in the entire suite permitted to auto-skip cleanly when `k3d`/Docker cannot create a live cluster or `KUBE_HORIZON_SKIP_K3D=1`. Connects to an ephemeral `k3d` cluster, verifies live Node/Pod listing + `kubectl`/`helm`, and deletes the ephemeral cluster in `finally`.

---

## 5. Coverage Thresholds & CLI Usage (`tests/e2e/run_e2e.sh`)

### 5.1 Quantitative Acceptance Gates (Enforced by `--self-test --strict-coverage`)

| Tier | Hard Minimum Threshold | Target Count | Verification Enforcer |
|---|---|---|---|
| **Tier 1** (Feature Coverage) | `>= 5` tests per feature `F01`–`F34` (`>= 170` total) | `>= 170` | `self_test.py --strict-coverage` |
| **Tier 2** (Boundary & Corner Cases) | `>= 5` tests per feature `F01`–`F34` (`>= 170` total) | `>= 170` | `self_test.py --strict-coverage` |
| **Tier 3** (Pairwise Interactions) | `>= 24` multi-feature tests | `24` (8/module) | `self_test.py --strict-coverage` |
| **Tier 4** (Real-World Workflows) | `>= 18` scenarios (17 mandatory + 1 optional `k3d`) | `18` (17 mandatory + 1 optional `k3d`) | `self_test.py --strict-coverage` |
| **Tagging Hygiene** | `0` untagged `test_*` methods, `0` mismatched tier tags, `0` import errors | `0` | `self_test.py --strict-coverage` |
| **Fail-Loud Anti-Tautology** | Live execution of a Tier 1 test with missing `KUBE_HORIZON_BIN` exits non-zero | `100%` | `self_test.py --strict-coverage` |

### 5.2 Runner CLI Usage & Environment Variables

```bash
# 1. Verify harness integrity (mocks, fixtures, driver echo double, X11, RSS gate, syntax)
./tests/e2e/run_e2e.sh --self-test

# 2. Enforce full F01-F34 & Tier 1-4 coverage thresholds (used in E2E-4 / M7)
./tests/e2e/run_e2e.sh --self-test --strict-coverage

# 3. List discovered @e2e_test cases & print F01-F34 coverage count matrix
./tests/e2e/run_e2e.sh --list [--tier 1|2|3|4|all] [-k <pattern>]

# 4. Run full opaque-box E2E suite sequentially (Tiers 1 -> 2 -> 3 -> 4)
./tests/e2e/run_e2e.sh --tier all

# 5. Run a specific tier or filtered subset
./tests/e2e/run_e2e.sh --tier 1
./tests/e2e/run_e2e.sh --tier 4 -k rss
```

| Environment Variable | Default | Purpose |
|---|---|---|
| `KUBE_HORIZON_BIN` | `target/debug/kube-horizon` | Driver-enabled binary (`cargo build -p kh-app --features driver`) |
| `KUBE_HORIZON_RELEASE_BIN` | `target/release/kube-horizon` | Clean production release binary (`cargo build --release -p kh-app`) |
| `DISPLAY` | `:99` | Shared Xvfb display (`1280x1024x24`) |
| `VK_DRIVER_FILES` | `/usr/share/vulkan/icd.d/lvp_icd.json` | Vulkan Lavapipe software ICD |
| `KUBE_HORIZON_RSS_DURATION_SECS` | `35` | Override RSS sampling duration (seconds) |
| `KUBE_HORIZON_SKIP_K3D` | unset | Set to `1` to skip optional Scenario 18 live `k3d` smoke |
