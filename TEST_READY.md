# Kube Horizon — Opaque-Box E2E Test Suite Readiness Report (`TEST_READY.md`)

- **Status**: **READY**
- **Published (UTC)**: `2026-12-25T14:50:26Z`
- **Target Application**: Kube Horizon — GPUI + Rust re-engineering of OpenLens `v6.5.0` (upstream `lensapp/lens@f1a960fd785b62a118acd8b1525d879f39917e21`)
- **Primary Performance Requirement**: Clean production `--release` resident memory strictly **`< 500 MB`** (`VmRSS < 512,000 kB` **AND** `VmHWM < 512,000 kB`) under active multi-cluster high-load operation
- **Governing Specifications**:
  - `.agents/teamwork/ORIGINAL_REQUEST.md`
  - `PROJECT.md`
  - `TEST_INFRA.md`
  - `.agents/teamwork/sub_orch_e2e_track/SCOPE.md`

---

## 1. Sub-Milestone Verification Ledger

All 4 foundational sub-milestones (`E2E-1`, `E2E-2A`, `E2E-2B`, `E2E-3`) passed unanimous **5/5** independent verification waves (2 Reviewers `APPROVE` + 2 Challengers `PASS` + Forensic Auditor `CLEAN`). Sub-milestone `E2E-4` completed holistic integration hardening, live `helm v3.22.2` protobuf/OpenAPI compatibility in `MockK8sServer`, runner/self-test verification, and publication of this readiness report; its final 5-agent Holistic Verification Wave verdict is tracked separately in `.agents/teamwork/sub_orch_e2e_track/e2e_4/GATE_STATUS.md` and `.agents/teamwork/sub_orch_e2e_track/GATE_STATUS.md`.

| Sub-Milestone | Sub-Orch Conv ID | Gate Verdict | Iterations | Owned Scope | Verified Tests | Key Verification Summary |
|---|---|---|---:|---|---:|---|
| **E2E-1** (Test Infra, Harnesses & Runner) | `26a135be237822d1e4d75fc77d4ba64d` | **PASS** (Unanimous 5/5) | 2 | `TEST_INFRA.md`, `tests/e2e/__init__.py`, `run_e2e.sh`, `tests/e2e/harness/{__init__,mock_k8s,fixtures,driver,rss_gate,self_test}.py` | 0 suite tests (7-stage self-test PASS) | R1 `APPROVE`, R2 `APPROVE`, C1 `PASS`, C2 `PASS`, Auditor `CLEAN`. Verified `MockK8sServer` (43 kinds, 2-cert OpenSSL TLS, Watch NDJSON, 4 patch strategies, 5 Prometheus providers, `seed_high_load(5200)`), `IsolatedTestEnv` + stdlib `dump_yaml` + `MockHelmRepoServer`, `KubeHorizonDriver` (`gpui-kit 1.1.0` + X11 `Xlib+PIL`), `rss_gate.py`, and `--strict-coverage`. |
| **E2E-2A** (Tiers 1–2: `F01`–`F18`) | `eff66fe1d0484a68a63007d235fadda6` | **PASS** (Unanimous 5/5) | 3 | `tier1/__init__.py`, `tier1/test_{core_platform,kube_backend,helm_terminal}.py`, `tier2/test_{core_platform,kube_backend,helm_terminal}_edges.py` | **216** (`108` T1 + `108` T2; exact `6/6` per feature) | R1 `APPROVE`, R2 `APPROVE`, C1 `PASS`, C2 `PASS`, Auditor `CLEAN`. `216/216` missing-binary fail-loud, `0/216` Smart-Echo & Timing-Oracle false passes, `0/4` C ELF stub false passes, `0` invalid `accesskit-0.25.2` roles, `0` skips/external deps. |
| **E2E-2B** (Tiers 1–2: `F19`–`F34`) | `b0d7e6d2853dfc9cac384e09ba87314b` | **PASS** (Unanimous 5/5) | 3 | `tier2/__init__.py`, `tier1/test_{shell_catalog_settings,cluster_views_dialogs,dock_and_e2e_contract}.py`, `tier2/test_{shell_catalog_settings,cluster_views_dialogs,dock_and_e2e_contract}_edges.py` | **192** (`96` T1 + `96` T2; exact `6/6` per feature) | R1 `APPROVE`, R2 `APPROVE`, C1 `PASS`, C2 `PASS`, Auditor `CLEAN`. `192/192` missing-binary fail-loud, `0` Always-Yes/Hostile stub passes, `31/31` valid `accesskit-0.25.2` roles, `18/18` valid `gpui-0.3.0` keystrokes, `0` skips/clones. |
| **E2E-3** (Tiers 3–4 + `< 500 MB` RSS Gate) | `b4a71d5f2099ce47a6dab14639e96653` (Gen-2; cont. from `723ab6947852936ed7913e6a855cbc6d`) | **PASS** (Unanimous 5/5) | 5 | `tier3/{__init__,test_shell_kube_interactions,test_views_drawer_dock_interactions,test_helm_crd_metrics_interactions}.py`, `tier4/{__init__,test_workflows_lifecycle,test_workflows_operations,test_rss_stress_and_k3d}.py` | **42** (`24` T3 + `18` T4; `34/34` features in each tier) | R1 `APPROVE`, R2 `APPROVE`, C1 `PASS`, C2 `PASS`, Auditor `CLEAN`. `42/42` missing-binary fail-loud (`41` `AssertionError` + `1` permitted `S18` skip), `3/3` adversarial ELF rejections on `S17`, `dialog-host` + `sheet-content` + `Role::GridCell` + CRD sidebar verified. |
| **E2E-4** (Holistic Integration, Live `helm` Protobuf/OpenAPI & `TEST_READY.md`) | *Recorded in `e2e_4/GATE_STATUS.md` & `sub_orch_e2e_track/GATE_STATUS.md`* | *Holistic Verification Wave pending* | — | `tests/e2e/harness/mock_k8s.py`, `tests/e2e/harness/self_test.py`, `tests/e2e/run_e2e.sh`, `TEST_READY.md` | **450** total verified across all 4 tiers | Added pure-stdlib Kubernetes protobuf wire decoder + OpenAPI v3/v2 discovery to `MockK8sServer`, live `helm v3.22.2` 8-step lifecycle check in `self_test.py`, case-insensitive `-k` filter parity across `--list`/`--tier`, `--tier all -k` multi-tier execution, Tier 4 non-`S18` skip guardrail, CLI flag conflict checks, and strict T3/T4 per-feature + zero-duplicate coverage checks. |

---

## 2. Quick-Start Execution Commands & Complete CLI / Environment Reference

### 2.1 Quick-Start Commands (Run From Repository Root)

```bash
# 1. Verify harness integrity, live Helm v3.22.2 protobuf/OpenAPI lifecycle,
#    fail-loud anti-tautology checks, and strict F01-F34 / Tier 1-4 coverage thresholds
./tests/e2e/run_e2e.sh --self-test --strict-coverage

# 2. List all 450 discovered @e2e_test cases & print the F01-F34 coverage matrix
./tests/e2e/run_e2e.sh --list

# 3. Run the entire opaque-box E2E suite sequentially (Tiers 1 -> 2 -> 3 -> 4)
#    (Single-threaded on shared DISPLAY=:99; requires both debug --features driver and clean --release builds)
./tests/e2e/run_e2e.sh --tier all

# 4. Run individual tiers sequentially (recommended progressive order in M7)
./tests/e2e/run_e2e.sh --tier 1
./tests/e2e/run_e2e.sh --tier 2
./tests/e2e/run_e2e.sh --tier 3
./tests/e2e/run_e2e.sh --tier 4

# 5. Case-insensitive substring filtering (-k / --filter) matching test_id, summary, or feature ID
./tests/e2e/run_e2e.sh --tier 3 -k T3_01
./tests/e2e/run_e2e.sh --tier 3 -k F15
./tests/e2e/run_e2e.sh --tier 4 -k s17
./tests/e2e/run_e2e.sh --tier all -k rss

# 6. Run Tier 4 skipping only optional live k3d Scenario 18 (mandatory S17 RSS gate ALWAYS executes)
KUBE_HORIZON_SKIP_K3D=1 ./tests/e2e/run_e2e.sh --tier 4
```

### 2.2 `./tests/e2e/run_e2e.sh` CLI Flags & Exit Codes

| Flag | Default | Exact Behavior & Exit Codes |
|---|---|---|
| `--tier 1\|2\|3\|4\|all` (or `--tier=<val>`) | `all` | Runs specified E2E tier(s) sequentially via `python3 -m tests.e2e.harness.self_test --run-tier <val>`. Exits `0` iff all executed tests pass (with `> 0` tests run and zero unauthorized skips); `1` on failures, empty runs, or unauthorized skips; `2` on invalid tier value. |
| `--self-test` | off | Runs all 7 live harness self-test stages (`mock_k8s` incl. OpenAPI v2/v3 & protobuf, `fixtures` + live `helm v3.22.2` 8-step lifecycle, `driver` echo double, X11 `:99` visual capture, `rss_gate`, fail-loud/skip-guard/filter-parity) and prints the `F01`–`F34` coverage table. Exits `0` on pass, `1` on failure. |
| `--strict-coverage` | off | Valid **only** with `--self-test` (otherwise exits `2`). Enforces `>= 5` T1 & `>= 5` T2 per feature `F01`–`F34`, `>= 1` T3 & `>= 1` T4 per feature `F01`–`F34`, `>= 24` T3 total, `>= 18` T4 total, `0` untagged methods, `0` mismatched tier tags, `0` import errors, `0` duplicate test method names, and live Tier 1 missing-binary fail verification. |
| `--list` | off | Lists discovered `@e2e_test` cases respecting `--tier` and `-k` (using the exact same case-insensitive `_matches_filter` predicate as `--tier` execution) and prints the `F01`–`F34` coverage matrix; exits `0`. |
| `-k PATTERN`, `--filter PATTERN` (`-k=`, `--filter=`) | unset | Case-insensitive substring filter matched against `test_id`, `@e2e_test` `summary`, and `features` across both `--list` and `--tier`. Under `--tier all -k <pat>`, tiers with `0` matches are skipped informatively while exiting `1` if `0` tests match across all 4 tiers; under a single `--tier <N> -k <pat>`, `0` matches always exits `1`. Empty pattern `-k ""` exits `2`. |
| Conflicting Flags | — | Combining `--self-test` with `--list`, explicit `--tier`, or `-k`/`--filter`, or passing `--strict-coverage` without `--self-test`, exits `2` with an explicit error on `stderr`. |
| `-h`, `--help` | — | Prints CLI usage & environment variable reference and exits `0`. Unknown flags exit `2`. |

### 2.3 Complete Environment Variable Reference

| Environment Variable | Default | Purpose & Consumers |
|---|---|---|
| `KUBE_HORIZON_BIN` | `<repo>/target/debug/kube-horizon` | Path to driver-enabled binary (`cargo build -p kh-app --features driver`); consumed by `resolve_driver_binary()` in `driver.py` (raises `AssertionError` if missing/non-executable). |
| `KUBE_HORIZON_RELEASE_BIN` | `<repo>/target/release/kube-horizon` | Path to clean production release binary (`cargo build --release -p kh-app`); consumed by `resolve_release_binary()` in `driver.py` and `verify_clean_release_binary()` in `rss_gate.py`. |
| `KUBE_HORIZON_RSS_DURATION_SECS` | unset (`35.0` s default) | Overrides `S17` / `run_release_rss_gate()` `/proc/<pid>/status` sampling duration in seconds (`float`; invalid string raises `ValueError`). |
| `KUBE_HORIZON_SKIP_K3D` | unset | Set to `1` to cleanly skip **only** optional Scenario 18 (`test_s18_optional_live_k3d_cluster_smoke`). Never affects `S17` or any other test. |
| `DISPLAY` | `:99` | Shared Xvfb X11 display (`1280x1024x24`) used by `run_e2e.sh`, `driver.py`, and `rss_gate.py`. |
| `VK_DRIVER_FILES` | `/usr/share/vulkan/icd.d/lvp_icd.json` | Mesa Vulkan Lavapipe software ICD JSON used for headless GPU rendering on Xvfb. |
| `GPUI_KIT_DRIVER` | `"stdin"` (driver runs) / **stripped** (`rss_gate.py`) | Enables `gpui-kit 1.1.0` stdin/stdout JSON automation protocol for driver tests; unconditionally stripped before launching the clean `--release` binary in `rss_gate.py`. |
| `GPUI_KIT_DRIVER_SIZE` | `"1280x800"` (driver runs) / **stripped** (`rss_gate.py`) | Initial GPUI window geometry for driver-enabled launches; stripped for clean `--release` RSS runs. |
| `KUBE_HORIZON_CONFIG_DIR` | `<IsolatedTestEnv.root>/config` | Isolates persistent Tier 1/Tier 2 JSON stores, `kubeconfigs/`, `extensions/`, and `lens-local-storage/` (also passed via `--config-dir`). |
| `KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC` | `"1"` (when isolated) | Disables watching host `~/.kube` during isolated tests (also passed via `--disable-default-kube-sync`). |
| `PYTHONPATH` | `<repo_root>[:$PYTHONPATH]` | Exported by `run_e2e.sh` so `tests.e2e.*` resolves from any working directory. |
| `HOME`, `XDG_CONFIG_HOME` | `<env.root>/home`, `<env.root>/xdg_config` | Sandboxed by `IsolatedTestEnv.app_env()` to isolate `~/.kube`, `~/.k8slens/templates`, and XDG paths. |
| `HELM_CACHE_HOME`, `HELM_CONFIG_HOME`, `HELM_DATA_HOME`, `HELM_PLUGINS`, `HELM_REGISTRY_CONFIG`, `HELM_REPOSITORY_CACHE`, `HELM_REPOSITORY_CONFIG` | `<env.root>/helm/...` | Sandboxed by `IsolatedTestEnv.helm_env()` / `app_env()` to isolate Helm v3 repository configuration, cache, and data from host state. |

---

## 3. Verified Coverage Summary & Complete `F01`–`F34` Matrix

### 3.1 Suite Totals & Invariants (Live Post-Edit Ground Truth)

| Metric | Required Threshold | Verified Ground Truth | Status |
|---|---|---|---|
| **Total Unique E2E Tests** | `>= 382` (`170 + 170 + 24 + 18`) | **`450`** | **EXCEEDS** |
| **Tier 1 (Feature Coverage — Happy Path)** | `>= 5` / feature (`>= 170` total) | **`204`** (exact **`6`** dedicated tests per feature `F01`–`F34`, `0` multi-tag inflation) | **EXCEEDS** |
| **Tier 2 (Boundary & Corner Cases)** | `>= 5` / feature (`>= 170` total) | **`204`** (exact **`6`** dedicated tests per feature `F01`–`F34`, `0` multi-tag inflation) | **EXCEEDS** |
| **Tier 3 (Cross-Feature Pairwise Interactions)** | `>= 24` total & `34/34` features (`>= 1`/feature) | **`24`** (`T3-01`–`T3-24`, **`34/34`** features `F01`–`F34`, `1..9` tests/feature) | **MET** |
| **Tier 4 (Real-World End-User Scenarios)** | `>= 18` total & `34/34` features (`>= 1`/feature) | **`18`** (`S1`–`S18`, **`34/34`** features `F01`–`F34`, `1..8` scenarios/feature) | **MET** |
| **Untagged `test_*` Methods** | `0` | **`0`** | **PASS** |
| **Mismatched Tier Tags** | `0` | **`0`** | **PASS** |
| **Module Import Errors** | `0` | **`0`** | **PASS** |
| **Duplicate Test Method Names** | `0` | **`0`** | **PASS** |
| **Permitted Skips** | `0` in Tiers 1–3; ONLY `S18` in Tier 4 | **`0`** in Tiers 1–3; **strictly enforced** non-`S18` skip rejection in Tier 4 | **ENFORCED** |
| **External Python Dependencies** | `0` (`PyYAML`, `pytest`, `websockets`, `requests` banned) | **`0`** (pure Python 3.12 stdlib + verified host `PIL 13.0.0`, `Xlib 0.33`, `openssl 3.0.13`, `helm v3.22.2`) | **PASS** |

### 3.2 Complete 34-Feature Coverage Matrix (`F01`–`F34`, Verified via `collect_test_registry()`)

| ID | Feature Name (`PROJECT.md`) | Milestone | Tier 1 Module (`#`) | Tier 2 Module (`#`) | Tier 3 Scenarios (`#`) | Tier 4 Scenarios (`#`) | Total |
|---|---|---|---|---|---|---|---:|
| **F01** | Workspace, Toolchain & Memory Profile | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-06` (1) | `S1, S17` (2) | 15 |
| **F02** | Lens Dark & Light Themes + System Sync | M1 / M4 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-02` (1) | `S4, S16` (2) | 15 |
| **F03** | Two-Tier Persistent JSON Storage | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-06, T3-09` (2) | `S2, S4, S6` (3) | 17 |
| **F04** | Catalog Entity & Category Domain Model | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-01, T3-05` (2) | `S1, S5` (2) | 16 |
| **F05** | Hotbar Domain & Multi-Hotbar Model | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-01, T3-07` (2) | `S2, S6` (2) | 16 |
| **F06** | 21 Built-in & User YAML Templates | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-05, T3-14` (2) | `S5, S8` (2) | 16 |
| **F07** | Native Extension Manager Core | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-05` (1) | `S5` (1) | 14 |
| **F08** | Command Registry, `lens://` Router & Bounded Buffers | M1 | `tier1/test_core_platform.py` (6) | `tier2/test_core_platform_edges.py` (6) | `T3-05, T3-06, T3-08, T3-14, T3-15` (5) | `S5, S16` (2) | 19 |
| **F09** | Kubeconfig Sync & File Watcher | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-01, T3-07` (2) | `S1, S2, S6` (3) | 17 |
| **F10** | Multi-Cluster Connection, Auth, TLS & Proxy | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-01, T3-04` (2) | `S1, S2, S3, S15, S18` (5) | 19 |
| **F11** | RBAC Discovery & API Version Fallback | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-03, T3-20` (2) | `S3, S13` (2) | 16 |
| **F12** | Lazy Watch Multiplexer & Memory-Safe Reflector | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-11, T3-13, T3-18` (3) | `S7, S16, S17` (3) | 18 |
| **F13** | Complete K8s Resource CRUD, Patch & Operational APIs | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-11, T3-12, T3-13, T3-14, T3-15, T3-20, T3-23, T3-24` (8) | `S7, S8, S9, S10, S11, S13, S15, S18` (8) | 28 |
| **F14** | Port-Forward Manager Engine | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-10` (1) | `S10` (1) | 14 |
| **F15** | Prometheus Metrics Engine (5 Providers + 12 Resource Types) | M2 | `tier1/test_kube_backend.py` (6) | `tier2/test_kube_backend_edges.py` (6) | `T3-21, T3-22` (2) | `S14` (1) | 15 |
| **F16** | Helm Repositories, Charts & Releases Engine | M3 | `tier1/test_helm_terminal.py` (6) | `tier2/test_helm_terminal_edges.py` (6) | `T3-17, T3-18, T3-19` (3) | `S12, S18` (2) | 17 |
| **F17** | Local/Cluster PTY Terminal, `vt100` Grid & Kubectl Manager | M3 | `tier1/test_helm_terminal.py` (6) | `tier2/test_helm_terminal_edges.py` (6) | `T3-23` (1) | `S15, S17, S18` (3) | 16 |
| **F18** | Node Shell & Pod Exec/Attach Backend | M3 | `tier1/test_helm_terminal.py` (6) | `tier2/test_helm_terminal_edges.py` (6) | `T3-23` (1) | `S15` (1) | 14 |
| **F19** | Application Shell, Window/Splash, TopBar, Hotbar & StatusBar | M4 | `tier1/test_shell_catalog_settings.py` (6) | `tier2/test_shell_catalog_settings_edges.py` (6) | `T3-02, T3-05` (2) | `S1, S2, S4, S5` (4) | 18 |
| **F20** | Welcome Screen & Catalog UI | M4 | `tier1/test_shell_catalog_settings.py` (6) | `tier2/test_shell_catalog_settings_edges.py` (6) | `T3-07` (1) | `S1, S6` (2) | 15 |
| **F21** | `SettingLayout`, Preferences (6 Tabs), Entity Settings (6 Tabs) & Extensions UI | M4 | `tier1/test_shell_catalog_settings.py` (6) | `tier2/test_shell_catalog_settings_edges.py` (6) | `T3-02, T3-03, T3-04, T3-05, T3-06, T3-16, T3-17, T3-22, T3-23` (9) | `S3, S4, S5, S12, S14, S15` (6) | 27 |
| **F22** | Command Palette, Global Shortcuts, App Menu, `lens://` & Toast Notifications | M4 | `tier1/test_shell_catalog_settings.py` (6) | `tier2/test_shell_catalog_settings_edges.py` (6) | `T3-08, T3-16` (2) | `S16` (1) | 15 |
| **F23** | Cluster Frame, `ClusterStatus`, Resizable Sidebar & `SiblingsInTabLayout` | M4 | `tier1/test_shell_catalog_settings.py` (6) | `tier2/test_shell_catalog_settings_edges.py` (6) | `T3-03, T3-04, T3-08, T3-20` (4) | `S1, S3, S13, S16` (4) | 20 |
| **F24** | Shared `KubeObjectListLayout`, `NamespaceSelectFilter`, Virtualized Table & Details Drawer | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-09, T3-10, T3-13, T3-14, T3-16, T3-19` (6) | `S7, S8, S16` (3) | 21 |
| **F25** | Cluster Overview & Resource Metrics Charts UI | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-11, T3-21, T3-22` (3) | `S7, S14` (2) | 17 |
| **F26** | Nodes & Workloads Views (10 Views) + Operational Actions | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-09, T3-10, T3-11, T3-15, T3-23` (5) | `S7, S8, S15` (3) | 20 |
| **F27** | Config Views (12 Views incl. VPA) | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-12` (1) | `S9` (1) | 14 |
| **F28** | Network & Port Forwarding Views (6 Views) | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-10` (1) | `S10` (1) | 14 |
| **F29** | Storage, Namespaces & Events Views (5 Views) | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-24` (1) | `S11` (1) | 14 |
| **F30** | Helm Charts & Releases Views + Drawers | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-17, T3-18, T3-19` (3) | `S12` (1) | 16 |
| **F31** | Access Control (6 Views incl. PSP) & Custom Resources (CRDs + Dynamic CRs) | M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-20, T3-24` (2) | `S11, S13` (2) | 16 |
| **F32** | Modal Dialogs Suite (All 20 Built-in Dialogs) | M4 & M5 | `tier1/test_cluster_views_dialogs.py` (6) | `tier2/test_cluster_views_dialogs_edges.py` (6) | `T3-07, T3-10, T3-11, T3-13, T3-16, T3-17, T3-18, T3-23, T3-24` (9) | `S6, S8, S9, S10, S11, S12, S15` (7) | 28 |
| **F33** | Bottom Dock Container & All 6 Dock Tab Kinds | M6 | `tier1/test_dock_and_e2e_contract.py` (6) | `tier2/test_dock_and_e2e_contract_edges.py` (6) | `T3-12, T3-14, T3-15, T3-16, T3-17, T3-18, T3-23` (7) | `S7, S8, S12, S15, S16, S17` (6) | 25 |
| **F34** | Full Opaque-Box E2E Suite, `< 500 MB` Release RSS Gate & Live `k3d` Smoke | E2E & M7 | `tier1/test_dock_and_e2e_contract.py` (6) | `tier2/test_dock_and_e2e_contract_edges.py` (6) | `T3-02` (1) | `S4, S16, S17, S18` (4) | 17 |
| **TOTAL** | **Distinct Test Methods Across Suite** | — | **204** (`>= 170`) | **204** (`>= 170`) | **24** (`>= 24`) | **18** (`>= 18`) | **450** |

> **Transparent Tag-Expansion Note (Live Code vs Initial `TEST_INFRA.md` §2 Draft)**:
> All 24 Tier 3 feature tags match `TEST_INFRA.md §4.1` 100%. During `E2E-3`, 3 Tier 4 scenarios were expanded with additional real assertions (strictly additive) and `S2` carried `F10`:
> - `S4` adds `F34` (live Dark↔Light X11 pixel audit via `capture_screenshot` + `assert_theme_palette`)
> - `S15` adds `F10` (isolated cluster `0o600` temp `KUBECONFIG` verification inside Cluster Terminal)
> - `S16` adds `F02, F34` (keyboard-only Dark↔Light theme toggle with live X11 pixel verification)
> - `S2` tags `F10` (multi-cluster switching across two authenticated TLS clusters, present in `TEST_INFRA.md §4.2` and code, omitted from `TEST_INFRA.md §2` summary row).

### 3.3 Post-Edit File & Line Count Inventory (`wc -l`)

Total E2E track assets: **32 files** (`30` source files in `tests/e2e/` = `44,271` lines [`44,117` Python across 29 `.py` files + `154` shell in `run_e2e.sh`] + `TEST_INFRA.md` [`232` lines via `wc -l`] + `TEST_READY.md`).

| Group | File | Lines (`wc -l`) | Tests |
|---|---|---:|---:|
| Runner & Harness (8 files) | `tests/e2e/__init__.py` | 1 | — |
| | `tests/e2e/run_e2e.sh` (`-rwxr-xr-x`) | 154 | — |
| | `tests/e2e/harness/__init__.py` | 105 | — |
| | `tests/e2e/harness/driver.py` | 832 | — |
| | `tests/e2e/harness/fixtures.py` | 1,078 | — |
| | `tests/e2e/harness/mock_k8s.py` | 5,451 | — |
| | `tests/e2e/harness/rss_gate.py` | 456 | — |
| | `tests/e2e/harness/self_test.py` | 2,259 | — |
| Tier 1 (7 files) | `tests/e2e/tier1/__init__.py` | 1 | — |
| | `tests/e2e/tier1/test_core_platform.py` | 2,208 | 48 |
| | `tests/e2e/tier1/test_kube_backend.py` | 2,380 | 42 |
| | `tests/e2e/tier1/test_helm_terminal.py` | 1,419 | 18 |
| | `tests/e2e/tier1/test_shell_catalog_settings.py` | 2,088 | 30 |
| | `tests/e2e/tier1/test_cluster_views_dialogs.py` | 3,479 | 54 |
| | `tests/e2e/tier1/test_dock_and_e2e_contract.py` | 1,254 | 12 |
| Tier 2 (7 files) | `tests/e2e/tier2/__init__.py` | 1 | — |
| | `tests/e2e/tier2/test_core_platform_edges.py` | 2,196 | 48 |
| | `tests/e2e/tier2/test_kube_backend_edges.py` | 2,425 | 42 |
| | `tests/e2e/tier2/test_helm_terminal_edges.py` | 1,454 | 18 |
| | `tests/e2e/tier2/test_shell_catalog_settings_edges.py` | 2,236 | 30 |
| | `tests/e2e/tier2/test_cluster_views_dialogs_edges.py` | 3,033 | 54 |
| | `tests/e2e/tier2/test_dock_and_e2e_contract_edges.py` | 1,165 | 12 |
| Tier 3 (4 files) | `tests/e2e/tier3/__init__.py` | 1,299 | — |
| | `tests/e2e/tier3/test_shell_kube_interactions.py` | 881 | 8 |
| | `tests/e2e/tier3/test_views_drawer_dock_interactions.py` | 997 | 8 |
| | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py` | 956 | 8 |
| Tier 4 (4 files) | `tests/e2e/tier4/__init__.py` | 1,135 | — |
| | `tests/e2e/tier4/test_workflows_lifecycle.py` | 879 | 6 |
| | `tests/e2e/tier4/test_workflows_operations.py` | 1,983 | 10 |
| | `tests/e2e/tier4/test_rss_stress_and_k3d.py` | 466 | 2 |
| **Subtotal (`tests/e2e/`)** | **30 source files (29 `.py` + 1 `.sh`)** | **44,271** | **450** |
| Specification Docs | `TEST_INFRA.md` + `TEST_READY.md` | 232 + this file | — |

---

## 4. Complete Tier 3 Pairwise Matrix (`T3-01`–`T3-24`) & Tier 4 Real-World Scenarios (`S1`–`S18`)

### 4.1 Tier 3 Cross-Feature Pairwise Interactions (`24` Tests Across 3 Modules)

| ID | File:Line | Method Name | Features | Summary |
|---|---|---|---|---|
| `T3-01` | `tests/e2e/tier3/test_shell_kube_interactions.py:102` | `test_t3_01_kubeconfig_sync_catalog_md5_hotbar_pin_connect_led` | `F04, F05, F09, F10` | Kubeconfig sync -> Catalog md5 ID -> Hotbar pin -> Cluster connect & online green LED |
| `T3-02` | `tests/e2e/tier3/test_shell_kube_interactions.py:187` | `test_t3_02_preferences_theme_dark_light_dark_x11_terminal_ansi` | `F02, F19, F21, F34` | Preferences theme switch Dark -> Light -> Dark + X11 pixel verification + Terminal ANSI palette sync |
| `T3-03` | `tests/e2e/tier3/test_shell_kube_interactions.py:296` | `test_t3_03_rbac_namespace_403_accessible_namespaces_sidebar_pruning_workloads` | `F11, F21, F23` | RBAC Namespace 403 -> Entity Settings accessibleNamespaces -> Sidebar pruning & start route `/workloads` |
| `T3-04` | `tests/e2e/tier3/test_shell_kube_interactions.py:419` | `test_t3_04_cluster_auth_proxy_failure_manage_proxy_settings_reconnect` | `F10, F21, F23` | Cluster auth/proxy failure ClusterStatus -> Manage Proxy Settings (`#proxy`) -> Fix -> Reconnect |
| `T3-05` | `tests/e2e/tier3/test_shell_kube_interactions.py:509` | `test_t3_05_extension_tgz_install_all_hooks_disable_deactivates` | `F04, F06, F07, F08, F19, F21` | Extension `.tgz` install activates WebLink + Command Palette + StatusBar + Template -> Disable deactivates all |
| `T3-06` | `tests/e2e/tier3/test_shell_kube_interactions.py:626` | `test_t3_06_open_url_preferences_editor_tier1_restart_persistence` | `F01, F03, F08, F21` | `--open-url lens://app/preferences?highlight=editor` -> Edit settings -> Tier 1 persistence across restart |
| `T3-07` | `tests/e2e/tier3/test_shell_kube_interactions.py:718` | `test_t3_07_multi_context_delete_cluster_dialog_reassign_rewrite_evict_hotbar` | `F05, F09, F20, F32` | Multi-context kubeconfig -> `DeleteClusterDialog` reassigns `current-context` -> Rewrites file + disconnects + evicts hotbar |
| `T3-08` | `tests/e2e/tier3/test_shell_kube_interactions.py:823` | `test_t3_08_command_palette_context_filter_view_networkpolicies_history` | `F08, F22, F23` | Command Palette entity context filtering + `Cluster: View NetworkPolicies` (fixed bug) + Back/Forward history |
| `T3-09` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:97` | `test_t3_09_namespace_ctrl_click_search_sort_columns_tier1_tier2_persistence` | `F03, F24, F26` | `NamespaceSelectFilter` `Ctrl+Click` + `SearchInput` + Sort + Column visibility -> Tier 1 & Tier 2 persistence |
| `T3-10` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:230` | `test_t3_10_pod_drawer_cross_links_inline_port_forward_lifecycle` | `F14, F24, F26, F28, F32` | Pod Details drawer -> cross-links -> inline `PortForwardDialog` -> Port Forwarding lifecycle |
| `T3-11` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:330` | `test_t3_11_deployment_scale_restart_watch_modified_overview_donut` | `F12, F13, F25, F26, F32` | Deployment Scale & Restart -> Watch `MODIFIED` -> Live table & Workloads Overview donut update |
| `T3-12` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:467` | `test_t3_12_configmap_secret_reveal_edit_resource_dock_rfc6902_patch` | `F13, F27, F33` | ConfigMap inline edit + Secret base64 reveal/edit + Edit Resource Dock RFC 6902 patch & `edit-resource-version` |
| `T3-13` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:608` | `test_t3_13_multiselect_bulk_delete_fab_confirm_truncation_watch_deleted` | `F12, F13, F24, F32` | Multi-select checkboxes + Bulk delete FAB + `ConfirmDialog` >5 truncation -> Watch `DELETED` removes rows |
| `T3-14` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:693` | `test_t3_14_create_resource_dock_templates_multidoc_toast_opens_drawer` | `F06, F08, F13, F24, F33` | Create Resource Dock (built-in + user template, multi-doc YAML) -> Success toast click -> Opens object Drawer |
| `T3-15` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:773` | `test_t3_15_pod_logs_trigger_container_previous_timestamps_scroll500_search_download` | `F08, F13, F26, F33` | Pod Logs trigger -> Container switch + Previous + Timestamps + Scroll +500 + Search + Download |
| `T3-16` | `tests/e2e/tier3/test_views_drawer_dock_interactions.py:913` | `test_t3_16_layered_escape_priority_and_dock_shortcuts` | `F21, F22, F24, F32, F33` | Layered Escape priority (Dialog -> SearchInput -> Command Palette -> Drawer -> SettingLayout) + Dock shortcuts |
| `T3-17` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:94` | `test_t3_17_custom_helm_repo_auth_tls_deprecated_disabled_install_show_notes` | `F16, F21, F30, F32, F33` | `AddCustomHelmRepoDialog` (Auth+TLS) -> Helm Charts (deprecated disabled) -> Install Chart Dock -> Show Notes |
| `T3-18` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:198` | `test_t3_18_helm_secret_watch_release_drawer_values_upgrade_rollback` | `F12, F16, F30, F32, F33` | `helm.sh/release.v1` watch reactivity -> `ReleaseDetailsDrawer` values edit -> Upgrade Chart -> Rollback dialog |
| `T3-19` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:301` | `test_t3_19_release_details_drawer_managed_resources_link_opens_object_drawer` | `F16, F24, F30` | `ReleaseDetailsDrawer` grouped managed resources -> Click link -> Opens `KubeObjectDetails` Drawer |
| `T3-20` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:372` | `test_t3_20_crd_dynamic_sidebar_jsonpath_printer_columns_unserved_warning` | `F11, F13, F23, F31` | CRD registration -> Dynamic sidebar group (`\u200b.`) -> JSONPath printer columns -> Unserved version warning |
| `T3-21` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:453` | `test_t3_21_prometheus_autodetect_overview_overlimit_12_resource_drawers` | `F15, F25` | Prometheus auto-detection (`lens`/`helm`/`operator`) -> Overview charts + Over-limit warning + 12 resource metrics drawers |
| `T3-22` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:575` | `test_t3_22_entity_hidden_metrics_prometheus_flaky500_vs_http400` | `F15, F21, F25` | Entity Settings `hiddenMetrics` (`Hide all`/`Reset`) + Prometheus `flaky_500` 5x retry vs `http_400` no-retry |
| `T3-23` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:714` | `test_t3_23_entity_node_shell_image_secret_spawn_cleanup_cordon_drain` | `F13, F17, F18, F21, F26, F32, F33` | Entity Settings Node Shell image/secret -> Spawns `node-shell-<uuid>` + cleanup on close + Node Cordon/Drain |
| `T3-24` | `tests/e2e/tier3/test_helm_crd_metrics_interactions.py:867` | `test_t3_24_hnc_tree_anchor_first_delete_sa_kubeconfig_valid_and_404` | `F13, F29, F31, F32` | HNC namespace tree + anchor-first delete + ServiceAccount `KubeConfigDialog` valid & 404 |

### 4.2 Tier 4 Real-World End-User Scenarios (`18` Scenarios Across 3 Modules)

| ID | File:Line | Method Name | Features | Summary |
|---|---|---|---|---|
| `S1` | `tests/e2e/tier4/test_workflows_lifecycle.py:124` | `test_s01_cold_start_welcome_catalog_paste_kubeconfig_pin_connect` | `F01, F04, F09, F10, F19, F20, F23` | Cold start -> Welcome -> Catalog -> paste multi-context kubeconfig -> pin & connect |
| `S2` | `tests/e2e/tier4/test_workflows_lifecycle.py:237` | `test_s02_multi_cluster_switching_multi_hotbar_restart_persistence` | `F03, F05, F09, F10, F19` | Multi-cluster switching, multi-hotbar restack/guards & restart persistence |
| `S3` | `tests/e2e/tier4/test_workflows_lifecycle.py:419` | `test_s03_rbac_restricted_user_403_ssrr_sidebar_pruning_workloads_fallback` | `F10, F11, F21, F23` | RBAC-restricted user (403 namespaces, SSRR sidebar pruning, `/workloads` fallback) |
| `S4` | `tests/e2e/tier4/test_workflows_lifecycle.py:538` | `test_s04_preferences_all_6_tabs_dark_light_x11_audit_restart_persistence` | `F02, F03, F19, F21, F34` | Full Preferences 6 tabs, Dark↔Light X11 pixel audit & restart persistence |
| `S5` | `tests/e2e/tier4/test_workflows_lifecycle.py:659` | `test_s05_extension_lifecycle_all_5_hooks_incompatible_enable_label_uninstall` | `F04, F06, F07, F08, F19, F21` | Extension `.tgz` install, all 5 hooks, `^99.0.0` incompatible guard, `"Enable"` label, uninstall |
| `S6` | `tests/e2e/tier4/test_workflows_lifecycle.py:765` | `test_s06_safe_cluster_deletion_and_corrupt_tier1_tier2_storage_recovery` | `F03, F05, F09, F20, F32` | Safe cluster deletion (`current-context` reassignment & file rewrite) + corrupt Tier 1/2 recovery |
| `S7` | `tests/e2e/tier4/test_workflows_operations.py:118` | `test_s07_workload_incident_triage_issues_drawer_pod_logs_evict` | `F12, F13, F24, F25, F26, F33` | Incident triage `ClusterIssues` -> Pod details -> Pod Logs (search/ts/prev/+500/download) -> Evict |
| `S8` | `tests/e2e/tier4/test_workflows_operations.py:271` | `test_s08_full_workload_lifecycle_templates_create_scale_restart_edit_cronjob_bulk_delete` | `F06, F13, F24, F26, F32, F33` | Workload lifecycle (templates -> multi-doc create -> high-scale -> restart -> RFC 6902 edit -> CronJob -> bulk delete) |
| `S9` | `tests/e2e/tier4/test_workflows_operations.py:536` | `test_s09_config_and_secrets_all_12_views_reveal_invalid_guard_quotas` | `F13, F27, F32` | All 12 Config views (Secret base64 reveal/invalid guard, ConfigMap inline save, Quotas, VPA/HPA/Webhooks) |
| `S10` | `tests/e2e/tier4/test_workflows_operations.py:692` | `test_s10_networking_all_6_views_ingressclass_default_port_forwards_autorestart` | `F13, F14, F28, F32` | All 6 Network views, IngressClass Set as default & auto-restarting Pod/Service Port Forwards |
| `S11` | `tests/e2e/tier4/test_workflows_operations.py:871` | `test_s11_storage_hnc_subnamespaces_anchor_delete_access_control_sa_kubeconfig` | `F13, F29, F31, F32` | Storage (PVC/PV/SC), HNC tree & anchor-first delete, Access Control (6 views, SA kubeconfig & 404) |
| `S12` | `tests/e2e/tier4/test_workflows_operations.py:1085` | `test_s12_full_helm_lifecycle_auth_tls_repo_deprecated_install_upgrade_rollback_uninstall` | `F16, F21, F30, F32, F33` | Full Helm lifecycle against auth+TLS `MockHelmRepoServer` (add repo, deprecated guard, install, notes, upgrade, rollback, uninstall) |
| `S13` | `tests/e2e/tier4/test_workflows_operations.py:1235` | `test_s13_custom_resources_dynamic_sidebar_jsonpath_crud_unserved_warning` | `F11, F13, F23, F31` | CRDs & dynamic JSONPath CRUD (dynamic sidebar, `priority=0/1` columns, `served: false` warning) |
| `S14` | `tests/e2e/tier4/test_workflows_operations.py:1406` | `test_s14_multi_provider_prometheus_all_5_providers_overlimit_hidden_retry_policy` | `F15, F21, F25` | All 5 Prometheus providers, overview switchers, over-limit warning, `hiddenMetrics`, `flaky_500` vs `http_400` |
| `S15` | `tests/e2e/tier4/test_workflows_operations.py:1596` | `test_s15_cluster_terminal_isolated_kubeconfig_5k_cap_node_shell_cordon_drain` | `F10, F13, F17, F18, F21, F26, F32, F33` | Cluster Terminal (isolated `KUBECONFIG`, 5k cap, restart), Node Shell `nsenter` cleanup & Node Cordon/Drain |
| `S16` | `tests/e2e/tier4/test_workflows_operations.py:1789` | `test_s16_keyboard_only_power_user_palette_shortcuts_escape_deeplinks_theme_410_recovery` | `F02, F08, F12, F22, F23, F24, F33, F34` | Keyboard-only power-user (Command Palette 29 cmds, shortcuts, layered `Escape`, Dark↔Light X11 toggle, `lens://`, `410 Gone` recovery) |
| `S17` | `tests/e2e/tier4/test_rss_stress_and_k3d.py:151` | `test_s17_release_rss_stress_and_leak_gate` | `F01, F12, F17, F33, F34` | **MANDATORY HARD GATE**: clean `--release` `< 500 MB` `VmRSS` & `VmHWM` heavy-load `>= 5,000`-object stress & leak gate |
| `S18` | `tests/e2e/tier4/test_rss_stress_and_k3d.py:337` | `test_s18_optional_live_k3d_cluster_smoke` | `F10, F13, F16, F17, F34` | **OPTIONAL LIVE SMOKE**: live `k3d` real Kubernetes cluster smoke (sole test permitted to skip when `k3d`/Docker unavailable or `KUBE_HORIZON_SKIP_K3D=1`) |

---

## 5. Mandatory Production Release `< 500 MB` RSS Acceptance Gate (`S17`) & Optional `k3d` Smoke (`S18`)

### 5.1 Build & Invocation

```bash
# Build CLEAN production release binary (MUST NOT enable --features driver!)
cargo build --release -p kh-app

# Run mandatory S17 release RSS gate (default 35s sustained sampling)
./tests/e2e/run_e2e.sh --tier 4 -k s17

# Optional extended 60s soak
KUBE_HORIZON_RSS_DURATION_SECS=60 ./tests/e2e/run_e2e.sh --tier 4 -k s17
```

### 5.2 Clean Production ELF & Isolation Enforcement (`tests/e2e/harness/rss_gate.py`)
- Resolves `KUBE_HORIZON_RELEASE_BIN` (default `target/release/kube-horizon`); fails loudly (`AssertionError`) if missing or non-executable.
- `verify_clean_release_binary()` statically enforces:
  1. Regular executable file starting with ELF magic `b"\x7fELF"`.
  2. Neither raw path nor resolved symlink path resides under `/debug/`.
  3. Chunk-overlapped binary scan confirms **zero** occurrences of forbidden driver markers: `b"gpui-kit-driver"`, `b"gpui-kit driver:"`, and `b"GPUI_KIT_DRIVER_SIZE"`.
- `run_release_rss_gate()` strips **all** `GPUI_KIT_DRIVER*` environment variables, launches on `DISPLAY=:99` + `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json` with `stdin=DEVNULL`, and passes `--config-dir`, `--kubeconfig`, `--disable-default-kube-sync`, and `--open-url lens://app/cluster/<cid>`.

### 5.3 High-Load Workload, Kernel Thresholds & Anti-Tautology Proof (`test_rss_stress_and_k3d.py`)
- **Dataset**: `MockK8sServer.seed_high_load(total_objects=5200, include_managed_fields=True)` seeds exact `5,200` objects (`>= 5,000`) across 10 namespaces + 20 nodes with realistic `FieldsV1` `metadata.managedFields` and `kubectl.kubernetes.io/last-applied-configuration` JSON bloat, plus `2,000` ANSI log lines on `default/web-app-0:app`.
- **Active Multi-Tab Stress**: Pre-seeds `lens-cluster-store.json` + Tier 2 `lens-local-storage/<cid>.json` with an open 3-tab Dock (`terminal`, `pod-logs`, `edit-resource`) and runs a 4 Hz (`0.25s`) background daemon emitting bloated `MODIFIED` Pod & `ADDED`/`MODIFIED` Event watch events throughout sampling.
- **Hard Kernel Thresholds** (sampled directly from `/proc/<pid>/status` + `/proc/<pid>/smaps_rollup` for `35.0s` default / `1.0s` interval):
  - Process remains alive for full sampling window (`> 0` samples).
  - **`max_rss_kb < 512,000` kB** (`< 500 MiB`, strict `<`, `VmRSS`).
  - **`max_hwm_kb < 512,000` kB** (`< 500 MiB`, strict `<`, `VmHWM`).
  - **Steady-State OLS Leak Slope `<= 512.0` kB/s** (`compute_leak_slope_kb_per_sec()` over post-warmup samples).
  - On any failure while alive, dumps the **top 15 `/proc/<pid>/smaps` VMA mappings** (`Rss`, `Pss`, `Private_Dirty`, address, mapping) + last 30 lines of `stderr` inside the `AssertionError`.
- **Anti-Tautology Server Ingestion Proof**: Asserts `len(srv.recorded_requests) > 0`, `any(r.status_code == 200 and "/pods" in r.path)`, AND `any(r.status_code == 200 and ("/nodes" in r.path or "/events" in r.path))`.

### 5.4 Optional Live `k3d` Cluster Smoke (`S18`)
- **Sole Skippable Test**: `_find_unauthorized_skips()` rejects ANY skipped test in Tiers 1–3 AND rejects ANY skipped test in Tier 4 whose method name is not `test_s18_optional_live_k3d_cluster_smoke` (so `S17` or `S1`–`S16` can NEVER skip silently).
- **Skip Rules**: Skips cleanly only if `KUBE_HORIZON_SKIP_K3D=1`, `k3d`/`docker` is unavailable or `docker info` fails, or `k3d cluster create` fails; calls `resolve_driver_binary()` **before** creating a `k3d` cluster so missing driver binaries still fail loudly (`AssertionError`). Always deletes ephemeral clusters in `finally`.

---

## 6. Holistic Harness, Live `helm` Protobuf Compatibility & Anti-Tautology Verification Proof

### 6.1 `./tests/e2e/run_e2e.sh --self-test --strict-coverage` (Post-Edit Result: `exit 0`)

All 7 harness self-test stages + strict coverage audit passed (`exit 0`):
1. **Stage 1**: All 29 Python files compiled cleanly (`py_compile`), `@e2e_test` decorator validation & custom `base_dir` discovery passed.
2. **Stage 2 (`MockK8sServer`)**: All 43 built-in K8s kinds, 2-cert OpenSSL TLS + SANs, **OpenAPI v3** (`/openapi/v3`, `/openapi/v3/api/v1`, `/openapi/v3/apis/apps/v1` `200`, unknown group `404`), **OpenAPI v2** (protobuf `application/octet-stream` `b"\x0a\x032.0"` + JSON `swagger: "2.0"`), **Kubernetes protobuf wire decoder** (`decode_k8s_protobuf` for `Secret` incl. write-only `stringData` merge, `ConfigMap`, `Namespace`, `runtime.Unknown` JSON passthrough, and `400` on 8 malformed protobuf payloads), Watch NDJSON + `410`/`401`/`404`/`500`, RFC 6902/7396/SMP/SSA patches, RBAC SSAR/SSRR, Pod Logs/WS, all 5 Prometheus providers, and `seed_high_load(5200)` passed.
3. **Stage 3 (`fixtures` + Live `helm v3.22.2` Lifecycle)**: `IsolatedTestEnv`, pure-stdlib `dump_yaml` (Ruby YAML round-trip verified), kubeconfigs + live exec helper script, Tier 1/2 stores, extensions `.tgz`, TLS+BasicAuth `MockHelmRepoServer`, AND **full live `helm v3.22.2` 8-step lifecycle** (`repo add` -> `repo update` -> `install self-rel e2e-self/sample-app --version 1.0.0 -n default` -> `list -o json` -> `upgrade --version 1.1.0 --set replicaCount=3` -> `history -o json` -> `rollback 1` -> `uninstall`) against TLS+Auth `MockK8sServer` all passed `rc=0`, verifying raw `b"k8s\x00"` `application/vnd.kubernetes.protobuf` `POST`/`PUT` release Secrets (`v1`–`v3`) and chart `ConfigMap`/`Service`/`Deployment` mutation, rollback, and deletion.
4. **Stage 4**: `KubeHorizonDriver` verified exact `gpui-kit 1.1.0` stdin/stdout JSON protocol (echo double confined strictly to `self_test.py`).
5. **Stage 5**: Live X11 `:99` capture (`Xlib + PIL`) & Lens Dark/Light visual assertions passed.
6. **Stage 6**: `rss_gate.py` `/proc/<pid>/status` + `smaps_rollup` parser, OLS leak slope math, smaps diagnostics, and clean ELF non-driver checks passed.
7. **Stage 7**: Missing-binary fail-loud resolvers, Tier 4 non-`S18` skip guardrail, case-insensitive `-k` filter parity, and live Tier 1 missing-binary `AssertionError` verification passed.
8. **Strict Coverage Audit**: `450` tests (`204` T1, `204` T2, `24` T3, `18` T4), `34/34` features covered in ALL 4 tiers (`6/feature` T1/T2, `>= 1/feature` T3/T4), `0` untagged, `0` mismatched, `0` import errors, `0` duplicate method names -> `STRICT COVERAGE CHECK PASSED`.

### 6.2 Anti-Tautology Missing-Binary Fail-Loud & Runner Parity Proof

- **Full 4-Tier Missing-Binary Run** (`KUBE_HORIZON_BIN=/nonexistent/kube-horizon KUBE_HORIZON_RELEASE_BIN=/nonexistent/kube-horizon KUBE_HORIZON_SKIP_K3D=1`):
  - **Tier 1**: `204` ran -> `0` passed, **`204` `AssertionError` failures**, `0` errors, `0` skipped (`exit 1`)
  - **Tier 2**: `204` ran -> `0` passed, **`204` `AssertionError` failures**, `0` errors, `0` skipped (`exit 1`)
  - **Tier 3**: `24` ran -> `0` passed, **`24` `AssertionError` failures**, `0` errors, `0` skipped (`exit 1`)
  - **Tier 4**: `18` ran -> `0` passed, **`17` `AssertionError` failures** (including mandatory `S17`), `0` errors, **`1` permitted `S18` skip** (`exit 1`)
  - **Total**: **`450` executed, `0` passes, `449` clean `AssertionError` failures, `0` errors, `1` permitted `S18` skip**.
- **Runner Parity & Guardrails Verified Post-Edit**:
  - `--tier 3 --list -k T3_01` and `--tier 3 -k T3_01` both match the exact same 1 test (`T3-01`); `--tier 3 --list -k F15` and `--tier 3 -k F15` both match the exact same 2 tests (`T3-21`, `T3-22`).
  - `--tier all -k rss` runs matching tests in Tiers 1 (`2`), 2 (`3`), and 4 (`2`), cleanly skips empty Tier 3 with an informative notice, and does NOT falsely fail Tier 3.
  - `--tier all -k zz_nonexistent_pattern_xyz` exits `1` on `0` total matches across all 4 tiers.
  - Conflicting CLI flags (`--self-test --list`, `--self-test --tier 1`, `--self-test -k foo`, `--strict-coverage` without `--self-test`) all exit `2` cleanly.

---

## 7. External Contracts & Prerequisites for M7 Implementation Integration

### 7.1 Dual Binary Build & Runtime Graphics / Driver Environment
1. **Driver Build (Functional & GUI E2E Tiers 1–4)**:
   ```bash
   cargo build -p kh-app --features driver
   # Binary: target/debug/kube-horizon (override: KUBE_HORIZON_BIN)
   ```
2. **Clean Production Release Build (`S17` `< 500 MB` RSS Gate & Release Contract Tests)**:
   ```bash
   cargo build --release -p kh-app
   # Binary: target/release/kube-horizon (override: KUBE_HORIZON_RELEASE_BIN)
   # MUST omit --features driver (zero gpui-kit-driver / gpui-kit driver: / GPUI_KIT_DRIVER_SIZE markers)
   ```
3. **Runtime Graphics & `gpui-kit 1.1.0` Wire Protocol**:
   - `DISPLAY=:99`, `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json`, `GPUI_KIT_DRIVER=stdin`, `GPUI_KIT_DRIVER_SIZE=1280x800`.
   - Plain-text single-line stdin commands (`windows`, `target`, `find`, `click`, `type "<escaped>"`, `key <combo>`, `wait <ms>`, `frame <n>`, `resize <w> <h>`, `appearance <dark|light>`, `quit`) returning single-line JSON replies (`{"ok":true,...}` / `{"ok":false,"error":"..."}`).
   - **Linux Trap Awareness**: On Linux, any `ok:false` reply causes `gpui-kit` to exit `1` on `quit`, and the `screenshot` driver verb is unsupported. `KubeHorizonDriver` polls safely with `find` and captures X11 frames directly via `Xlib + PIL`.

### 7.2 CLI Flag Contract (`PROJECT.md § Interface Contracts 1`)
- `--version`: prints exact `kube-horizon 0.1.0 (OpenLens 6.5.0 parity)` to stdout and exits `0`.
- `--help`: prints usage documenting `--config-dir`, `--kubeconfig`, `--disable-default-kube-sync`, `--open-url`, `--version`, `--help` and exits `0`.
- `--config-dir <PATH>` / `KUBE_HORIZON_CONFIG_DIR`: isolates all persistent stores, `kubeconfigs/`, `extensions/`, and `lens-local-storage/` (must also work via env var alone).
- `--kubeconfig <PATH>` / `KUBECONFIG`: additional kubeconfig file or directory to sync on startup.
- `--disable-default-kube-sync` / `KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC=1`: disables `~/.kube` sync/watch during isolated runs.
- `--open-url <lens://app/...>`: dispatches deep-link route immediately on launch.
- Unknown CLI flags or flags missing values must exit non-zero with diagnostic `stderr`.

### 7.3 `accesskit-0.25.2` Roles, Modal vs Drawer Disambiguation & Row Action Conventions
- **Valid Roles Only** (`0` `role:textbox` or `role:statictext` across all 450 tests):
  - Inputs: `role:textinput`, `role:multilinetextinput`, `role:searchinput`, `role:numberinput`, `role:spinbutton`, `role:passwordinput`, `role:urlinput`, `role:emailinput`, `role:editablecombobox`
  - Dialogs & Drawers: `role:alertdialog` (`ConfirmDialog` / `AlertDialog`), `role:dialog` (standard dialogs and `gpui_component::Sheet` Drawer)
  - Tables: `role:cell`, `role:gridcell` (`gpui-component 1.1.0` `DataTable`), `role:row`, `role:columnheader`, `role:listitem`, `role:treeitem`
  - Controls & Text: `role:button`, `role:tab`, `role:menuitem`, `role:menuitemcheckbox`, `role:listboxoption`, `role:combobox`, `role:checkbox`, `role:switch`, `role:link`, `role:label`, `role:textrun`, `role:heading`, `role:paragraph`, `role:code`, `role:note`, `role:log`, `role:status`, `role:alert`, `role:tooltip`, `role:genericcontainer`
- **Drawer vs Modal Disambiguation**: Right-side Details Drawer (`gpui_component::Sheet`) exposes `"sheet-content"` in its element `path` (or right-edge tall bounds); modals expose `role:alertdialog` or non-sheet `role:dialog` inside `dialog-host`.
- **Row Action Menus**: Every KubeObject / Catalog row exposes a trailing 3-dot `<KubeObjectMenu>` `role:button` aligned on the row (`abs(by - row_cy) <= 22px`, `bx > row_cx`); right-click is reserved for Hotbar slots and Dock `role:tab`s.

### 7.4 Required Semantic Accessibility Labels (`PROJECT.md:171–177`)
- **TopBar (`40px`)**: `Home`, `Back`, `Forward`, `Application Menu`
- **Hotbar (`75px`)**: `Hotbar Slot 1`..`Hotbar Slot 12`, `Previous Hotbar`, `Next Hotbar`, `Hotbar Switcher`
- **Welcome & Catalog**: `Browse Clusters in Catalog`, `Browse`, `Web Links`, `Clusters`, `General`, `Add`, `Search Catalog`
- **Sidebar (All 43 Appendix A Labels + Dynamic CRD Groups)**:
  - `Cluster`, `Nodes`
  - `Workloads` -> `Overview`, `Pods`, `Deployments`, `Daemon Sets`, `Stateful Sets`, `Replica Sets`, `Replication Controllers`, `Jobs`, `Cron Jobs`
  - `Config` -> `Config Maps`, `Secrets`, `Resource Quotas`, `Limit Ranges`, `Horizontal Pod Autoscalers`, `Vertical Pod Autoscalers`, `Pod Disruption Budgets`, `Priority Classes`, `Runtime Classes`, `Leases`, `Mutating Webhook Configs`, `Validating Webhook Configs`
  - `Network` -> `Services`, `Endpoints`, `Ingresses`, `Ingress Classes`, `Network Policies`, `Port Forwarding`
  - `Storage` -> `Persistent Volume Claims`, `Persistent Volumes`, `Storage Classes`
  - `Namespaces`, `Events`
  - `Helm` -> `Charts`, `Releases`
  - `Access Control` -> `Service Accounts`, `Cluster Roles`, `Roles`, `Cluster Role Bindings`, `Role Bindings`, `Pod Security Policies`
  - `Custom Resources` -> `Definitions` + dynamic CRD groups (optional `\u200b` before `.`)
- **Common Controls, Drawers, Dock & Dialogs**: `Search`, `Namespace Filter`, `All Namespaces`, `Close Drawer`, `Copy Title`, `Open Dock`, `Close Dock`, `New Dock Tab`, `Close Tab`, `Command Palette`, `Preferences`, `Extensions`, `Terminal session`, `Create resource`, `Select Template`, `YAML Editor`, `Search logs`, `Show previous terminated container`, `Desired number of replicas`, `Local port`, `Delete Context`, `Select new context...`, `Release Name`, `Helm repo name`, `Helm repo URL`, `CA file`, `Extension path or URL`, `Install Extension`, `Save`, `Save & Close`, `Upgrade & Close`, `Update`, `Create`, `Install`, `Uninstall`, `Delete`, `Remove`, `Confirm`, `Cancel`, `Remove selected items`, `Color Theme` (`Dark`, `Light`).

### 7.5 Isolated `<config_dir>` Tier 1 / Tier 2 Store Layout
```text
<config_dir>/                          # --config-dir / KUBE_HORIZON_CONFIG_DIR
├── lens-user-store.json               # Tier 1: user preferences (19 prefs + hiddenTableColumns + updateChannel)
├── lens-hotbar-store.json             # Tier 1: multi-hotbar definitions (12 slots/hotbar)
├── lens-cluster-store.json            # Tier 1: clusters & per-cluster preferences (md5(realpath:ctx))
├── lens-weblink-store.json            # Tier 1: built-in (6) + user/extension catalog WebLinks
├── lens-extensions.json               # Tier 1: installed extensions state (enabled/disabled/incompatible)
├── window-state.json                  # Tier 1: window bounds (or window-state-for-main.json)
├── kubeconfigs/                       # Standalone 0o600 pasted kubeconfigs
├── extensions/                        # Installed native extension directories
└── lens-local-storage/                # Tier 2: per-scope JSON (<app|cluster_id>.json)
    ├── app.json                       # e.g. catalog-previous-active-tab
    └── <cluster_id>.json              # sidebar, drawer, dock, table_settings, selected_namespaces,
                                       # item_list_layout, cluster_overview, port_forwards, pod_logs,
                                       # edit_resource_store, create_resource, install_chart, upgrade_chart
$HOME/.k8slens/templates/              # User Create-Resource YAML/JSON templates (+ 21 built-ins incl. DeamonSet.yaml)
```

### 7.6 `lens://` Deep-Link Routes Expected by the Suite
- `lens://app/` and `lens://app/landing`
- `lens://app/landing/view/entity.k8slens.dev/KubernetesCluster`
- `lens://app/landing/view/entity.k8slens.dev/WebLink`
- `lens://app/landing/view/entity.k8slens.dev/General`
- `lens://app/cluster/<cluster_id>` (plus unknown cluster ID graceful fallback)
- `lens://app/entity/<entity_id>/settings` (plus unknown entity ID graceful fallback)
- `lens://app/preferences` and `?highlight=app|proxy|kubernetes|editor|terminal`
- `lens://app/extensions`
- Invalid/unknown `lens://app/...` routes must surface a graceful toast/fallback without crashing.
