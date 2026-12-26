"""Tier 4 Real-World End-User Scenarios: Lifecycle, Preferences, Extensions & Recovery (S1 to S6).

Zero skips are permitted in S1-S6. Every scenario exercises the real compiled
``kube-horizon`` binary via ``KubeHorizonDriver`` (and ``run_cli``) against isolated
``MockK8sServer`` and ``IsolatedTestEnv`` fixtures.
"""

from __future__ import annotations

import json
import os
import re
import stat
import unittest
from typing import Any

from tests.e2e.harness import (
    DEFAULT_WEBLINKS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    build_extension_tgz,
    cluster_id_for,
    dump_yaml,
    e2e_test,
    run_cli,
)
from tests.e2e.tier4 import (
    assert_absent,
    assert_disabled,
    click_dialog_option,
    click_dropdown_option,
    connect_cluster_via_catalog,
    open_row_menu,
    open_sidebar_view,
    poll_until,
    wait_for_text_containing,
    wait_for_tier1_store,
)


def _find_cluster_record(store: Any, cluster_id: str) -> dict[str, Any] | None:
    if not isinstance(store, dict):
        return None
    clusters = store.get("clusters") or []
    if isinstance(clusters, dict):
        rec = clusters.get(cluster_id)
        return rec if isinstance(rec, dict) else None
    for entry in clusters:
        if isinstance(entry, dict) and entry.get("id") == cluster_id:
            return entry
    return None


def _hotbar_contains_uid(store: Any, uid: str) -> bool:
    if not isinstance(store, dict):
        return False
    for hb in store.get("hotbars") or []:
        if not isinstance(hb, dict):
            continue
        for item in hb.get("items") or []:
            if not isinstance(item, dict):
                continue
            entity = item.get("entity")
            if isinstance(entity, dict) and entity.get("uid") == uid:
                return True
            if item.get("uid") == uid:
                return True
    return False


def _build_multi_context_yaml(
    srv_a: MockK8sServer,
    srv_b: MockK8sServer,
    ctx_a: str = "ctx-alpha",
    ctx_b: str = "ctx-beta",
) -> str:
    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": ctx_a,
        "clusters": [
            {
                "name": f"{ctx_a}-cluster",
                "cluster": {
                    "server": srv_a.url,
                    "certificate-authority-data": srv_a.ca_cert_b64,
                },
            },
            {
                "name": f"{ctx_b}-cluster",
                "cluster": {
                    "server": srv_b.url,
                    "certificate-authority-data": srv_b.ca_cert_b64,
                },
            },
        ],
        "contexts": [
            {
                "name": ctx_a,
                "context": {"cluster": f"{ctx_a}-cluster", "user": f"{ctx_a}-user"},
            },
            {
                "name": ctx_b,
                "context": {"cluster": f"{ctx_b}-cluster", "user": f"{ctx_b}-user"},
            },
        ],
        "users": [
            {"name": f"{ctx_a}-user", "user": {"token": srv_a.token}},
            {"name": f"{ctx_b}-user", "user": {"token": srv_b.token}},
        ],
    }
    return dump_yaml(doc)


class TestWorkflowsLifecycle(unittest.TestCase):
    """Tier 4 real-world lifecycle workflows S1 through S6."""

    @e2e_test(
        tier=4,
        features=["F01", "F04", "F09", "F10", "F19", "F20", "F23"],
        summary="S1: Cold start -> Welcome -> Catalog -> paste multi-context kubeconfig -> pin & connect",
    )
    def test_s01_cold_start_welcome_catalog_paste_kubeconfig_pin_connect(self) -> None:
        with (
            MockK8sServer(use_tls=True, git_version="v1.31.2+k3s1") as srv_a,
            MockK8sServer(use_tls=True, git_version="v1.30.4-eks-a1b2c3") as srv_b,
            IsolatedTestEnv() as env,
        ):
            srv_a.seed_default_cluster()
            srv_b.seed_default_cluster()

            # 1. Verify CLI --version & --help external contract (F01).
            ver_res = run_cli(["--version"], env_overrides=env.app_env())
            self.assertEqual(ver_res.returncode, 0, f"--version failed: {ver_res.stderr}")
            self.assertIn("kube-horizon 0.1.0", ver_res.stdout)
            self.assertIn("OpenLens 6.5.0", ver_res.stdout)

            help_res = run_cli(["--help"], env_overrides=env.app_env())
            self.assertEqual(help_res.returncode, 0, f"--help failed: {help_res.stderr}")
            for flag in ("--config-dir", "--kubeconfig", "--disable-default-kube-sync", "--open-url"):
                self.assertIn(flag, help_res.stdout)

            pasted_yaml = _build_multi_context_yaml(srv_a, srv_b, "ctx-alpha", "ctx-beta")

            # 2. Cold launch on empty --config-dir -> Welcome screen & root shell chrome.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.wait_for('label:"Browse Clusters in Catalog"', timeout=15.0)
                driver.wait_for('label:"Application Menu"')
                driver.wait_for('label:"Hotbar Slot 1"')
                driver.wait_for('label:"Hotbar Slot 12"')

                img_welcome = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_welcome)

                # 3. Catalog categories: Web Links (6 pre-seeded), General, Clusters (empty).
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Web Links" nth=0')
                for wl in DEFAULT_WEBLINKS:
                    driver.wait_for(f'label:"{wl["name"]}"')

                driver.click('label:"General" nth=0')
                driver.wait_for('label:"Catalog"')
                driver.wait_for('label:"Welcome Page"')

                driver.click('label:"Clusters" nth=0')

                # 4. SpeedDial '+' -> Add from kubeconfig -> paste 2-context YAML -> "Add clusters".
                driver.click('label:"Add" nth=0')
                driver.click('label:"Add from kubeconfig" nth=0')
                driver.wait_for('label:"Add clusters"')
                driver.click('label:"Kubeconfig Editor" nth=0')
                driver.type_text(pasted_yaml)
                driver.click('label:"Add clusters" nth=0')

                # 5. Standalone 0o600 kubeconfig saved under <config_dir>/kubeconfigs/ (NOT ~/.kube/config).
                saved_files = poll_until(
                    lambda: [p for p in env.internal_kubeconfigs_dir.iterdir() if p.is_file()],
                    timeout=12.0,
                    description="standalone kubeconfig file inside <config_dir>/kubeconfigs/",
                )
                self.assertEqual(len(saved_files), 1)
                saved_path = saved_files[0]
                mode = stat.S_IMODE(os.stat(saved_path).st_mode)
                self.assertEqual(mode, 0o600, f"Expected 0o600 permissions, got {oct(mode)}")
                self.assertFalse((env.home_dir / ".kube" / "config").exists())

                id_alpha = cluster_id_for(saved_path, "ctx-alpha")
                id_beta = cluster_id_for(saved_path, "ctx-beta")

                # 6. Both contexts visible in Catalog -> pin ctx-alpha -> connect & verify live traffic.
                driver.wait_for('label:"ctx-alpha"', timeout=15.0)
                driver.wait_for('label:"ctx-beta"')

                open_row_menu(driver, "ctx-alpha")
                driver.click('label:"Add to Hotbar"')
                wait_for_tier1_store(
                    env,
                    "lens-hotbar-store.json",
                    lambda s: _hotbar_contains_uid(s, id_alpha),
                    description="ctx-alpha pinned in lens-hotbar-store.json",
                )

                driver.click('label:"Hotbar Slot 3" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                driver.wait_for('label:"Workloads"')

                poll_until(
                    lambda: (
                        len(srv_a.get_requests("GET", "/version")) > 0
                        and len(srv_a.get_requests("GET", "/api/v1/nodes")) > 0
                    ),
                    timeout=15.0,
                    description="authentic HTTPS /version and /nodes traffic on srv_a",
                )
                driver.quit()

            cluster_store = wait_for_tier1_store(
                env,
                "lens-cluster-store.json",
                lambda s: _find_cluster_record(s, id_alpha) is not None
                and _find_cluster_record(s, id_beta) is not None,
                description="deterministic md5 cluster IDs for ctx-alpha and ctx-beta",
            )
            self.assertIsNotNone(_find_cluster_record(cluster_store, id_alpha))
            self.assertIsNotNone(_find_cluster_record(cluster_store, id_beta))

    @e2e_test(
        tier=4,
        features=["F03", "F05", "F09", "F10", "F19"],
        summary="S2: Multi-cluster switching, multi-hotbar restack/guards & restart persistence",
    )
    def test_s02_multi_cluster_switching_multi_hotbar_restart_persistence(self) -> None:
        with (
            MockK8sServer(use_tls=True, git_version="v1.31.2+k3s1") as srv_1,
            MockK8sServer(use_tls=True, git_version="v1.30.1+rke2r1") as srv_2,
            IsolatedTestEnv() as env,
        ):
            srv_1.seed_default_cluster()
            srv_2.seed_default_cluster()
            srv_1.put_resource(
                "",
                "v1",
                "pods",
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "cluster-one-pod", "namespace": "default"},
                    "spec": {"nodeName": "worker-0", "containers": [{"name": "c", "image": "nginx:1.25"}]},
                    "status": {"phase": "Running"},
                },
                namespace="default",
            )
            srv_2.put_resource(
                "",
                "v1",
                "pods",
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "cluster-two-pod", "namespace": "default"},
                    "spec": {"nodeName": "worker-0", "containers": [{"name": "c", "image": "nginx:1.25"}]},
                    "status": {"phase": "Running"},
                },
                namespace="default",
            )

            kc_path = env.write_kubeconfig(
                "clusters.yaml",
                contexts=[
                    {
                        "name": "cluster-one",
                        "server": srv_1.url,
                        "ca_cert_b64": srv_1.ca_cert_b64,
                        "token": srv_1.token,
                    },
                    {
                        "name": "cluster-two",
                        "server": srv_2.url,
                        "ca_cert_b64": srv_2.ca_cert_b64,
                        "token": srv_2.token,
                    },
                ],
                current_context="cluster-one",
            )
            id_one = cluster_id_for(kc_path, "cluster-one")
            id_two = cluster_id_for(kc_path, "cluster-two")

            # Pre-seed a full 12-slot helper hotbar alongside Default so overflow guard is exercised cleanly.
            full_items = [
                {"entity": {"uid": f"stub-wl-{i}", "name": f"Link {i}"}} for i in range(12)
            ]
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "default",
                    "hotbars": [
                        {
                            "id": "default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog"}},
                                {"entity": {"uid": "welcome-page-entity", "name": "Welcome"}},
                                *([None] * 10),
                            ],
                        },
                        {"id": "full-12", "name": "FullTwelve", "items": full_items},
                    ],
                },
            )

            # Session 1: Pin & switch clusters, create/rename/switch hotbars, verify 12-item overflow guard.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver1:
                driver1.click('label:"Browse Clusters in Catalog"')
                driver1.click('label:"Clusters" nth=0')
                open_row_menu(driver1, "cluster-one")
                driver1.click('label:"Add to Hotbar"')
                open_row_menu(driver1, "cluster-two")
                driver1.click('label:"Add to Hotbar"')

                # Switch cluster-one -> cluster-two and assert isolated pod datasets.
                driver1.click('label:"cluster-one" nth=0')
                driver1.wait_for('label:"Workloads"', timeout=20.0)
                open_sidebar_view(driver1, "Pods", "Workloads")
                driver1.wait_for('label:"cluster-one-pod"', timeout=15.0)
                assert_absent(driver1, 'label:"cluster-two-pod"', timeout=2.0)

                driver1.click('label:"Hotbar Slot 4" nth=0')
                driver1.wait_for('label:"Workloads"', timeout=20.0)
                open_sidebar_view(driver1, "Pods", "Workloads")
                driver1.wait_for('label:"cluster-two-pod"', timeout=15.0)
                assert_absent(driver1, 'label:"cluster-one-pod"', timeout=2.0)

                # Multi-hotbar creation, upstream Remove guard visibility, rename, and navigation.
                driver1.key("ctrl-shift-p")
                driver1.type_text("Hotbar: Add Hotbar")
                driver1.key("enter")
                driver1.type_text("ProdOps")
                driver1.key("enter")

                driver1.key("ctrl-shift-p")
                driver1.type_text("Hotbar: Switch")
                driver1.key("enter")
                driver1.wait_for('label:"Remove hotbar"')
                driver1.key("escape")

                driver1.key("ctrl-shift-p")
                driver1.type_text("Hotbar: Rename")
                driver1.key("enter")
                driver1.key("ctrl-a")
                driver1.type_text("Production")
                driver1.key("enter")

                # Switch to the full 12-slot hotbar and attempt 13th pin -> overflow error toast.
                driver1.click('label:"Previous Hotbar" nth=0')
                driver1.key("ctrl-shift-c")
                driver1.click('label:"Clusters" nth=0')
                open_row_menu(driver1, "cluster-two")
                driver1.click('label:"Add to Hotbar"')
                driver1.wait_for('label:"Cannot have more than 12 items pinned to a hotbar"', timeout=10.0)

                # Switch back to Production hotbar, resize window, and exit cleanly.
                driver1.click('label:"Next Hotbar" nth=0')
                driver1.resize(1360, 860)
                driver1.wait_ms(350)
                driver1.quit()

            self.assertGreater(len(srv_1.get_requests("GET", "/pods")), 0)
            self.assertGreater(len(srv_2.get_requests("GET", "/pods")), 0)

            # Session 2: Cold restart verifies persisted hotbars (12 slots each), rename, and zero duplicate clusters.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver2:
                driver2.wait_for('label:"Hotbar Switcher"', timeout=15.0)
                driver2.click('label:"Hotbar Switcher" nth=0')
                driver2.wait_for('label:"Production"')
                driver2.key("escape")
                driver2.quit()

            hb_store = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hb_store, dict)
            hotbars = (hb_store or {}).get("hotbars") or []
            self.assertGreaterEqual(len(hotbars), 2)
            self.assertTrue(any(h.get("name") == "Production" for h in hotbars))
            for hb in hotbars:
                self.assertEqual(len(hb.get("items") or []), 12, f"Hotbar must keep 12 fixed slots: {hb!r}")

            cluster_store = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cluster_store, dict)
            clusters = (cluster_store or {}).get("clusters")
            if isinstance(clusters, list):
                ids = [c.get("id") for c in clusters if isinstance(c, dict)]
                self.assertEqual(len(ids), len(set(ids)), f"Duplicate cluster IDs across restart: {ids!r}")
            elif isinstance(clusters, dict):
                ids = list(clusters.keys())
            else:
                self.fail(f"Unexpected clusters schema in lens-cluster-store.json: {cluster_store!r}")
            self.assertIn(id_one, ids)
            self.assertIn(id_two, ids)

    @e2e_test(
        tier=4,
        features=["F10", "F11", "F21", "F23"],
        summary="S3: RBAC-restricted user (403 namespaces, SSRR sidebar pruning, /workloads fallback)",
    )
    def test_s03_rbac_restricted_user_403_ssrr_sidebar_pruning_workloads_fallback(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                forbid_list_namespaces=True,
                allowed_rules=[
                    {
                        "verbs": ["get", "list", "watch"],
                        "apiGroups": [""],
                        "resources": ["pods", "configmaps"],
                    },
                    {
                        "verbs": ["get", "list", "watch"],
                        "apiGroups": ["apps"],
                        "resources": ["deployments"],
                    },
                ],
            )
            kc_path = env.write_kubeconfig(
                "restricted.yaml",
                contexts=[
                    {
                        "name": "enterprise-restricted",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "enterprise-restricted")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                driver.click('label:"enterprise-restricted" nth=0')

                poll_until(
                    lambda: (
                        len(srv.get_requests("POST", "selfsubjectaccessreviews")) > 0
                        and any(
                            r.status_code == 403
                            for r in srv.get_requests("GET", "/api/v1/namespaces")
                        )
                    ),
                    timeout=20.0,
                    description="SSAR and HTTP 403 on GET /api/v1/namespaces",
                )

                # Configure accessibleNamespaces via Entity Settings -> Namespace.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "enterprise-restricted")
                driver.click('label:"Settings" nth=0')
                driver.click('label:"Namespace" nth=0')
                driver.click('label:"Accessible Namespaces" nth=0')
                driver.type_text("default")
                driver.key("enter")
                driver.type_text("production")
                driver.key("enter")
                driver.key("escape")

                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and {"default", "production"}.issubset(
                            set(rec.get("accessibleNamespaces") or [])
                        )
                    ),
                    description="accessibleNamespaces saved for enterprise-restricted",
                )

                driver.click('label:"enterprise-restricted" nth=0')
                driver.wait_for('label:"Workloads"', timeout=20.0)

                poll_until(
                    lambda: len(srv.get_requests("POST", "selfsubjectrulesreviews")) > 0,
                    timeout=15.0,
                    description="SSRR queries for accessibleNamespaces",
                )

                # Nodes & Access Control denied -> lands on /workloads Overview; Cluster, Nodes & Access Control pruned.
                assert_absent(driver, 'label:"Cluster"')
                assert_absent(driver, 'label:"Nodes"')
                assert_absent(driver, 'label:"Access Control"')
                wait_for_text_containing(driver, "Deployments", timeout=15.0)

                # Expand Config BEFORE asserting Config Maps visible AND Secrets genuinely RBAC-pruned.
                open_sidebar_view(driver, "Config Maps", "Config")
                driver.wait_for('label:"app-config"', timeout=15.0)
                assert_absent(driver, 'label:"Secrets"')

                # Expand Workloads -> verify Pods & Deployments visible and per-namespace pod scoping.
                open_sidebar_view(driver, "Pods", "Workloads")
                driver.wait_for('label:"Deployments"')
                driver.wait_for('label:"web-app-0"', timeout=15.0)
                poll_until(
                    lambda: any(
                        "/api/v1/namespaces/default/pods" in r.path
                        for r in srv.get_requests("GET", "/pods")
                    ),
                    timeout=12.0,
                    description="per-namespace pod requests for default",
                )
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F02", "F03", "F19", "F21", "F34"],
        summary="S4: Full Preferences 6 tabs, Dark<->Light X11 pixel audit & restart persistence",
    )
    def test_s04_preferences_all_6_tabs_dark_light_x11_audit_restart_persistence(self) -> None:
        with IsolatedTestEnv() as env:
            # Session 1: Audit Dark pixels, configure all 6 Preferences tabs, audit Light pixels, exit.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver1:
                driver1.wait_for('label:"Browse Clusters in Catalog"', timeout=15.0)
                driver1.key("ctrl-,")
                for tab in ("App", "Proxy", "Kubernetes", "Editor", "Terminal", "Telemetry"):
                    driver1.wait_for(f'label:"{tab}"')

                driver1.frame(3)
                driver1.wait_ms(300)
                dark_img = driver1.capture_screenshot(crop_to_window=True)
                driver1.assert_non_blank_render(dark_img)
                driver1.assert_theme_palette(dark_img, expected="dark")
                with self.assertRaises(AssertionError):
                    driver1.assert_theme_palette(dark_img, expected="light")

                # Tab 1: App -> switch Dark -> Light + timezone UTC.
                driver1.click('label:"App" nth=0')
                driver1.click('label:"Theme" nth=0')
                driver1.click('label:"Light" nth=0')
                driver1.frame(4)
                driver1.wait_ms(400)

                light_img = driver1.capture_screenshot(crop_to_window=True)
                driver1.assert_non_blank_render(light_img)
                driver1.assert_theme_palette(light_img, expected="light")
                with self.assertRaises(AssertionError):
                    driver1.assert_theme_palette(light_img, expected="dark")

                # Tab 2: Proxy -> HTTP Proxy & Allow untrusted CAs.
                driver1.click('label:"Proxy" nth=0')
                driver1.click('label:"HTTP Proxy" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("http://127.0.0.1:8888")
                driver1.click('label:"Allow untrusted CAs" nth=0')

                # Tab 3: Kubernetes -> verify Kubectl mirrors, Kubeconfig Sync, Helm Charts sections.
                driver1.click('label:"Kubernetes" nth=0')
                driver1.wait_for('label:"Kubectl"')
                driver1.wait_for('label:"Kubeconfig Sync"')
                driver1.wait_for('label:"Helm Charts"')

                # Tab 4: Editor -> Minimap off, Tab size 4, Font size 14, Line numbers relative.
                driver1.click('label:"Editor" nth=0')
                driver1.click('label:"Minimap" nth=0')
                driver1.click('label:"Tab size" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("4")
                driver1.click('label:"Font size" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("14")
                driver1.click('label:"Line numbers" nth=0')
                driver1.click('label:"relative" nth=0')

                # Tab 5: Terminal -> Copy on select, Match Lens Theme, Font size 13.
                driver1.click('label:"Terminal" nth=0')
                driver1.click('label:"Copy on select" nth=0')
                driver1.wait_for('label:"Match Lens Theme"')
                driver1.click('label:"Font size" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("13")

                # Tab 6: Telemetry -> toggle Automatic Error Reporting.
                driver1.click('label:"Telemetry" nth=0')
                driver1.click('label:"Automatic Error Reporting" nth=0')

                driver1.key("escape")
                driver1.wait_ms(350)
                driver1.quit()

            store = wait_for_tier1_store(
                env,
                "lens-user-store.json",
                lambda s: isinstance(s, dict)
                and str((s.get("preferences") or s).get("colorTheme", "")).lower()
                in ("lens-light", "light"),
                description="Preferences across all 6 tabs saved in lens-user-store.json",
            )
            prefs = (store.get("preferences") or store) if isinstance(store, dict) else {}
            self.assertEqual(prefs.get("httpsProxy"), "http://127.0.0.1:8888")
            self.assertTrue(bool(prefs.get("allowUntrustedCAs")))
            editor_cfg = prefs.get("editorConfiguration") or {}
            self.assertEqual(editor_cfg.get("tabSize"), 4)
            self.assertEqual(editor_cfg.get("fontSize"), 14)
            self.assertEqual(editor_cfg.get("lineNumbers"), "relative")
            self.assertTrue(bool(prefs.get("terminalCopyOnSelect")))

            # Session 2: Cold restart starts in Lens Light -> verify Light pixels -> restore Dark -> verify Dark pixels.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver2:
                driver2.wait_for('label:"Browse Clusters in Catalog"', timeout=15.0)
                driver2.frame(4)
                driver2.wait_ms(400)
                restarted_light_img = driver2.capture_screenshot(crop_to_window=True)
                driver2.assert_non_blank_render(restarted_light_img)
                driver2.assert_theme_palette(restarted_light_img, expected="light")

                driver2.key("ctrl-,")
                driver2.click('label:"App" nth=0')
                driver2.click('label:"Theme" nth=0')
                driver2.click('label:"Dark" nth=0')
                driver2.frame(4)
                driver2.wait_ms(400)
                restored_dark_img = driver2.capture_screenshot(crop_to_window=True)
                driver2.assert_non_blank_render(restored_dark_img)
                driver2.assert_theme_palette(restored_dark_img, expected="dark")
                driver2.quit()

    @e2e_test(
        tier=4,
        features=["F04", "F06", "F07", "F08", "F19", "F21"],
        summary="S5: Extension .tgz install, all 5 hooks, ^99.0.0 incompatible guard, Enable label, uninstall",
    )
    def test_s05_extension_lifecycle_all_5_hooks_incompatible_enable_label_uninstall(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "ext-s5.yaml",
                contexts=[
                    {
                        "name": "ext-s5-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            compat_tgz = build_extension_tgz(
                env.extensions_dir / "kh-demo-ext.tgz",
                name="kh-demo-ext",
                version="1.2.0",
                compatible=True,
            )
            incompat_tgz = build_extension_tgz(
                env.extensions_dir / "kh-future-ext.tgz",
                name="kh-future-ext",
                version="9.0.0",
                compatible=False,
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                # 1. Empty Extensions state -> install compatible .tgz.
                driver.key("ctrl-shift-e")
                driver.wait_for('label:"There are no extensions installed."', timeout=15.0)

                driver.click('label:"Install Extension" nth=0')
                driver.type_text(str(compat_tgz))
                driver.click('label:"Install" nth=0')
                driver.wait_for('label:"kh-demo-ext"', timeout=15.0)
                driver.wait_for('label:"Enabled"')

                # 2. Verify all 5 declarative hooks activate across the application.
                driver.wait_for('label:"kh-demo-ext Active"')  # StatusBar hook

                driver.key("ctrl-shift-c")
                driver.click('label:"Web Links" nth=0')
                driver.wait_for('label:"kh-demo-ext Docs"')  # Catalog WebLink hook

                driver.key("ctrl-shift-p")
                driver.type_text("kh-demo-ext: Ping")
                driver.wait_for('label:"kh-demo-ext: Ping Command"')  # Command Palette hook
                driver.key("escape")

                connect_cluster_via_catalog(driver, "ext-s5-ctx")
                driver.wait_for('label:"kh-demo-ext Panel"')  # Sidebar link hook
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Create resource" nth=0')
                driver.click('label:"Select Template" nth=0')
                driver.wait_for('label:"kh-demo-ext-cm.yaml"')  # YAML template hook
                driver.key("escape")

                # 3. Install incompatible ^99.0.0 extension -> status Incompatible, zero active hooks.
                driver.key("ctrl-shift-e")
                driver.click('label:"Install Extension" nth=0')
                driver.key("ctrl-a")
                driver.type_text(str(incompat_tgz))
                driver.click('label:"Install" nth=0')
                driver.wait_for('label:"kh-future-ext"', timeout=15.0)
                driver.wait_for('label:"Incompatible"')
                assert_absent(driver, 'label:"kh-future-ext Active"', timeout=2.0)

                # 4. Disable compatible extension -> hooks deactivate & fixed "Enable" label shown.
                open_row_menu(driver, "kh-demo-ext")
                driver.click('label:"Disable" nth=0')
                driver.wait_for('label:"Disabled"')
                assert_absent(driver, 'label:"kh-demo-ext Active"')

                open_row_menu(driver, "kh-demo-ext")
                driver.wait_for('label:"Enable"')
                assert_absent(driver, 'label:"Enabled" role:menuitem', timeout=2.0)
                driver.click('label:"Enable" nth=0')
                driver.wait_for('label:"kh-demo-ext Active"')

                # 5. Uninstall both extensions cleanly.
                for ext_name in ("kh-demo-ext", "kh-future-ext"):
                    open_row_menu(driver, ext_name)
                    driver.click('label:"Uninstall" nth=0')
                    driver.wait_for('label:"Cancel"')
                    click_dialog_option(driver, "Uninstall")
                    assert_absent(driver, f'label:"{ext_name}"')

                assert_absent(driver, 'label:"kh-demo-ext Active"')
                driver.quit()

            ext_store = env.read_tier1_store("lens-extensions.json")
            self.assertNotIn("kh-demo-ext", str(ext_store or ""))
            self.assertNotIn("kh-future-ext", str(ext_store or ""))

    @e2e_test(
        tier=4,
        features=["F03", "F05", "F09", "F20", "F32"],
        summary="S6: Safe cluster deletion (current-context reassignment & file rewrite) + corrupt Tier 1/2 recovery",
    )
    def test_s06_safe_cluster_deletion_and_corrupt_tier1_tier2_storage_recovery(self) -> None:
        with (
            MockK8sServer(use_tls=True) as srv_a,
            MockK8sServer(use_tls=True) as srv_b,
            IsolatedTestEnv() as env,
        ):
            srv_a.seed_default_cluster()
            srv_b.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "multi.yaml",
                contexts=[
                    {
                        "name": "ctx-primary",
                        "server": srv_a.url,
                        "ca_cert_b64": srv_a.ca_cert_b64,
                        "token": srv_a.token,
                    },
                    {
                        "name": "ctx-secondary",
                        "server": srv_b.url,
                        "ca_cert_b64": srv_b.ca_cert_b64,
                        "token": srv_b.token,
                    },
                ],
                current_context="ctx-primary",
            )
            id_primary = cluster_id_for(kc_path, "ctx-primary")
            id_secondary = cluster_id_for(kc_path, "ctx-secondary")

            # Part A: Safe Cluster Deletion with active current-context guard + file rewrite + hotbar eviction.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver1:
                driver1.click('label:"Browse Clusters in Catalog"')
                driver1.click('label:"Clusters" nth=0')
                open_row_menu(driver1, "ctx-primary")
                driver1.click('label:"Add to Hotbar"')
                driver1.click('label:"ctx-primary" nth=0')
                driver1.wait_for('label:"Nodes"', timeout=20.0)

                driver1.key("ctrl-shift-c")
                driver1.click('label:"Clusters" nth=0')
                open_row_menu(driver1, "ctx-primary")
                driver1.click('label:"Remove" nth=0')

                driver1.wait_for('label:"Select current-context"')
                assert_disabled(driver1, 'label:"Delete Context" nth=0')
                click_dialog_option(driver1, "Select new context...")
                click_dialog_option(driver1, "ctx-secondary")
                click_dialog_option(driver1, "Delete Context")

                assert_absent(driver1, 'label:"ctx-primary"')
                poll_until(
                    lambda: (
                        "ctx-primary" not in (kc_text := kc_path.read_text(encoding="utf-8"))
                        and bool(re.search(r'current-context:\s*["\']?ctx-secondary["\']?', kc_text))
                    ),
                    timeout=10.0,
                    description="multi.yaml rewritten cleanly with current-context: ctx-secondary",
                )
                self.assertRegex(
                    kc_path.read_text(encoding="utf-8"),
                    r'current-context:\s*["\']?ctx-secondary["\']?',
                )
                driver1.quit()

            hb_after_del = env.read_tier1_store("lens-hotbar-store.json")
            self.assertFalse(_hotbar_contains_uid(hb_after_del, id_primary))

            # Part B: Corrupt Tier 1 & Tier 2 JSON stores -> graceful fallback to defaults without crash.
            env.seed_corrupt_store("lens-user-store.json", "{truncated-corrupt")
            env.seed_corrupt_store("lens-hotbar-store.json", b"\x00\xffbad-json")
            corrupt_tier2_path = env.local_storage_dir / f"{id_secondary}.json"
            corrupt_tier2_path.write_text("{bad_local_storage", encoding="utf-8")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver2:
                driver2.wait_for('label:"Browse Clusters in Catalog"', timeout=15.0)
                driver2.frame(3)
                driver2.wait_ms(300)
                img = driver2.capture_screenshot(crop_to_window=True)
                driver2.assert_non_blank_render(img)
                driver2.assert_theme_palette(img, expected="dark")

                # Surviving ctx-secondary connects cleanly and rewrites valid Tier 2 JSON on interaction.
                connect_cluster_via_catalog(driver2, "ctx-secondary")
                open_sidebar_view(driver2, "Pods", "Workloads")
                driver2.click('label:"Namespace Filter" nth=0')
                click_dropdown_option(driver2, "default")
                driver2.wait_ms(400)

                # Trigger Tier 1 preference save to confirm recovery rewrite.
                driver2.key("ctrl-,")
                driver2.click('label:"Telemetry" nth=0')
                driver2.click('label:"Automatic Error Reporting" nth=0')
                driver2.key("escape")
                driver2.wait_ms(300)
                driver2.quit()

            # Verify Tier 1 and Tier 2 files are valid parseable JSON again.
            repaired_user = json.loads((env.config_dir / "lens-user-store.json").read_text(encoding="utf-8"))
            self.assertIsInstance(repaired_user, dict)
            repaired_t2 = json.loads(corrupt_tier2_path.read_text(encoding="utf-8"))
            self.assertIsInstance(repaired_t2, dict)


if __name__ == "__main__":
    unittest.main()
