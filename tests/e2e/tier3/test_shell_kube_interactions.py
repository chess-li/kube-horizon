"""Tier 3 Pairwise Cross-Feature Interactions: Shell, Catalog, Hotbar, Settings & Kube Backend (T3-01 to T3-08).

All tests execute the real compiled ``kube-horizon`` binary via ``KubeHorizonDriver``
against isolated ``MockK8sServer`` and ``IsolatedTestEnv`` fixtures. Zero skips and
zero third-party imports are permitted.
"""

from __future__ import annotations

import re
import unittest
from typing import Any

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    build_extension_tgz,
    cluster_id_for,
    e2e_test,
)
from tests.e2e.tier3 import (
    assert_absent,
    assert_disabled,
    click_dialog_option,
    connect_cluster_via_catalog,
    open_row_menu,
    open_sidebar_view,
    poll_until,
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


def _find_extension_record(store: Any, ext_name: str) -> dict[str, Any] | None:
    """Locate a structured extension record by name or ID inside ``lens-extensions.json``."""
    if not isinstance(store, dict):
        return None
    exts = store.get("extensions")
    if isinstance(exts, dict):
        for key, val in exts.items():
            if isinstance(val, dict) and (
                ext_name in str(key)
                or ext_name in str(val.get("name", ""))
                or ext_name in str(val.get("id", ""))
            ):
                return val
    elif isinstance(exts, list):
        for entry in exts:
            if isinstance(entry, dict) and (
                ext_name in str(entry.get("name", ""))
                or ext_name in str(entry.get("id", ""))
            ):
                return entry
    for key, val in store.items():
        if key != "extensions" and isinstance(val, dict) and (
            ext_name in str(key)
            or ext_name in str(val.get("name", ""))
            or ext_name in str(val.get("id", ""))
        ):
            return val
    return None


class TestShellKubeInteractions(unittest.TestCase):
    """Tier 3 pairwise interactions T3-01 through T3-08."""

    @e2e_test(
        tier=3,
        features=["F04", "F05", "F09", "F10"],
        summary="T3-01: Kubeconfig sync -> Catalog md5 ID -> Hotbar pin -> Cluster connect & online green LED",
    )
    def test_t3_01_kubeconfig_sync_catalog_md5_hotbar_pin_connect_led(self) -> None:
        with MockK8sServer(use_tls=True, git_version="v1.31.2+k3s1") as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "sync-cluster.yaml",
                contexts=[
                    {
                        "name": "prod-k3s",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            expected_id = cluster_id_for(kc_path, "prod-k3s")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.wait_for('label:"Browse Clusters in Catalog"')
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                driver.wait_for('label:"prod-k3s"')

                open_row_menu(driver, "prod-k3s")
                driver.click('label:"Add to Hotbar"')

                # Pinned Hotbar tile appears and activates cluster connection.
                wait_for_tier1_store(
                    env,
                    "lens-hotbar-store.json",
                    lambda s: _hotbar_contains_uid(s, expected_id),
                    description="prod-k3s pinned in lens-hotbar-store.json",
                )
                driver.click('label:"Hotbar Slot 3" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                driver.wait_for('label:"Workloads"')

                # Online green LED / connected indicator and real X11 rendering.
                img = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img)

                poll_until(
                    lambda: (
                        len(srv.get_requests("GET", "/version")) > 0
                        and len(srv.get_requests("GET", "/api/v1/nodes")) > 0
                        and len(srv.get_requests("GET", "/api/v1/namespaces")) > 0
                    ),
                    timeout=15.0,
                    description="authentic TLS+Bearer /version, /nodes, and /namespaces requests",
                )

                # Confirm connected phase appears in Catalog row or Hotbar online badge.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                driver.wait_for('label:"prod-k3s"')
                driver.wait_for('label:"connected"')
                driver.quit()

            cluster_store = wait_for_tier1_store(
                env,
                "lens-cluster-store.json",
                lambda s: _find_cluster_record(s, expected_id) is not None,
                description="deterministic md5 cluster entry in lens-cluster-store.json",
            )
            rec = _find_cluster_record(cluster_store, expected_id)
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual(rec.get("id"), expected_id)
            self.assertEqual(rec.get("contextName"), "prod-k3s")

            hotbar_store = env.read_tier1_store("lens-hotbar-store.json")
            self.assertTrue(
                _hotbar_contains_uid(hotbar_store, expected_id),
                f"Expected {expected_id} pinned in hotbar store: {hotbar_store!r}",
            )

    @e2e_test(
        tier=3,
        features=["F02", "F19", "F21", "F34"],
        summary="T3-02: Preferences theme switch Dark -> Light -> Dark + X11 pixel verification + Terminal ANSI palette sync",
    )
    def test_t3_02_preferences_theme_dark_light_dark_x11_terminal_ansi(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "theme-cluster.yaml",
                contexts=[
                    {
                        "name": "theme-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.wait_for('label:"Browse Clusters in Catalog"')
                driver.frame(3)
                driver.wait_ms(300)

                # Initial Lens Dark X11 visual check.
                img_dark_initial = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_dark_initial)
                driver.assert_theme_palette(img_dark_initial, expected="dark")

                # Switch Dark -> Light in Preferences -> App.
                driver.key("ctrl-,")
                driver.wait_for('label:"App"')
                driver.click('label:"App" nth=0')
                driver.click('label:"Theme" nth=0')
                driver.click('label:"Light" nth=0')
                driver.frame(4)
                driver.wait_ms(400)

                img_light = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_light)
                driver.assert_theme_palette(img_light, expected="light")
                with self.assertRaises(AssertionError):
                    driver.assert_theme_palette(img_light, expected="dark")

                wait_for_tier1_store(
                    env,
                    "lens-user-store.json",
                    lambda s: isinstance(s, dict)
                    and str((s.get("preferences") or s).get("colorTheme", "")).lower()
                    in ("lens-light", "light"),
                    description="lens-light persisted in lens-user-store.json",
                )

                # Verify Terminal tab syncs ANSI palette (trimmed #cd3734 red) and live Terminal renders.
                driver.click('label:"Terminal" nth=0')
                driver.wait_for('label:"Match Lens Theme"')
                driver.key("escape")

                connect_cluster_via_catalog(driver, "theme-ctx")
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Terminal session" nth=0')
                driver.wait_ms(400)
                driver.type_text(r"printf '\033[31mANSI_LIGHT_RED_OK\033[0m\n'")
                driver.key("enter")
                driver.frame(4)
                driver.wait_ms(400)
                img_light_terminal = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_light_terminal)
                driver.assert_theme_palette(img_light_terminal, expected="light")
                self.assertNotIn("invalid color", driver.stderr_text().lower())
                self.assertNotIn("#cd3734 ", driver.stderr_text())

                # Minimize/unfocus the Terminal Dock BEFORE opening Preferences so ctrl-, cannot
                # collide with Dock Previous Tab (T3-16), then navigate via Command Palette.
                driver.key("shift-escape")
                assert_absent(driver, 'label:"Close Dock"', timeout=6.0)

                driver.key("ctrl-shift-p")
                driver.type_text("Preferences: Open")
                driver.wait_for('label:"Preferences: Open"')
                driver.key("enter")
                driver.wait_for('label:"App"')
                driver.click('label:"App" nth=0')
                driver.click('label:"Theme" nth=0')
                driver.click('label:"Dark" nth=0')
                driver.frame(4)
                driver.wait_ms(400)

                img_dark_restored = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_dark_restored)
                driver.assert_theme_palette(img_dark_restored, expected="dark")
                driver.quit()

            final_store = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(final_store, dict)
            prefs = (final_store or {}).get("preferences") or final_store or {}
            self.assertIn(
                str(prefs.get("colorTheme", "")).lower(),
                ("lens-dark", "dark"),
                f"Expected restored dark theme in lens-user-store.json: {final_store!r}",
            )

    @e2e_test(
        tier=3,
        features=["F11", "F21", "F23"],
        summary="T3-03: RBAC Namespace 403 -> Entity Settings accessibleNamespaces -> Sidebar pruning & start route /workloads",
    )
    def test_t3_03_rbac_namespace_403_accessible_namespaces_sidebar_pruning_workloads(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                forbid_list_namespaces=True,
                allowed_rules=[
                    {
                        "apiGroups": [""],
                        "resources": ["pods", "configmaps", "events"],
                        "verbs": ["get", "list", "watch"],
                    },
                    {
                        "apiGroups": ["apps"],
                        "resources": ["deployments"],
                        "verbs": ["get", "list", "watch"],
                    },
                ],
            )
            kc_path = env.write_kubeconfig(
                "rbac-cluster.yaml",
                contexts=[
                    {
                        "name": "restricted-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "restricted-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                driver.wait_for('label:"restricted-ctx"')
                driver.click('label:"restricted-ctx" nth=0')

                # Wait for SSAR and HTTP 403 on /api/v1/namespaces.
                poll_until(
                    lambda: (
                        len(srv.get_requests("POST", "selfsubjectaccessreviews")) > 0
                        and any(
                            r.status_code == 403
                            for r in srv.get_requests("GET", "/api/v1/namespaces")
                        )
                    ),
                    timeout=20.0,
                    description="SSAR POST and HTTP 403 GET /api/v1/namespaces",
                )

                # Configure accessibleNamespaces via Entity Settings -> Namespace tab.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "restricted-ctx")
                driver.click('label:"Settings" nth=0')
                driver.wait_for('label:"Namespace"')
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
                    description="accessibleNamespaces persisted in lens-cluster-store.json",
                )

                # Re-enter cluster; verify SSRR runs, start route is /workloads, and denied routes are pruned.
                driver.click('label:"restricted-ctx" nth=0')
                driver.wait_for('label:"Workloads"', timeout=20.0)

                poll_until(
                    lambda: len(srv.get_requests("POST", "selfsubjectrulesreviews")) > 0,
                    timeout=15.0,
                    description="SelfSubjectRulesReview POST calls",
                )

                # Denied top-level sidebar entries must be pruned (Nodes denied -> start route /workloads).
                assert_absent(driver, 'label:"Cluster"')
                assert_absent(driver, 'label:"Nodes"')
                assert_absent(driver, 'label:"Access Control"')

                # Expand Config BEFORE asserting Secrets is genuinely RBAC-pruned (never while collapsed).
                open_sidebar_view(driver, "Config Maps", "Config")
                driver.wait_for('label:"app-config"', timeout=15.0)
                assert_absent(driver, 'label:"Secrets"')

                # Expand Workloads to verify allowed Pods/Deployments and per-namespace pod watch/list scoping.
                open_sidebar_view(driver, "Pods", "Workloads")
                driver.wait_for('label:"Deployments"')
                driver.wait_for('label:"web-app-0"')
                poll_until(
                    lambda: any(
                        "/api/v1/namespaces/default/pods" in r.path
                        or "/api/v1/namespaces/production/pods" in r.path
                        for r in srv.get_requests("GET", "/pods")
                    ),
                    timeout=12.0,
                    description="per-namespace pod API queries",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F10", "F21", "F23"],
        summary="T3-04: Cluster auth/proxy failure ClusterStatus -> Manage Proxy Settings (#proxy) -> Fix -> Reconnect",
    )
    def test_t3_04_cluster_auth_proxy_failure_manage_proxy_settings_reconnect(self) -> None:
        with MockK8sServer(use_tls=True, require_auth=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "proxy-cluster.yaml",
                contexts=[
                    {
                        "name": "proxy-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "proxy-ctx")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc_path),
                            "contextName": "proxy-ctx",
                            "preferences": {
                                "clusterName": "proxy-ctx",
                                "httpsProxy": "http://127.0.0.1:1",
                            },
                            "accessibleNamespaces": [],
                            "labels": {},
                        }
                    ]
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                driver.wait_for('label:"proxy-ctx"')
                driver.click('label:"proxy-ctx" nth=0')

                # Broken proxy keeps MockK8sServer unreachable and triggers ClusterStatus error UI.
                driver.wait_for('label:"Reconnect"', timeout=20.0)
                driver.wait_for('label:"Manage Proxy Settings"')
                self.assertEqual(
                    len(srv.get_requests("GET", "/version")),
                    0,
                    "Broken local proxy must block initial /version requests",
                )

                # Click Manage Proxy Settings -> deep-link to Entity Settings #proxy -> clear proxy.
                driver.click('label:"Manage Proxy Settings"')
                driver.wait_for('label:"Proxy"')
                driver.click('label:"HTTP Proxy" nth=0')
                driver.key("ctrl-a")
                driver.key("backspace")
                driver.key("enter")
                driver.key("escape")

                # Reconnect from ClusterStatus and confirm healthy Cluster Frame.
                driver.wait_for('label:"Reconnect"')
                driver.click('label:"Reconnect"')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                driver.wait_for('label:"Workloads"')

                poll_until(
                    lambda: any(
                        r.status_code == 200 for r in srv.get_requests("GET", "/version")
                    ),
                    timeout=15.0,
                    description="HTTP 200 GET /version after clearing broken proxy",
                )
                driver.quit()

            store = env.read_tier1_store("lens-cluster-store.json")
            rec = _find_cluster_record(store, cid)
            self.assertIsNotNone(rec)
            assert rec is not None
            proxy_val = ((rec.get("preferences") or {}).get("httpsProxy")) or ""
            self.assertEqual(proxy_val, "", f"Expected cleared httpsProxy, got {rec!r}")

    @e2e_test(
        tier=3,
        features=["F04", "F06", "F07", "F08", "F19", "F21"],
        summary="T3-05: Extension .tgz install activates WebLink + Command Palette + StatusBar + Template -> Disable deactivates all",
    )
    def test_t3_05_extension_tgz_install_all_hooks_disable_deactivates(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "ext-cluster.yaml",
                contexts=[
                    {
                        "name": "ext-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "kh-demo-ext-1.0.0.tgz",
                name="kh-demo-ext",
                version="1.0.0",
                compatible=True,
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.key("ctrl-shift-e")
                driver.wait_for('label:"Extensions"')
                driver.click('label:"Install Extension" nth=0')
                driver.type_text(str(ext_tgz))
                driver.click('label:"Install" nth=0')

                driver.wait_for('label:"kh-demo-ext"', timeout=15.0)
                driver.wait_for('label:"Enabled"')

                # 1. StatusBar hook active.
                driver.wait_for('label:"kh-demo-ext Active"')

                # 2. Command Palette hook active.
                driver.key("ctrl-shift-p")
                driver.type_text("kh-demo-ext")
                driver.wait_for('label:"kh-demo-ext: Ping Command"')
                driver.key("escape")

                # 3. Catalog WebLink hook active.
                driver.key("ctrl-shift-c")
                driver.click('label:"Web Links" nth=0')
                driver.wait_for('label:"kh-demo-ext Docs"')

                # 4. Cluster Sidebar + Create Resource YAML template hook active.
                connect_cluster_via_catalog(driver, "ext-ctx")
                driver.wait_for('label:"kh-demo-ext Panel"')
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Create resource" nth=0')
                driver.click('label:"Select Template" nth=0')
                driver.wait_for('label:"kh-demo-ext-cm.yaml"')
                driver.key("escape")

                wait_for_tier1_store(
                    env,
                    "lens-extensions.json",
                    lambda s: (rec := _find_extension_record(s, "kh-demo-ext")) is not None
                    and rec.get("enabled") is True,
                    description="enabled kh-demo-ext record (enabled=True) in lens-extensions.json",
                )

                # Disable extension and verify fixed "Enable" label + complete hook teardown.
                driver.key("ctrl-shift-e")
                open_row_menu(driver, "kh-demo-ext")
                driver.click('label:"Disable" nth=0')
                driver.wait_for('label:"Disabled"')

                open_row_menu(driver, "kh-demo-ext")
                driver.wait_for('label:"Enable"')
                assert_absent(driver, 'label:"Enabled" role:menuitem', timeout=2.0)
                driver.key("escape")

                # Verify all hooks deactivated.
                assert_absent(driver, 'label:"kh-demo-ext Active"')

                driver.key("ctrl-shift-p")
                driver.type_text("kh-demo-ext")
                assert_absent(driver, 'label:"kh-demo-ext: Ping Command"')
                driver.key("escape")

                driver.key("ctrl-shift-c")
                driver.click('label:"Web Links" nth=0')
                assert_absent(driver, 'label:"kh-demo-ext Docs"')

                driver.click('label:"Clusters" nth=0')
                driver.click('label:"ext-ctx" nth=0')
                driver.wait_for('label:"Nodes"')
                assert_absent(driver, 'label:"kh-demo-ext Panel"')
                driver.click('label:"Select Template" nth=0')
                assert_absent(driver, 'label:"kh-demo-ext-cm.yaml"')
                driver.key("escape")
                driver.quit()

            ext_store = wait_for_tier1_store(
                env,
                "lens-extensions.json",
                lambda s: (rec := _find_extension_record(s, "kh-demo-ext")) is not None
                and rec.get("enabled") is False,
                description="disabled kh-demo-ext record (enabled=False) in lens-extensions.json",
            )
            ext_rec = _find_extension_record(ext_store, "kh-demo-ext")
            self.assertIsNotNone(ext_rec, f"Expected kh-demo-ext record in {ext_store!r}")
            assert ext_rec is not None
            self.assertIs(ext_rec.get("enabled"), False)

    @e2e_test(
        tier=3,
        features=["F01", "F03", "F08", "F21"],
        summary="T3-06: --open-url lens://app/preferences?highlight=editor -> Edit settings -> Tier 1 persistence across restart",
    )
    def test_t3_06_open_url_preferences_editor_tier1_restart_persistence(self) -> None:
        with IsolatedTestEnv() as env:
            deep_link = "lens://app/preferences?highlight=editor"

            # Session 1: Cold-launch directly into Preferences -> Editor via --open-url.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                open_url=deep_link,
                env_overrides=env.app_env(),
            ) as driver1:
                driver1.wait_for('label:"Editor"', timeout=15.0)
                driver1.wait_for('label:"Tab size"')
                driver1.wait_for('label:"Font size"')
                driver1.wait_for('label:"Minimap"')

                driver1.click('label:"Tab size" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("4")
                driver1.key("enter")

                driver1.click('label:"Font size" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("15")
                driver1.key("enter")

                driver1.click('label:"Minimap" nth=0')
                driver1.frame(2)
                driver1.wait_ms(300)
                driver1.quit()

            store = wait_for_tier1_store(
                env,
                "lens-user-store.json",
                lambda s: isinstance(s, dict)
                and ((s.get("preferences") or s).get("editorConfiguration") or {}).get("tabSize")
                == 4,
                description="editorConfiguration tabSize=4 in lens-user-store.json",
            )
            editor_cfg = ((store.get("preferences") or store).get("editorConfiguration")) or {}
            self.assertEqual(editor_cfg.get("tabSize"), 4)
            self.assertEqual(editor_cfg.get("fontSize"), 15)
            minimap = editor_cfg.get("minimap")
            self.assertIsNotNone(minimap, f"Expected explicit minimap field in {editor_cfg!r}")
            if isinstance(minimap, dict):
                self.assertIs(minimap.get("enabled"), False)
            else:
                self.assertIs(minimap, False)

            # Session 2: Restart with identical --config-dir and confirm exact semantic hydration.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                open_url=deep_link,
                env_overrides=env.app_env(),
            ) as driver2:
                driver2.wait_for('label:"Editor"', timeout=15.0)
                driver2.wait_for('label:"Tab size"')
                tab_reply = driver2.find('label:"Tab size"')
                font_reply = driver2.find('label:"Font size"')
                minimap_reply = driver2.find('label:"Minimap"')
                self.assertTrue(tab_reply.get("ok"), f"find Tab size failed: {tab_reply!r}")
                self.assertTrue(font_reply.get("ok"), f"find Font size failed: {font_reply!r}")
                self.assertTrue(minimap_reply.get("ok"), f"find Minimap failed: {minimap_reply!r}")

                visible_tab_els = [el for el in (tab_reply.get("elements") or []) if el.get("visible", True)]
                visible_font_els = [el for el in (font_reply.get("elements") or []) if el.get("visible", True)]
                visible_minimap_els = [
                    el for el in (minimap_reply.get("elements") or []) if el.get("visible", True)
                ]
                self.assertTrue(
                    any(str(el.get("value", "")).strip() == "4" for el in visible_tab_els),
                    f"Expected hydrated Tab size value == '4', got {visible_tab_els!r}",
                )
                self.assertTrue(
                    any(str(el.get("value", "")).strip() == "15" for el in visible_font_els),
                    f"Expected hydrated Font size value == '15', got {visible_font_els!r}",
                )
                self.assertTrue(
                    any(
                        el.get("checked") is False or str(el.get("value", "")).strip().lower() == "false"
                        for el in visible_minimap_els
                    ),
                    f"Expected hydrated Minimap unchecked (checked=False), got {visible_minimap_els!r}",
                )
                driver2.quit()

    @e2e_test(
        tier=3,
        features=["F05", "F09", "F20", "F32"],
        summary="T3-07: Multi-context kubeconfig -> DeleteClusterDialog reassigns current-context -> Rewrites file + disconnects + evicts hotbar",
    )
    def test_t3_07_multi_context_delete_cluster_dialog_reassign_rewrite_evict_hotbar(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "multi-ctx.yaml",
                contexts=[
                    {
                        "name": "ctx-alpha",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    },
                    {
                        "name": "ctx-beta",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    },
                ],
                current_context="ctx-alpha",
            )
            id_alpha = cluster_id_for(kc_path, "ctx-alpha")
            id_beta = cluster_id_for(kc_path, "ctx-beta")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                driver.wait_for('label:"ctx-alpha"')
                driver.wait_for('label:"ctx-beta"')

                # Pin ctx-alpha to Hotbar and connect to it.
                open_row_menu(driver, "ctx-alpha")
                driver.click('label:"Add to Hotbar"')
                wait_for_tier1_store(
                    env,
                    "lens-hotbar-store.json",
                    lambda s: _hotbar_contains_uid(s, id_alpha),
                    description="ctx-alpha pinned to hotbar",
                )
                driver.click('label:"ctx-alpha" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)

                # Return to Catalog and open DeleteClusterDialog for active current-context ctx-alpha.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "ctx-alpha")
                driver.click('label:"Remove" nth=0')

                # Active current-context guard: Delete Context MUST be disabled until reassigned.
                driver.wait_for('label:"Select current-context"')
                assert_disabled(driver, 'label:"Delete Context" nth=0')

                # Reassign current-context -> ctx-beta, then confirm deletion.
                click_dialog_option(driver, "Select new context...")
                click_dialog_option(driver, "ctx-beta")
                click_dialog_option(driver, "Delete Context")

                # ctx-alpha disappears from Catalog and Hotbar; ctx-beta stays alive and connectable.
                assert_absent(driver, 'label:"ctx-alpha"')
                driver.wait_for('label:"ctx-beta"')

                # Rewritten kubeconfig on disk removes ctx-alpha and sets current-context: ctx-beta.
                poll_until(
                    lambda: (
                        "ctx-alpha" not in (kc_text := kc_path.read_text(encoding="utf-8"))
                        and bool(re.search(r'current-context:\s*["\']?ctx-beta["\']?', kc_text))
                    ),
                    timeout=10.0,
                    description="rewritten kubeconfig removing ctx-alpha and setting current-context: ctx-beta",
                )
                rewritten = kc_path.read_text(encoding="utf-8")
                self.assertNotIn("ctx-alpha", rewritten)
                self.assertIn("ctx-beta", rewritten)
                self.assertRegex(rewritten, r'current-context:\s*["\']?ctx-beta["\']?')

                wait_for_tier1_store(
                    env,
                    "lens-hotbar-store.json",
                    lambda s: not _hotbar_contains_uid(s, id_alpha),
                    description="ctx-alpha evicted from lens-hotbar-store.json",
                )
                cluster_store_after = wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: _find_cluster_record(s, id_alpha) is None,
                    description="ctx-alpha removed from lens-cluster-store.json",
                )
                self.assertIsNone(_find_cluster_record(cluster_store_after, id_alpha))

                # Confirm surviving ctx-beta still connects cleanly.
                driver.click('label:"ctx-beta" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                self.assertNotEqual(id_alpha, id_beta)
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F08", "F22", "F23"],
        summary="T3-08: Command Palette entity context filtering + Cluster: View NetworkPolicies (fixed bug) + Back/Forward history",
    )
    def test_t3_08_command_palette_context_filter_view_networkpolicies_history(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "palette-cluster.yaml",
                contexts=[
                    {
                        "name": "palette-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                driver.wait_for('label:"Browse Clusters in Catalog"')

                # 1. Outside cluster context: cluster-scoped commands are filtered out; global commands remain.
                driver.key("ctrl-shift-p")
                driver.type_text("NetworkPolicies")
                assert_absent(driver, 'label:"Cluster: View NetworkPolicies"', timeout=3.0)
                driver.key("ctrl-a")
                driver.type_text("Preferences: Open")
                driver.wait_for('label:"Preferences: Open"')
                driver.key("escape")

                # 2. Inside cluster context: Cluster: View NetworkPolicies appears and navigates (upstream bug fix).
                connect_cluster_via_catalog(driver, "palette-ctx")
                srv.clear_requests()

                driver.key("ctrl-shift-p")
                driver.type_text("View NetworkPolicies")
                driver.wait_for('label:"Cluster: View NetworkPolicies"')
                driver.key("enter")

                driver.wait_for('label:"web-netpol"', timeout=15.0)
                poll_until(
                    lambda: len(srv.get_requests("GET", "networkpolicies")) > 0,
                    timeout=10.0,
                    description="GET networkpolicies request after Cluster: View NetworkPolicies",
                )

                # 3. TopBar Back / Forward history traversal between Overview and NetworkPolicies.
                driver.click('label:"Back" nth=0')
                assert_absent(driver, 'label:"web-netpol"')

                driver.click('label:"Forward" nth=0')
                driver.wait_for('label:"web-netpol"', timeout=15.0)
                driver.quit()


if __name__ == "__main__":
    unittest.main()
