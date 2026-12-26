"""Tier 3 Pairwise Cross-Feature Interactions: Views, Drawers, Bulk Ops & Bottom Dock (T3-09 to T3-16).

All tests execute the real compiled ``kube-horizon`` binary via ``KubeHorizonDriver``
against isolated ``MockK8sServer`` and ``IsolatedTestEnv`` fixtures. Zero skips and
zero third-party imports are permitted.
"""

from __future__ import annotations

import base64
import copy
import re
import unittest

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    cluster_id_for,
    e2e_test,
)
from tests.e2e.tier3 import (
    assert_absent,
    assert_text_absent_containing,
    click_dialog_option,
    click_drawer_element,
    click_dropdown_option,
    connect_cluster_via_catalog,
    find_free_local_port,
    get_header,
    open_row_menu,
    open_sidebar_view,
    poll_until,
    select_all_namespaces,
    wait_for_text_containing,
    wait_for_tier1_store,
    wait_for_tier2_store,
)


def _workloads_overview_deployment_count_visible(
    driver: KubeHorizonDriver,
    expected_count: int,
) -> bool:
    """Verify the main-pane Workloads Overview Deployments donut displays ``expected_count``."""
    dep_reply = driver.find('label:"Deployments"')
    if not dep_reply.get("ok"):
        raise AssertionError(f"driver.find('label:\"Deployments\"') failed: {dep_reply!r}")
    main_deps = []
    for el in dep_reply.get("elements") or []:
        if not el.get("visible", True):
            continue
        if str(el.get("role") or "").lower() == "tab":
            continue
        b = el.get("bounds")
        if isinstance(b, dict):
            if float(b.get("x", 0.0)) < 280.0 or float(b.get("y", 0.0)) < 100.0:
                continue
        main_deps.append(el)
    if not main_deps:
        return False
    dep_b = main_deps[0].get("bounds") or {}
    dep_cx = float(dep_b.get("x", 0.0)) + float(dep_b.get("width", 0.0)) / 2.0
    dep_cy = float(dep_b.get("y", 0.0)) + float(dep_b.get("height", 0.0)) / 2.0
    pat = re.compile(rf"(?<!\d){expected_count}(?!\d)")
    for role in ("textrun", "label", "heading", "status", "genericcontainer", "group", "region"):
        reply = driver.find(f"role:{role}")
        if not reply.get("ok"):
            raise AssertionError(f"driver.find('role:{role}') failed: {reply!r}")
        for el in reply.get("elements") or []:
            if not el.get("visible", True):
                continue
            if str(el.get("role") or "").lower() == "tab":
                continue
            combined = f"{el.get('label') or ''} {el.get('value') or ''}"
            if not pat.search(combined):
                continue
            b = el.get("bounds")
            if isinstance(b, dict) and "x" in b and "y" in b and dep_b:
                cx = float(b["x"]) + float(b.get("width", 0.0)) / 2.0
                cy = float(b["y"]) + float(b.get("height", 0.0)) / 2.0
                if abs(cx - dep_cx) <= 70.0 and abs(cy - dep_cy) <= 130.0:
                    return True
            elif "deployment" in combined.lower():
                return True
    return False


class TestViewsDrawerDockInteractions(unittest.TestCase):
    """Tier 3 pairwise interactions T3-09 through T3-16."""

    @e2e_test(
        tier=3,
        features=["F03", "F24", "F26"],
        summary="T3-09: NamespaceSelectFilter Ctrl+Click + SearchInput + Sort + Column visibility -> Tier 1 & Tier 2 persistence",
    )
    def test_t3_09_namespace_ctrl_click_search_sort_columns_tier1_tier2_persistence(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "pods",
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "prod-worker-0",
                        "namespace": "production",
                        "labels": {"app": "prod-worker"},
                    },
                    "spec": {
                        "nodeName": "worker-0",
                        "containers": [{"name": "worker", "image": "busybox:1.36"}],
                    },
                    "status": {
                        "phase": "Running",
                        "qosClass": "Burstable",
                        "containerStatuses": [
                            {"name": "worker", "ready": True, "restartCount": 0, "state": {"running": {}}}
                        ],
                    },
                },
                namespace="production",
            )
            kc_path = env.write_kubeconfig(
                "filter-cluster.yaml",
                contexts=[
                    {
                        "name": "filter-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "filter-ctx")

            # Session 1: Apply multi-select namespace filter, search, sort, and column hiding.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver1:
                connect_cluster_via_catalog(driver1, "filter-ctx")
                open_sidebar_view(driver1, "Pods", "Workloads")
                select_all_namespaces(driver1)
                driver1.wait_for('label:"web-app-0"')
                driver1.wait_for('label:"prod-worker-0"')
                driver1.wait_for('label:"coredns-0"')

                # Normal-click selects single namespace 'default'.
                driver1.click('label:"Namespace Filter" nth=0')
                click_dropdown_option(driver1, "default")
                driver1.wait_for('label:"web-app-0"')
                assert_absent(driver1, 'label:"coredns-0"')
                assert_absent(driver1, 'label:"prod-worker-0"')

                # Ctrl+Click adds 'production' alongside 'default'.
                driver1.click('label:"Namespace Filter" nth=0')
                click_dropdown_option(driver1, "production", mods="ctrl")
                driver1.key("escape")
                driver1.wait_for('label:"web-app-0"')
                driver1.wait_for('label:"prod-worker-0"')
                assert_absent(driver1, 'label:"coredns-0"')

                # SearchInput (250ms debounce) narrows list; Escape clears.
                driver1.key("ctrl-f")
                driver1.type_text("prod-worker")
                driver1.wait_ms(400)
                driver1.wait_for('label:"prod-worker-0"')
                assert_absent(driver1, 'label:"web-app-0"')
                driver1.key("escape")
                driver1.wait_for('label:"web-app-0"')

                # Sort toggle on Name column + hide QoS column.
                driver1.click('label:"Name" nth=0')
                driver1.click('label:"Column Settings" nth=0')
                click_dropdown_option(driver1, "QoS")
                driver1.key("escape")
                assert_absent(driver1, 'label:"QoS"')

                driver1.wait_ms(400)
                driver1.quit()

            # Assert Tier 1 hiddenTableColumns and Tier 2 selected_namespaces + sortParams persisted.
            tier1 = wait_for_tier1_store(
                env,
                "lens-user-store.json",
                lambda s: isinstance(s, dict)
                and "qos" in str((s.get("preferences") or s).get("hiddenTableColumns") or {}).lower(),
                description="hiddenTableColumns QoS in lens-user-store.json",
            )
            self.assertIn(
                "qos",
                str((tier1.get("preferences") or tier1).get("hiddenTableColumns") or {}).lower(),
            )

            tier2 = wait_for_tier2_store(
                env,
                cid,
                lambda d: set(d.get("selected_namespaces") or []) == {"default", "production"}
                and bool((d.get("table_settings") or {}).get("sortParams")),
                description="selected_namespaces and table_settings.sortParams in Tier 2 store",
            )
            self.assertEqual(set(tier2.get("selected_namespaces") or []), {"default", "production"})
            self.assertTrue(bool((tier2.get("table_settings") or {}).get("sortParams")))

            # Session 2: Restart and verify UI hydrates namespace filter & hidden column.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver2:
                connect_cluster_via_catalog(driver2, "filter-ctx")
                open_sidebar_view(driver2, "Pods", "Workloads")
                driver2.wait_for('label:"web-app-0"')
                driver2.wait_for('label:"prod-worker-0"')
                assert_absent(driver2, 'label:"coredns-0"')
                assert_absent(driver2, 'label:"QoS"')
                driver2.quit()

    @e2e_test(
        tier=3,
        features=["F14", "F24", "F26", "F28", "F32"],
        summary="T3-10: Pod Details drawer -> cross-links -> inline PortForwardDialog -> Port Forwarding lifecycle",
    )
    def test_t3_10_pod_drawer_cross_links_inline_port_forward_lifecycle(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "pf-cluster.yaml",
                contexts=[
                    {
                        "name": "pf-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "pf-ctx")
            local_port = find_free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                connect_cluster_via_catalog(driver, "pf-ctx")
                open_sidebar_view(driver, "Pods", "Workloads")
                driver.click('label:"web-app-0" nth=0')
                driver.wait_for('label:"Close Drawer"')

                # Cross-resource link: Pod -> Node worker-0 -> back to Pod web-app-0.
                click_drawer_element(driver, "worker-0")
                driver.wait_for('label:"Node: worker-0"')
                click_drawer_element(driver, "web-app-0")
                driver.wait_for('label:"Pod: web-app-0"')

                # Inline Port Forward from Pod Details Drawer -> PortForwardDialog.
                driver.click('label:"Forward..." nth=0')
                driver.wait_for('label:"Local port"')
                driver.click('label:"Local port" nth=0')
                driver.key("ctrl-a")
                driver.type_text(str(local_port))
                # Uncheck Open in Browser to keep headless Xvfb clean.
                driver.click('label:"Open in Browser" nth=0')
                click_dialog_option(driver, "Start")

                poll_until(
                    lambda: len(srv.get_requests(path_contains="/portforward")) > 0,
                    timeout=15.0,
                    description="/portforward API request on MockK8sServer",
                )

                # Close Pod: web-app-0 Details Drawer before navigating to Port Forwarding so
                # the right-hand Drawer never occludes row action buttons or retains 'web-app-0'.
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # Inspect and exercise full Port Forwarding lifecycle (Edit -> Stop -> Start -> Remove).
                open_sidebar_view(driver, "Port Forwarding", "Network")
                driver.wait_for('label:"web-app-0"')
                driver.wait_for('label:"Active"')

                wait_for_tier2_store(
                    env,
                    cid,
                    lambda d: len(d.get("port_forwards") or []) >= 1,
                    description="active port_forwards persisted in Tier 2 store",
                )

                open_row_menu(driver, "web-app-0")
                driver.click('label:"Edit" nth=0')
                click_dialog_option(driver, "https")
                click_dialog_option(driver, "Modify")
                driver.wait_for('label:"https"')

                open_row_menu(driver, "web-app-0")
                driver.click('label:"Stop" nth=0')
                driver.wait_for('label:"Disabled"')

                open_row_menu(driver, "web-app-0")
                driver.click('label:"Start" nth=0')
                driver.wait_for('label:"Active"')

                open_row_menu(driver, "web-app-0")
                driver.click('label:"Remove" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Remove")
                assert_absent(driver, 'label:"web-app-0"')

                wait_for_tier2_store(
                    env,
                    cid,
                    lambda d: len(d.get("port_forwards") or []) == 0,
                    description="port_forwards cleared after Remove",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F12", "F13", "F25", "F26", "F32"],
        summary="T3-11: Deployment Scale & Restart -> Watch MODIFIED -> Live table & Workloads Overview donut update",
    )
    def test_t3_11_deployment_scale_restart_watch_modified_overview_donut(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "scale-cluster.yaml",
                contexts=[
                    {
                        "name": "scale-ctx",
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
                connect_cluster_via_catalog(driver, "scale-ctx")
                open_sidebar_view(driver, "Deployments", "Workloads")
                driver.wait_for('label:"web-app"')

                # 1. Scale Deployment 2 -> 5 via DeploymentScaleDialog.
                open_row_menu(driver, "web-app")
                driver.click('label:"Scale" nth=0')
                driver.wait_for('label:"Desired number of replicas"')
                driver.click('label:"Desired number of replicas" nth=0')
                driver.key("ctrl-a")
                driver.type_text("5")
                click_dialog_option(driver, "Scale")

                poll_until(
                    lambda: (
                        (dep := srv.get_resource("apps", "v1", "deployments", "web-app", "default"))
                        is not None
                        and (dep.get("spec") or {}).get("replicas") == 5
                    ),
                    timeout=12.0,
                    description="Deployment web-app scaled to 5 replicas in MockK8sServer",
                )
                self.assertGreater(
                    len(srv.get_requests(path_contains="/deployments/web-app/scale")),
                    0,
                    "Expected real /scale subresource mutation",
                )

                # Emit Watch MODIFIED syncing readyReplicas=5 -> table updates live without reload.
                dep_now = srv.get_resource("apps", "v1", "deployments", "web-app", "default")
                self.assertIsNotNone(dep_now)
                assert dep_now is not None
                updated = copy.deepcopy(dep_now)
                updated["status"] = {
                    "replicas": 5,
                    "readyReplicas": 5,
                    "availableReplicas": 5,
                    "updatedReplicas": 5,
                }
                srv.put_resource("apps", "v1", "deployments", updated, namespace="default")
                driver.wait_for('label:"5/5"', timeout=12.0)

                # 2. Restart Deployment -> verifies restartedAt annotation PATCH.
                open_row_menu(driver, "web-app")
                driver.click('label:"Restart" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Restart")

                poll_until(
                    lambda: bool(
                        (
                            (
                                (
                                    (srv.get_resource("apps", "v1", "deployments", "web-app", "default") or {})
                                    .get("spec")
                                    or {}
                                ).get("template")
                                or {}
                            ).get("metadata")
                            or {}
                        )
                        .get("annotations", {})
                        .get("kubectl.kubernetes.io/restartedAt")
                    ),
                    timeout=12.0,
                    description="kubectl.kubernetes.io/restartedAt annotation set on Deployment",
                )

                # 3. Workloads Overview donut reacts live to newly added Deployment watch event (1 -> 2).
                open_sidebar_view(driver, "Overview", "Workloads")
                driver.wait_for('label:"Deployments"')
                poll_until(
                    lambda: _workloads_overview_deployment_count_visible(driver, 1),
                    timeout=12.0,
                    description="Workloads Overview Deployments donut showing count 1 prior to watch insert",
                )
                self.assertFalse(
                    _workloads_overview_deployment_count_visible(driver, 2),
                    "Workloads Overview Deployments donut must not show count 2 before watch-live-deploy is inserted",
                )

                srv.put_resource(
                    "apps",
                    "v1",
                    "deployments",
                    {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "metadata": {"name": "watch-live-deploy", "namespace": "default"},
                        "spec": {
                            "replicas": 1,
                            "selector": {"matchLabels": {"app": "watch-live"}},
                            "template": {
                                "metadata": {"labels": {"app": "watch-live"}},
                                "spec": {"containers": [{"name": "c", "image": "nginx:1.25"}]},
                            },
                        },
                        "status": {"replicas": 1, "readyReplicas": 1, "availableReplicas": 1},
                    },
                    namespace="default",
                )
                poll_until(
                    lambda: _workloads_overview_deployment_count_visible(driver, 2),
                    timeout=15.0,
                    description="Workloads Overview Deployments donut updating live from 1 to 2 after watch ADDED",
                )
                driver.frame(3)
                img = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img)
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F13", "F27", "F33"],
        summary="T3-12: ConfigMap inline edit + Secret base64 reveal/edit + Edit Resource Dock RFC 6902 patch & edit-resource-version",
    )
    def test_t3_12_configmap_secret_reveal_edit_resource_dock_rfc6902_patch(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "config-cluster.yaml",
                contexts=[
                    {
                        "name": "config-ctx",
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
                connect_cluster_via_catalog(driver, "config-ctx")

                # 1. ConfigMap inline edit & Save.
                open_sidebar_view(driver, "Config Maps", "Config")
                driver.click('label:"app-config" nth=0')
                driver.wait_for('label:"LOG_LEVEL"')
                driver.click('label:"LOG_LEVEL" nth=0')
                driver.key("ctrl-a")
                driver.type_text("debug")
                driver.click('label:"Save" nth=0')

                poll_until(
                    lambda: (
                        (cm := srv.get_resource("", "v1", "configmaps", "app-config", "default"))
                        is not None
                        and (cm.get("data") or {}).get("LOG_LEVEL") == "debug"
                    ),
                    timeout=12.0,
                    description="ConfigMap app-config LOG_LEVEL updated to debug",
                )

                # 2. Secret base64 reveal, plaintext edit & auto re-encode on Save.
                open_sidebar_view(driver, "Secrets", "Config")
                driver.click('label:"app-secret" nth=0')
                driver.wait_for('label:"password"')
                assert_absent(driver, 'label:"s3cr3t-pass"', timeout=2.0)

                driver.click('label:"Reveal password" nth=0')
                driver.wait_for('label:"s3cr3t-pass"')
                driver.click('label:"s3cr3t-pass" nth=0')
                driver.key("ctrl-a")
                driver.type_text("rotated-pass-2026")
                driver.click('label:"Save" nth=0')

                expected_b64 = base64.b64encode(b"rotated-pass-2026").decode("ascii")
                poll_until(
                    lambda: (
                        (sec := srv.get_resource("", "v1", "secrets", "app-secret", "default"))
                        is not None
                        and (sec.get("data") or {}).get("password") == expected_b64
                    ),
                    timeout=12.0,
                    description="Secret app-secret password base64 re-encoded to rotated-pass-2026",
                )

                # 3. Edit Resource Dock tab -> RFC 6902 JSON Patch + k8slens-edit-resource-version label.
                # Attach k8slens-edit-resource-version=v1 under metadata.labels before editing (Survey 2 §1.5.6 & EC#17).
                cm_seed = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                self.assertIsNotNone(cm_seed)
                assert cm_seed is not None
                cm_labeled = copy.deepcopy(cm_seed)
                cm_labeled.setdefault("metadata", {}).setdefault("labels", {})[
                    "k8slens-edit-resource-version"
                ] = "v1"
                srv.put_resource("", "v1", "configmaps", cm_labeled, namespace="default")

                open_sidebar_view(driver, "Config Maps", "Config")
                driver.click('label:"app-config" nth=0')
                srv.clear_requests()
                driver.click('label:"Edit" nth=0')
                driver.wait_for('label:"Save & Close"')

                driver.click('label:"YAML Editor" nth=0')
                driver.key("ctrl-a")
                patched_yaml = (
                    "apiVersion: v1\n"
                    "kind: ConfigMap\n"
                    "metadata:\n"
                    "  name: app-config\n"
                    "  namespace: default\n"
                    "  labels:\n"
                    "    tier: patched\n"
                    "    k8slens-edit-resource-version: v1\n"
                    "data:\n"
                    "  LOG_LEVEL: debug\n"
                    "  app.yaml: |\n"
                    "    port: 8080\n"
                )
                driver.type_text(patched_yaml)
                driver.click('label:"Save & Close" nth=0')

                patch_reqs = poll_until(
                    lambda: [
                        r
                        for r in srv.get_requests("PATCH", "/api/v1/namespaces/default/configmaps/app-config")
                        if "application/json-patch+json" in get_header(r, "content-type").lower()
                    ],
                    timeout=12.0,
                    description="RFC 6902 application/json-patch+json PATCH on app-config",
                )
                ops = patch_reqs[-1].body_json()
                self.assertIsInstance(ops, list)
                self.assertGreater(len(ops), 0)
                self.assertTrue(all(isinstance(op, dict) and "op" in op and "path" in op for op in ops))
                self.assertFalse(
                    any(
                        op.get("op") == "remove"
                        and "k8slens-edit-resource-version" in str(op.get("path", ""))
                        for op in ops
                    ),
                    f"RFC 6902 PATCH must not strip k8slens-edit-resource-version label: ops={ops!r}",
                )

                cm_after = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                self.assertIsNotNone(cm_after)
                assert cm_after is not None
                labels_after = (cm_after.get("metadata") or {}).get("labels") or {}
                self.assertEqual(labels_after.get("tier"), "patched")
                self.assertEqual(
                    labels_after.get("k8slens-edit-resource-version"),
                    "v1",
                    f"Expected metadata.labels['k8slens-edit-resource-version'] == 'v1', got {labels_after!r}",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F12", "F13", "F24", "F32"],
        summary="T3-13: Multi-select checkboxes + Bulk delete FAB + ConfirmDialog >5 truncation -> Watch DELETED removes rows",
    )
    def test_t3_13_multiselect_bulk_delete_fab_confirm_truncation_watch_deleted(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            for idx in range(1, 8):
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": f"bulk-cm-{idx}", "namespace": "default"},
                        "data": {"index": str(idx)},
                    },
                    namespace="default",
                )
            kc_path = env.write_kubeconfig(
                "bulk-cluster.yaml",
                contexts=[
                    {
                        "name": "bulk-ctx",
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
                connect_cluster_via_catalog(driver, "bulk-ctx")
                open_sidebar_view(driver, "Config Maps", "Config")
                driver.click('label:"Namespace Filter" nth=0')
                click_dropdown_option(driver, "default")

                driver.key("ctrl-f")
                driver.type_text("bulk-cm-")
                driver.wait_ms(400)
                driver.wait_for('label:"bulk-cm-1"')
                driver.wait_for('label:"bulk-cm-7"')

                # Select all 7 filtered ConfigMaps and trigger floating '-' Bulk Delete FAB.
                driver.click('label:"Select All" nth=0')
                driver.wait_for('label:"Remove selected items"')
                srv.clear_requests()
                driver.click('label:"Remove selected items" nth=0')

                # ConfirmDialog MUST truncate >5 items with "... and 2 more".
                wait_for_text_containing(driver, "and 2 more", timeout=10.0)
                click_dialog_option(driver, "Remove")

                poll_until(
                    lambda: len(
                        [
                            r
                            for r in srv.get_requests("DELETE", "/api/v1/namespaces/default/configmaps/bulk-cm-")
                            if r.status_code in (200, 202)
                        ]
                    )
                    == 7,
                    timeout=15.0,
                    description="7 DELETE requests for bulk-cm-1..7",
                )
                remaining = [
                    cm["metadata"]["name"]
                    for cm in srv.list_resources("", "v1", "configmaps", namespace="default")
                    if str((cm.get("metadata") or {}).get("name", "")).startswith("bulk-cm-")
                ]
                self.assertEqual(remaining, [])

                # Watch DELETED removes rows and hides the floating Bulk Delete FAB.
                assert_absent(driver, 'label:"bulk-cm-1"')
                assert_absent(driver, 'label:"bulk-cm-7"')
                assert_absent(driver, 'label:"Remove selected items"')
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F06", "F08", "F13", "F24", "F33"],
        summary="T3-14: Create Resource Dock (built-in + user template, multi-doc YAML) -> Success toast click -> Opens object Drawer",
    )
    def test_t3_14_create_resource_dock_templates_multidoc_toast_opens_drawer(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            multi_doc_yaml = (
                "apiVersion: v1\n"
                "kind: ConfigMap\n"
                "metadata:\n"
                "  name: multi-doc-cm\n"
                "  namespace: default\n"
                "data:\n"
                "  source: user-template\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: multi-doc-svc\n"
                "  namespace: default\n"
                "spec:\n"
                "  ports:\n"
                "    - port: 8081\n"
                "      targetPort: 8080\n"
            )
            env.write_user_template("custom/my-stack.yaml", multi_doc_yaml)
            kc_path = env.write_kubeconfig(
                "create-cluster.yaml",
                contexts=[
                    {
                        "name": "create-ctx",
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
                connect_cluster_via_catalog(driver, "create-ctx")
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Create resource" nth=0')

                # Verify both built-in (including exact upstream DeamonSet.yaml) and user templates appear.
                driver.click('label:"Select Template" nth=0')
                driver.wait_for('label:"Deployment.yaml"')
                driver.wait_for('label:"DeamonSet.yaml"')
                driver.wait_for('label:"my-stack.yaml"')
                driver.click('label:"my-stack.yaml" nth=0')

                srv.clear_requests()
                driver.click('label:"Create" nth=0')

                poll_until(
                    lambda: (
                        srv.get_resource("", "v1", "configmaps", "multi-doc-cm", "default") is not None
                        and srv.get_resource("", "v1", "services", "multi-doc-svc", "default") is not None
                    ),
                    timeout=15.0,
                    description="multi-doc ConfigMap multi-doc-cm and Service multi-doc-svc created",
                )
                self.assertGreater(len(srv.get_requests("POST", "/configmaps")), 0)
                self.assertGreater(len(srv.get_requests("POST", "/services")), 0)

                # Clickable success toast opens KubeObjectDetails Drawer directly for multi-doc-cm.
                driver.wait_for('label:"multi-doc-cm"', timeout=10.0)
                driver.click('label:"multi-doc-cm" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"ConfigMap: multi-doc-cm"')
                driver.wait_for('label:"user-template"')
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F08", "F13", "F26", "F33"],
        summary="T3-15: Pod Logs trigger -> Container switch + Previous + Timestamps + Scroll +500 + Search + Download",
    )
    def test_t3_15_pod_logs_trigger_container_previous_timestamps_scroll500_search_download(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            app_lines = [
                f"2026-12-25T10:{(i // 60) % 60:02d}:{i % 60:02d}Z line-{i:04d} "
                + ("ERROR_MARKER_XYZ" if i in (550, 600, 640) else "steady-state")
                for i in range(1, 651)
            ]
            srv.set_pod_logs(
                "default",
                "web-app-0",
                "app",
                lines=app_lines,
                previous_lines=[
                    "2026-12-25T09:50:00Z PREV_CRASH_LINE_1",
                    "2026-12-25T09:50:01Z PREV_CRASH_LINE_2",
                ],
            )
            srv.set_pod_logs(
                "default",
                "web-app-0",
                "sidecar",
                lines=[f"2026-12-25T10:00:{i:02d}Z SIDECAR_PROXY_READY_{i}" for i in range(1, 21)],
            )
            kc_path = env.write_kubeconfig(
                "logs-cluster.yaml",
                contexts=[
                    {
                        "name": "logs-ctx",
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
                connect_cluster_via_catalog(driver, "logs-ctx")
                open_sidebar_view(driver, "Pods", "Workloads")
                srv.clear_requests()

                open_row_menu(driver, "web-app-0")
                driver.click('label:"Logs" nth=0')
                wait_for_text_containing(driver, "line-0650", timeout=15.0)

                # Timestamps toggle ON -> verify RFC3339 timestamp prefix appears & timestamps=true sent -> OFF disappears.
                # Tail-500 ends at line-0650 (2026-12-25T10:10:50Z), strictly distinct from OpenLens's
                # persistent "Logs from 2026-12-25T10:02:31Z" bottom status bar.
                assert_text_absent_containing(
                    driver, "2026-12-25T10:10:", timeout=4.0, exclude_prefixes=("Logs from",)
                )
                driver.click('label:"Show timestamps" nth=0')
                poll_until(
                    lambda: any(
                        (r.query_params().get("timestamps") or [""])[0].lower() in ("true", "1")
                        for r in srv.get_requests("GET", "/pods/web-app-0/log")
                    ),
                    timeout=10.0,
                    description="timestamps=true query parameter on /pods/web-app-0/log",
                )
                wait_for_text_containing(
                    driver, "2026-12-25T10:10:", timeout=10.0, exclude_prefixes=("Logs from",)
                )
                driver.click('label:"Show timestamps" nth=0')
                assert_text_absent_containing(
                    driver, "2026-12-25T10:10:", timeout=6.0, exclude_prefixes=("Logs from",)
                )

                # Search bar with Enter / Shift+Enter match navigation.
                driver.click('label:"Search logs" nth=0')
                driver.type_text("ERROR_MARKER_XYZ")
                driver.wait_for('label:"1 / 3"')
                driver.key("enter")
                driver.wait_for('label:"2 / 3"')
                driver.key("shift-enter")
                driver.wait_for('label:"1 / 3"')
                driver.key("escape")

                # Load older +500 lines (tailLines increases >= 1000) -> line-0001 becomes visible.
                driver.click('label:"Load more logs" nth=0')
                poll_until(
                    lambda: any(
                        int((r.query_params().get("tailLines") or ["0"])[0]) >= 1000
                        for r in srv.get_requests("GET", "/pods/web-app-0/log")
                    ),
                    timeout=12.0,
                    description="tailLines >= 1000 after +500 scroll-up load",
                )
                wait_for_text_containing(driver, "line-0001", timeout=12.0)

                # Show previous terminated container toggle.
                driver.click('label:"Show previous terminated container" nth=0')
                wait_for_text_containing(driver, "PREV_CRASH_LINE_1", timeout=12.0)
                poll_until(
                    lambda: any(
                        (r.query_params().get("previous") or [""])[0].lower() in ("true", "1")
                        for r in srv.get_requests("GET", "/pods/web-app-0/log")
                    ),
                    timeout=10.0,
                    description="previous=true pod log request",
                )
                driver.click('label:"Show previous terminated container" nth=0')

                # Container switch app -> sidecar.
                driver.click('label:"Container" nth=0')
                click_dropdown_option(driver, "sidecar")
                wait_for_text_containing(driver, "SIDECAR_PROXY_READY_1", timeout=12.0)
                poll_until(
                    lambda: any(
                        (r.query_params().get("container") or [""])[0] == "sidecar"
                        for r in srv.get_requests("GET", "/pods/web-app-0/log")
                    ),
                    timeout=10.0,
                    description="container=sidecar pod log request",
                )

                # Download -> All logs issues uncapped /log request (without tailLines).
                srv.clear_requests()
                driver.click('label:"Download" nth=0')
                driver.click('label:"All logs" nth=0')
                poll_until(
                    lambda: any(
                        "tailLines" not in r.query_params()
                        for r in srv.get_requests("GET", "/pods/web-app-0/log")
                    ),
                    timeout=12.0,
                    description="uncapped GET /pods/web-app-0/log for Download All logs",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F21", "F22", "F24", "F32", "F33"],
        summary="T3-16: Layered Escape priority (Dialog -> SearchInput -> Command Palette -> Drawer -> SettingLayout) + Dock shortcuts",
    )
    def test_t3_16_layered_escape_priority_and_dock_shortcuts(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "escape-cluster.yaml",
                contexts=[
                    {
                        "name": "escape-ctx",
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
                connect_cluster_via_catalog(driver, "escape-ctx")
                open_sidebar_view(driver, "Pods", "Workloads")

                # Open Details Drawer, then ConfirmDialog on top of Drawer.
                driver.click('label:"web-app-0" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')

                # Escape #1: Dismisses ONLY Dialog; Drawer remains open.
                driver.key("escape")
                assert_absent(driver, 'label:"Cancel"')
                driver.wait_for('label:"Close Drawer"')

                # Escape #2: Clears ONLY SearchInput; Drawer remains open.
                driver.key("ctrl-f")
                driver.type_text("web-app")
                driver.wait_ms(400)
                assert_absent(driver, 'label:"crashloop-pod"', timeout=6.0)
                driver.key("escape")
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"crashloop-pod"')

                # Escape #3: Closes ONLY Command Palette; Drawer remains open.
                driver.key("ctrl-shift-p")
                driver.wait_for('label:"Command Palette"')
                driver.key("escape")
                assert_absent(driver, 'label:"Command Palette"')
                driver.wait_for('label:"Close Drawer"')

                # Escape #4: Closes Details Drawer itself.
                driver.key("escape")
                assert_absent(driver, 'label:"Close Drawer"')

                # Escape #5: Closes SettingLayout (Preferences).
                driver.key("ctrl-,")
                driver.wait_for('label:"Preferences"')
                driver.key("escape")
                assert_absent(driver, 'label:"Preferences"')

                # Dock shortcuts: prev tab (ctrl-,), next tab (ctrl-.), close tab (ctrl-w), minimize (shift-escape).
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Terminal session" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Create resource" nth=0')
                driver.wait_for('label:"Select Template"')

                driver.key("ctrl-,")
                assert_absent(driver, 'label:"Select Template"', timeout=6.0)
                assert_absent(driver, 'label:"App"', timeout=2.0)
                driver.key("ctrl-.")
                driver.wait_for('label:"Select Template"')

                driver.key("ctrl-w")
                assert_absent(driver, 'label:"Select Template"')

                driver.key("shift-escape")
                assert_absent(driver, 'label:"Close Dock"')
                driver.quit()


if __name__ == "__main__":
    unittest.main()
