"""Tier 3 Pairwise Cross-Feature Interactions: Helm, CRDs, Prometheus Metrics, Node Shell & HNC/RBAC (T3-17 to T3-24).

All tests execute the real compiled ``kube-horizon`` binary via ``KubeHorizonDriver``
against isolated ``MockK8sServer``, ``MockHelmRepoServer``, and ``IsolatedTestEnv``
fixtures. Zero skips and zero third-party imports are permitted.
"""

from __future__ import annotations

import collections
import unittest
from typing import Any

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    cluster_id_for,
    e2e_test,
    resolve_driver_binary,
)
from tests.e2e.tier3 import (
    NodeShellReadyWatcher,
    _is_sidebar_el,
    assert_absent,
    assert_disabled,
    click_bottom_most,
    click_dialog_option,
    click_dropdown_option,
    connect_cluster_via_catalog,
    delete_dummy_helm_secret,
    extract_promql_query,
    get_header,
    open_row_menu,
    open_sidebar_view,
    poll_until,
    run_isolated_helm,
    seed_helm_v3_release,
    select_all_namespaces,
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


def _resolve_sidebar_crd_group(driver: KubeHorizonDriver, plain_group: str) -> str:
    """Resolve the visible sidebar CRD group label (soft-break '\\u200b.' or plain group)."""
    zw_group = plain_group.replace(".", "\u200b.")

    def _find_group() -> str | None:
        for candidate in (zw_group, plain_group):
            reply = driver.find(f'label:"{candidate}"')
            if not reply.get("ok"):
                raise AssertionError(
                    f"driver.find dynamic CRD group {candidate!r} failed: {reply!r}"
                )
            if any(
                el.get("visible", True)
                and not el.get("disabled", False)
                and _is_sidebar_el(el)
                for el in (reply.get("elements") or [])
            ):
                return candidate
        return None

    return poll_until(
        _find_group,
        timeout=15.0,
        description=f"sidebar CRD group {plain_group!r}",
    )


class TestHelmCrdMetricsInteractions(unittest.TestCase):
    """Tier 3 pairwise interactions T3-17 through T3-24."""

    @e2e_test(
        tier=3,
        features=["F16", "F21", "F30", "F32", "F33"],
        summary="T3-17: AddCustomHelmRepoDialog (Auth+TLS) -> Helm Charts (deprecated disabled) -> Install Chart Dock -> Show Notes",
    )
    def test_t3_17_custom_helm_repo_auth_tls_deprecated_disabled_install_show_notes(self) -> None:
        with (
            MockK8sServer(use_tls=True) as srv,
            MockHelmRepoServer(use_tls=True, username="helmuser", password="helmpassword") as repo,
            IsolatedTestEnv() as env,
        ):
            srv.seed_default_cluster()
            delete_dummy_helm_secret(srv)
            kc_path = env.write_kubeconfig(
                "helm-install.yaml",
                contexts=[
                    {
                        "name": "helm-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            self.assertIsNotNone(repo.ca_cert_path)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                # 1. Add custom authenticated TLS Helm repo via Preferences -> Kubernetes.
                driver.key("ctrl-,")
                driver.click('label:"Kubernetes" nth=0')
                driver.click('label:"Add Custom Helm Repo" nth=0')
                driver.wait_for('label:"Helm repo name"')

                driver.click('label:"Helm repo name" nth=0')
                driver.type_text("e2e-tls-repo")
                driver.click('label:"URL" nth=0')
                driver.type_text(repo.url)
                driver.click('label:"Username" nth=0')
                driver.type_text("helmuser")
                driver.click('label:"Password" nth=0')
                driver.type_text("helmpassword")
                driver.click('label:"CA file" nth=0')
                driver.type_text(str(repo.ca_cert_path))
                click_dialog_option(driver, "Add")
                driver.wait_for('label:"e2e-tls-repo"', timeout=15.0)
                driver.key("escape")

                # 2. Browse Helm Charts, verify v0.9.0-deprecated is disabled, install 1.1.0.
                connect_cluster_via_catalog(driver, "helm-ctx")
                open_sidebar_view(driver, "Charts", "Helm")
                driver.key("ctrl-f")
                driver.type_text("sample-app")
                driver.wait_ms(350)
                driver.click('label:"sample-app" nth=0')
                driver.wait_for('label:"Close Drawer"')

                click_bottom_most(driver, "Version")
                assert_disabled(driver, 'label:"0.9.0-deprecated" nth=0')
                click_dropdown_option(driver, "1.1.0")
                driver.wait_for('label:"sample-app"')

                driver.click('label:"Install" nth=0')
                driver.wait_for('label:"Release Name"')
                driver.click('label:"Release Name" nth=0')
                driver.key("ctrl-a")
                driver.type_text("e2e-demo-rel")
                click_bottom_most(driver, "Install")

                driver.wait_for('label:"Installation complete!"', timeout=30.0)
                driver.wait_for('label:"View Helm Release"')
                driver.click('label:"Show Notes" nth=0')
                wait_for_text_containing(driver, "e2e-demo-rel", timeout=10.0)
                driver.key("escape")
                driver.quit()

            # Verify authenticated HTTPS Helm repo requests and K8s Helm release + manifest creation.
            auth_index_reqs = [
                r
                for r in repo.recorded_requests
                if r.path.endswith("/index.yaml")
                and r.status_code == 200
                and get_header(r, "authorization").startswith("Basic ")
            ]
            auth_tgz_reqs = [
                r
                for r in repo.recorded_requests
                if r.path.endswith("/charts/sample-app-1.1.0.tgz")
                and r.status_code == 200
                and get_header(r, "authorization").startswith("Basic ")
            ]
            self.assertGreater(len(auth_index_reqs), 0, "Expected Basic-auth GET /index.yaml")
            self.assertGreater(len(auth_tgz_reqs), 0, "Expected Basic-auth GET /charts/sample-app-1.1.0.tgz")

            rel_secret = srv.get_resource(
                "", "v1", "secrets", "sh.helm.release.v1.e2e-demo-rel.v1", namespace="default"
            )
            self.assertIsNotNone(rel_secret, "Expected Helm v3 release secret sh.helm.release.v1.e2e-demo-rel.v1")
            self.assertGreater(len(srv.get_requests("POST", "/deployments")), 0)

    @e2e_test(
        tier=3,
        features=["F12", "F16", "F30", "F32", "F33"],
        summary="T3-18: helm.sh/release.v1 watch reactivity -> ReleaseDetailsDrawer values edit -> Upgrade Chart -> Rollback dialog",
    )
    def test_t3_18_helm_secret_watch_release_drawer_values_upgrade_rollback(self) -> None:
        resolve_driver_binary()
        with (
            MockK8sServer(use_tls=True) as srv,
            MockHelmRepoServer(use_tls=False) as repo,
            IsolatedTestEnv() as env,
        ):
            srv.seed_default_cluster()
            delete_dummy_helm_secret(srv)
            kc_path = env.write_kubeconfig(
                "helm-rev.yaml",
                contexts=[
                    {
                        "name": "helm-rev-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            run_isolated_helm(env, kc_path, ["repo", "add", "e2e-repo", repo.url])

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                connect_cluster_via_catalog(driver, "helm-rev-ctx")
                open_sidebar_view(driver, "Releases", "Helm")
                assert_absent(driver, 'label:"rev-demo"', timeout=2.0)

                # Out-of-band creation of sh.helm.release.v1.rev-demo.v1 broadcasts Watch ADDED -> reactive table update.
                seed_helm_v3_release(
                    srv,
                    release_name="rev-demo",
                    namespace="default",
                    chart_name="sample-app",
                    chart_version="1.0.0",
                    revision=1,
                    replica_count=1,
                )
                driver.wait_for('label:"rev-demo"', timeout=20.0)

                # Inline Values edit in ReleaseDetailsDrawer -> Revision 2.
                driver.click('label:"rev-demo" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.click('label:"Values Editor" nth=0')
                driver.key("ctrl-a")
                driver.type_text("replicaCount: 2\n")
                driver.click('label:"Save" nth=0')

                poll_until(
                    lambda: srv.get_resource(
                        "", "v1", "secrets", "sh.helm.release.v1.rev-demo.v2", namespace="default"
                    ),
                    timeout=20.0,
                    description="Helm release revision 2 secret after inline values save",
                )

                # Upgrade Chart Dock tab -> version 1.1.0 -> Revision 3.
                driver.click('label:"Upgrade" nth=0')
                driver.wait_for('label:"Upgrade & Close"')
                click_bottom_most(driver, "Version")
                click_dropdown_option(driver, "1.1.0")
                driver.click('label:"Upgrade & Close" nth=0')

                poll_until(
                    lambda: srv.get_resource(
                        "", "v1", "secrets", "sh.helm.release.v1.rev-demo.v3", namespace="default"
                    ),
                    timeout=25.0,
                    description="Helm release revision 3 secret after Upgrade Chart to 1.1.0",
                )
                driver.wait_for('label:"1.1.0"', timeout=15.0)

                # Close ReleaseDetailsDrawer cleanly before opening trailing 3-dot row menu for Rollback.
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # Rollback via HelmReleaseRollbackDialog to Revision 1 -> Revision 4 (1.0.0).
                open_row_menu(driver, "rev-demo")
                driver.click('label:"Rollback" nth=0')
                driver.wait_for('label:"Select revision"')
                click_dialog_option(driver, "Select revision")
                click_dialog_option(driver, "1")
                click_dialog_option(driver, "Rollback")

                poll_until(
                    lambda: srv.get_resource(
                        "", "v1", "secrets", "sh.helm.release.v1.rev-demo.v4", namespace="default"
                    ),
                    timeout=25.0,
                    description="Helm release revision 4 secret after rollback to revision 1",
                )
                driver.wait_for('label:"1.0.0"', timeout=15.0)
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F16", "F24", "F30"],
        summary="T3-19: ReleaseDetailsDrawer grouped managed resources -> Click link -> Opens KubeObjectDetails Drawer",
    )
    def test_t3_19_release_details_drawer_managed_resources_link_opens_object_drawer(self) -> None:
        resolve_driver_binary()
        with (
            MockK8sServer(use_tls=True) as srv,
            MockHelmRepoServer(use_tls=False) as repo,
            IsolatedTestEnv() as env,
        ):
            srv.seed_default_cluster()
            delete_dummy_helm_secret(srv)
            kc_path = env.write_kubeconfig(
                "helm-links.yaml",
                contexts=[
                    {
                        "name": "helm-links-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            run_isolated_helm(env, kc_path, ["repo", "add", "e2e-repo", repo.url])
            seed_helm_v3_release(
                srv,
                release_name="linked-rel",
                namespace="default",
                chart_name="sample-app",
                chart_version="1.1.0",
                revision=1,
                replica_count=1,
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                connect_cluster_via_catalog(driver, "helm-links-ctx")
                open_sidebar_view(driver, "Releases", "Helm")
                driver.click('label:"linked-rel" nth=0')
                driver.wait_for('label:"Close Drawer"')

                # Verify grouped managed resources extracted from real Helm release manifest.
                driver.wait_for('label:"Resources"')
                driver.wait_for('label:"ConfigMap"')
                driver.wait_for('label:"Deployment"')
                driver.wait_for('label:"Service"')
                driver.wait_for('label:"linked-rel-sample-app"')

                srv.clear_requests()
                driver.click('label:"Deployment: linked-rel-sample-app" nth=0')
                driver.wait_for('label:"Deployment: linked-rel-sample-app"')
                driver.wait_for('label:"Events"')

                poll_until(
                    lambda: len(
                        srv.get_requests(
                            "GET", "/apis/apps/v1/namespaces/default/deployments/linked-rel-sample-app"
                        )
                    )
                    > 0,
                    timeout=12.0,
                    description="GET Deployment linked-rel-sample-app when clicking Helm managed resource link",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F11", "F13", "F23", "F31"],
        summary="T3-20: CRD registration -> Dynamic sidebar group (\\u200b.) -> JSONPath printer columns -> Unserved version warning",
    )
    def test_t3_20_crd_dynamic_sidebar_jsonpath_printer_columns_unserved_warning(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "gadgets.legacy.kube-horizon.io"},
                    "spec": {
                        "group": "legacy.kube-horizon.io",
                        "scope": "Namespaced",
                        "names": {
                            "plural": "gadgets",
                            "singular": "gadget",
                            "kind": "Gadget",
                            "listKind": "GadgetList",
                        },
                        "versions": [
                            {
                                "name": "v1alpha1",
                                "served": False,
                                "storage": True,
                                "schema": {"openAPIV3Schema": {"type": "object"}},
                            }
                        ],
                    },
                },
                served=False,
            )
            kc_path = env.write_kubeconfig(
                "crd-cluster.yaml",
                contexts=[
                    {
                        "name": "crd-ctx",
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
                connect_cluster_via_catalog(driver, "crd-ctx")
                open_sidebar_view(driver, "Definitions", "Custom Resources")
                driver.wait_for('label:"widgets.example.kube-horizon.io"')
                driver.wait_for('label:"gadgets.legacy.kube-horizon.io"')

                # Dynamic sidebar CRD group (soft-break '\u200b.' or normalized group label) -> Widget list.
                grp_label = _resolve_sidebar_crd_group(driver, "example.kube-horizon.io")
                open_sidebar_view(driver, "Widget", grp_label)

                # Table displays priority==0 JSONPath columns (Replicas=3, Phase=Ready), hides priority==1 (Endpoint).
                driver.wait_for('label:"alpha-widget"')
                driver.wait_for('label:"Replicas"')
                driver.wait_for('label:"Phase"')
                driver.wait_for('label:"Ready"')
                assert_absent(driver, 'label:"Endpoint"', timeout=2.0)

                # Details Drawer renders ALL additionalPrinterColumns including priority==1 Endpoint.
                driver.click('label:"alpha-widget" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"Endpoint"')
                driver.wait_for('label:"https://alpha.widgets.local"')
                driver.key("escape")

                # Unserved CRD (served: false) displays explicit warning instead of crashing.
                legacy_grp_label = _resolve_sidebar_crd_group(driver, "legacy.kube-horizon.io")
                open_sidebar_view(driver, "Gadget", legacy_grp_label)
                driver.wait_for('label:"Preferred version (legacy.kube-horizon.io/v1alpha1) is not served"', timeout=12.0)
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F15", "F25"],
        summary="T3-21: Prometheus auto-detection (lens/helm/operator) -> Overview charts + Over-limit warning + 12 resource metrics drawers",
    )
    def test_t3_21_prometheus_autodetect_overview_overlimit_12_resource_drawers(self) -> None:
        # Part 1: Full 'lens' provider session with Overview switchers, Over-Limit warning, and 12 metric resource types.
        with MockK8sServer(use_tls=True, prometheus_provider="lens") as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "prom-lens.yaml",
                contexts=[
                    {
                        "name": "prom-lens-ctx",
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
                connect_cluster_via_catalog(driver, "prom-lens-ctx")
                poll_until(
                    lambda: len(
                        srv.get_requests(
                            path_contains="/api/v1/namespaces/lens-metrics/services/prometheus:80/proxy/api/v1/query_range"
                        )
                    )
                    > 0,
                    timeout=18.0,
                    description="auto-detected lens Prometheus query_range call",
                )

                # Overview Node Role & Metric switchers.
                driver.click('label:"Master" nth=0')
                driver.click('label:"Memory" nth=0')
                driver.click('label:"Worker" nth=0')
                driver.click('label:"CPU" nth=0')

                # Over-limit warning verification.
                srv.set_prometheus_mode("over_limit")
                driver.click('label:"Memory" nth=0')
                driver.click('label:"CPU" nth=0')
                driver.wait_for('label:"Specified limits are higher than node capacity!"', timeout=15.0)
                srv.set_prometheus_mode("ok")

                # Exercise all 12 metric resource types:
                # 1. Cluster (Overview verified above) + 2..12: Node, Pod & Container, Deployment,
                # DaemonSet, StatefulSet, ReplicaSet, Job, Namespace, PVC, and Ingress.
                drawer_targets: tuple[tuple[str | None, str, str, tuple[str, ...]], ...] = (
                    (None, "Nodes", "worker-0", ("CPU", "Memory", "Disk", "Pods")),
                    ("Workloads", "Pods", "web-app-0", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Workloads", "Deployments", "web-app", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Workloads", "Daemon Sets", "node-agent", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Workloads", "Stateful Sets", "db-store", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Workloads", "Replica Sets", "web-app-6f7c8d", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Workloads", "Jobs", "nightly-backup-289100", ("CPU", "Memory", "Network", "Filesystem")),
                    (None, "Namespaces", "default", ("CPU", "Memory", "Network", "Filesystem")),
                    ("Storage", "Persistent Volume Claims", "data-pvc", ("Disk",)),
                    ("Network", "Ingresses", "web-ingress", ("Network", "Duration")),
                )
                for group_label, view_label, obj_name, metric_tabs in drawer_targets:
                    open_sidebar_view(driver, view_label, group_label)
                    if view_label == "Pods":
                        select_all_namespaces(driver)
                    srv.clear_requests()
                    driver.click(f'label:"{obj_name}" nth=0')
                    driver.wait_for('label:"Close Drawer"')
                    poll_until(
                        lambda: len(srv.get_requests(path_contains="/proxy/api/v1/query_range")) > 0,
                        timeout=12.0,
                        description=f"Prometheus query_range for {view_label}/{obj_name}",
                    )
                    for tab_lbl in metric_tabs:
                        wait_for_text_containing(driver, tab_lbl, timeout=10.0)
                    # Inside Pod Details Drawer, also verify Container metrics (resource type #4: Container).
                    if view_label == "Pods":
                        wait_for_text_containing(driver, "Containers", timeout=10.0)
                        wait_for_text_containing(driver, "app", timeout=10.0)
                        wait_for_text_containing(driver, "Filesystem", timeout=10.0)
                    driver.click('label:"Close Drawer" nth=0')
                    assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                driver.quit()

        # Part 2: Auto-detection for 'helm' and 'operator' providers without manual configuration.
        for provider, expected_proxy_fragment in (
            ("helm", "/api/v1/namespaces/monitoring/services/prometheus-server:80/proxy"),
            ("operator", "/api/v1/namespaces/monitoring/services/prometheus-operated:9090/proxy"),
        ):
            with MockK8sServer(use_tls=True, prometheus_provider=provider) as srv, IsolatedTestEnv() as env:
                srv.seed_default_cluster()
                kc_path = env.write_kubeconfig(
                    f"prom-{provider}.yaml",
                    contexts=[
                        {
                            "name": f"prom-{provider}-ctx",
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
                    connect_cluster_via_catalog(driver, f"prom-{provider}-ctx")
                    poll_until(
                        lambda: len(srv.get_requests(path_contains=expected_proxy_fragment)) > 0,
                        timeout=18.0,
                        description=f"auto-detected {provider} Prometheus proxy path {expected_proxy_fragment}",
                    )
                    driver.quit()

    @e2e_test(
        tier=3,
        features=["F15", "F21", "F25"],
        summary="T3-22: Entity Settings hiddenMetrics (Hide all/Reset) + Prometheus flaky_500 5x retry vs http_400 no-retry",
    )
    def test_t3_22_entity_hidden_metrics_prometheus_flaky500_vs_http400(self) -> None:
        with MockK8sServer(use_tls=True, prometheus_provider="lens") as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "prom-retry.yaml",
                contexts=[
                    {
                        "name": "prom-retry-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "prom-retry-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                # Part A: flaky_500 (fail_count=2) transparently retries and recovers to 200.
                srv.set_prometheus_mode("flaky_500", fail_count=2)
                srv.clear_requests()
                connect_cluster_via_catalog(driver, "prom-retry-ctx")

                poll_until(
                    lambda: (
                        any(
                            r.status_code == 500
                            for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                        )
                        and any(
                            r.status_code == 200
                            for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                        )
                    ),
                    timeout=20.0,
                    description="flaky_500 transient 500s followed by 200 retry recovery",
                )

                # Part B: http_400 fails immediately with ZERO 5x retry amplification per distinct query.
                srv.set_prometheus_mode("http_400")
                srv.clear_requests()
                open_sidebar_view(driver, "Persistent Volume Claims", "Storage")
                driver.click('label:"data-pvc" nth=0')
                driver.wait_for('label:"Close Drawer"')

                poll_until(
                    lambda: any(
                        r.status_code == 400
                        for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                    ),
                    timeout=12.0,
                    description="initial HTTP 400 Prometheus query_range response",
                )
                driver.wait_ms(2500)
                q400_reqs = [
                    r
                    for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                    if r.status_code == 400
                ]
                counts = collections.Counter(extract_promql_query(r) for r in q400_reqs)
                self.assertGreater(
                    len(counts),
                    0,
                    f"Expected >= 1 extracted PromQL query from HTTP 400 requests, got {q400_reqs!r}",
                )
                self.assertTrue(
                    all(cnt == 1 for cnt in counts.values()),
                    f"HTTP 400 must fail immediately without retry, observed counts={dict(counts)}",
                )
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)
                srv.set_prometheus_mode("ok")

                # Part C: Entity Settings -> Metrics -> Hide all metrics / Reset.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "prom-retry-ctx")
                driver.click('label:"Settings" nth=0')
                driver.click('label:"Metrics" nth=0')
                driver.click('label:"Hide all metrics" nth=0')

                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and len(((rec.get("preferences") or {}).get("hiddenMetrics")) or []) >= 12
                    ),
                    description="all 12 metric resource types persisted in hiddenMetrics",
                )
                driver.key("escape")

                # Cluster Overview suppresses Prometheus queries while all metrics are hidden.
                srv.clear_requests()
                driver.click('label:"prom-retry-ctx" nth=0')
                driver.wait_for('label:"Cluster"')
                driver.wait_ms(1200)
                self.assertEqual(
                    len(srv.get_requests(path_contains="/proxy/api/v1/query_range")),
                    0,
                    "Zero Prometheus query_range calls should fire while all metrics are hidden",
                )

                # Reset hiddenMetrics restores Overview Prometheus queries.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "prom-retry-ctx")
                driver.click('label:"Settings" nth=0')
                driver.click('label:"Metrics" nth=0')
                driver.click('label:"Reset" nth=0')
                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and len(((rec.get("preferences") or {}).get("hiddenMetrics")) or []) == 0
                    ),
                    description="hiddenMetrics cleared after Reset",
                )
                driver.key("escape")

                srv.clear_requests()
                driver.click('label:"prom-retry-ctx" nth=0')
                poll_until(
                    lambda: len(srv.get_requests(path_contains="/proxy/api/v1/query_range")) > 0,
                    timeout=15.0,
                    description="Prometheus queries resumed after hiddenMetrics Reset",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F13", "F17", "F18", "F21", "F26", "F32", "F33"],
        summary="T3-23: Entity Settings Node Shell image/secret -> Spawns node-shell-<uuid> + cleanup on close + Node Cordon/Drain",
    )
    def test_t3_23_entity_node_shell_image_secret_spawn_cleanup_cordon_drain(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "nodeshell-cluster.yaml",
                contexts=[
                    {
                        "name": "nodeshell-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "nodeshell-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                # 1. Configure Node Shell custom image and imagePullSecret in Entity Settings.
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "nodeshell-ctx")
                driver.click('label:"Settings" nth=0')
                driver.click('label:"Node Shell" nth=0')

                driver.click('label:"Node shell image" nth=0')
                driver.key("ctrl-a")
                driver.type_text("registry.local/custom-shell:1.2")
                driver.click('label:"Image pull secret" nth=0')
                driver.key("ctrl-a")
                driver.type_text("regcred-secret")
                driver.key("enter")
                driver.key("escape")

                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and (rec.get("preferences") or {}).get("nodeShellImage")
                        == "registry.local/custom-shell:1.2"
                        and (rec.get("preferences") or {}).get("imagePullSecret") == "regcred-secret"
                    ),
                    description="nodeShellImage and imagePullSecret persisted in lens-cluster-store.json",
                )

                # 2. Spawn Node Shell on worker-0 with background Running-phase readiness helper.
                driver.click('label:"nodeshell-ctx" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                driver.click('label:"Nodes" nth=0')
                driver.wait_for('label:"worker-0"')

                with NodeShellReadyWatcher(srv, namespace="kube-system") as watcher:
                    open_row_menu(driver, "worker-0")
                    driver.click('label:"Shell" nth=0')

                    captured = poll_until(
                        lambda: watcher.captured_pods[0] if watcher.captured_pods else None,
                        timeout=18.0,
                        description="node-shell-<uuid> pod creation in kube-system",
                    )

                    pod_name = str((captured.get("metadata") or {}).get("name", ""))
                    self.assertRegex(pod_name, r"^node-shell-[0-9a-f-]+$")
                    spec = captured.get("spec") or {}
                    self.assertEqual(spec.get("nodeName"), "worker-0")
                    self.assertTrue(spec.get("hostPID"))
                    self.assertTrue(spec.get("hostIPC"))
                    self.assertTrue(spec.get("hostNetwork"))
                    self.assertEqual(spec.get("priorityClassName"), "system-node-critical")
                    tolerations = spec.get("tolerations") or []
                    self.assertTrue(
                        any(t.get("operator") == "Exists" for t in tolerations),
                        f"Expected operator=Exists toleration, got {tolerations!r}",
                    )
                    self.assertEqual(spec.get("imagePullSecrets"), [{"name": "regcred-secret"}])
                    containers = spec.get("containers") or []
                    self.assertGreater(len(containers), 0)
                    shell_c = containers[0]
                    self.assertEqual(shell_c.get("image"), "registry.local/custom-shell:1.2")
                    self.assertTrue((shell_c.get("securityContext") or {}).get("privileged"))
                    cmd_str = " ".join(
                        str(x) for x in ((shell_c.get("command") or []) + (shell_c.get("args") or []))
                    )
                    self.assertIn("nsenter", cmd_str)

                    # Wait for exec/terminal dock tab to open, then close tab -> auto-deletes node-shell pod.
                    driver.wait_for('label:"Close Tab"', timeout=15.0)
                    driver.click('label:"Close Tab" nth=0')

                    poll_until(
                        lambda: (
                            srv.get_resource("", "v1", "pods", pod_name, "kube-system") is None
                            and len(
                                srv.get_requests(
                                    "DELETE", f"/api/v1/namespaces/kube-system/pods/{pod_name}"
                                )
                            )
                            > 0
                        ),
                        timeout=15.0,
                        description=f"auto-cleanup DELETE of {pod_name} on tab close",
                    )

                # 3. Node Cordon -> Uncordon -> Drain (DrainNodeConfirmDialog).
                open_row_menu(driver, "worker-0")
                driver.click('label:"Cordon" nth=0')
                poll_until(
                    lambda: (
                        (node := srv.get_resource("", "v1", "nodes", "worker-0")) is not None
                        and (node.get("spec") or {}).get("unschedulable") is True
                    ),
                    timeout=12.0,
                    description="worker-0 cordoned (spec.unschedulable=True)",
                )

                open_row_menu(driver, "worker-0")
                driver.click('label:"Uncordon" nth=0')
                poll_until(
                    lambda: (
                        (node := srv.get_resource("", "v1", "nodes", "worker-0")) is not None
                        and not bool((node.get("spec") or {}).get("unschedulable", False))
                    ),
                    timeout=12.0,
                    description="worker-0 uncordoned (spec.unschedulable=False)",
                )

                srv.clear_requests()
                open_row_menu(driver, "worker-0")
                driver.click('label:"Drain" nth=0')
                driver.wait_for('label:"Drain Node"')
                click_dialog_option(driver, "Drain")

                poll_until(
                    lambda: (
                        (node := srv.get_resource("", "v1", "nodes", "worker-0")) is not None
                        and (node.get("spec") or {}).get("unschedulable") is True
                        and len(srv.get_requests("POST", "/eviction")) > 0
                    ),
                    timeout=15.0,
                    description="worker-0 cordoned and pod evictions executed during Drain",
                )
                driver.quit()

    @e2e_test(
        tier=3,
        features=["F13", "F29", "F31", "F32"],
        summary="T3-24: HNC namespace tree + anchor-first delete + ServiceAccount KubeConfigDialog valid & 404",
    )
    def test_t3_24_hnc_tree_anchor_first_delete_sa_kubeconfig_valid_and_404(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "hnc-sa-cluster.yaml",
                contexts=[
                    {
                        "name": "hnc-sa-ctx",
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
                connect_cluster_via_catalog(driver, "hnc-sa-ctx")

                # Part A: HNC NamespaceTreeView and strict anchor-first delete ordering.
                driver.click('label:"Namespaces" nth=0')
                driver.wait_for('label:"team-parent"')
                driver.wait_for('label:"team-child"')

                driver.click('label:"team-child" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"Tree View"')
                driver.wait_for('label:"team-parent"')

                srv.clear_requests()
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Remove")

                poll_until(
                    lambda: (
                        srv.get_resource("", "v1", "namespaces", "team-child") is None
                        and srv.get_resource(
                            "hnc.x-k8s.io", "v1alpha2", "subnamespaceanchors", "team-child", "team-parent"
                        )
                        is None
                    ),
                    timeout=15.0,
                    description="HNC SubnamespaceAnchor and Namespace team-child both deleted",
                )

                anchor_idx: int | None = None
                ns_idx: int | None = None
                for idx, req in enumerate(srv.recorded_requests):
                    if req.method != "DELETE":
                        continue
                    if anchor_idx is None and "subnamespaceanchors" in req.path and "team-child" in req.path:
                        anchor_idx = idx
                    if ns_idx is None and req.path.rstrip("/").endswith("/api/v1/namespaces/team-child"):
                        ns_idx = idx

                self.assertIsNotNone(anchor_idx, "Expected DELETE subnamespaceanchors/team-child request")
                self.assertIsNotNone(ns_idx, "Expected DELETE /api/v1/namespaces/team-child request")
                assert anchor_idx is not None and ns_idx is not None
                self.assertLess(
                    anchor_idx,
                    ns_idx,
                    f"HNC anchor MUST be deleted strictly before Namespace (anchor_idx={anchor_idx}, ns_idx={ns_idx})",
                )

                # Part B: ServiceAccount KubeConfigDialog valid token -> 404 No secret found.
                open_sidebar_view(driver, "Service Accounts", "Access Control")
                driver.wait_for('label:"default"')

                open_row_menu(driver, "default")
                driver.click('label:"Kubeconfig" nth=0')
                driver.wait_for('label:"Copy"', timeout=12.0)
                driver.wait_for('label:"Download"')
                wait_for_text_containing(driver, "apiVersion: v1", timeout=12.0)
                driver.key("escape")

                # Remove SA token secret (K8s >= 1.24 edge case) -> clean 404 / No secret found error toast.
                srv.set_sa_token_present("default", "default", False)
                open_row_menu(driver, "default")
                driver.click('label:"Kubeconfig" nth=0')
                wait_for_text_containing(driver, "No secret found", timeout=12.0)
                driver.quit()


if __name__ == "__main__":
    unittest.main()
