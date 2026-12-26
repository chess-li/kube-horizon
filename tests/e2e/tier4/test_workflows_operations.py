"""Tier 4 Real-World End-User Scenarios: Cluster Operations, Helm, CRDs, Metrics, Terminal & Power-User Flows (S7 to S16).

Zero skips are permitted in S7-S16. Every scenario executes the real compiled
``kube-horizon`` binary via ``KubeHorizonDriver`` against isolated mock servers
and verifies observable external contracts.
"""

from __future__ import annotations

import base64
import collections
import os
import re
import stat
import unittest
from pathlib import Path
from typing import Any

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    cluster_id_for,
    e2e_test,
)
from tests.e2e.tier4 import (
    NodeShellReadyWatcher,
    _is_sidebar_el,
    assert_absent,
    assert_disabled,
    assert_text_absent_containing,
    click_bottom_most,
    click_dialog_option,
    click_dropdown_option,
    connect_cluster_via_catalog,
    delete_dummy_helm_secret,
    extract_promql_query,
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


def _pf_local_port(entry: dict[str, Any]) -> int:
    for key in ("forwardPort", "localPort", "local_port"):
        val = entry.get(key)
        if val is not None:
            return int(val)
    return 0


def _prometheus_provider_type(rec: dict[str, Any] | None) -> str:
    if not isinstance(rec, dict):
        return ""
    prov = (rec.get("preferences") or {}).get("prometheusProvider")
    if isinstance(prov, dict):
        return str(prov.get("type") or "").strip().lower()
    if isinstance(prov, str):
        return prov.strip().lower()
    return ""


class TestWorkflowsOperations(unittest.TestCase):
    """Tier 4 real-world operational workflows S7 through S16."""

    @e2e_test(
        tier=4,
        features=["F12", "F13", "F24", "F25", "F26", "F33"],
        summary="S7: Incident triage ClusterIssues -> Pod details -> Pod Logs (search/ts/prev/+500/download) -> Evict",
    )
    def test_s07_workload_incident_triage_issues_drawer_pod_logs_evict(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            log_lines = [
                f"2026-12-25T09:{(i // 60) % 60:02d}:{i % 60:02d}Z \x1b[33m[WARN]\x1b[0m line-{i:04d} "
                + ("NEEDLE_ERROR_42" if i in (100, 620, 950) else "normal-log")
                for i in range(1100)
            ]
            srv.set_pod_logs(
                "default",
                "crashloop-pod",
                "worker",
                lines=log_lines,
                previous_lines=[
                    "2026-12-25T08:55:00Z \x1b[31m[FATAL]\x1b[0m OOMKilled previous worker exit=137"
                ],
            )
            kc_path = env.write_kubeconfig(
                "s07-triage.yaml",
                contexts=[
                    {
                        "name": "triage-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "triage-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as driver:
                # 1. Start on Cluster Overview -> locate ClusterIssues warning for crashloop-pod.
                driver.wait_for('label:"Warnings"', timeout=20.0)
                driver.wait_for('label:"crashloop-pod"')
                driver.click('label:"crashloop-pod" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"Pod: crashloop-pod"')

                # 2. Trigger Pod Logs from Details Drawer toolbar.
                srv.clear_requests()
                driver.click('label:"Logs" nth=0')
                wait_for_text_containing(driver, "line-1099", timeout=15.0)

                # Toggle timestamps ON -> verify RFC3339 prefix renders & timestamps=true recorded -> OFF hides it.
                # Tail-500 ends at line-1099 (2026-12-25T09:18:19Z), strictly distinct from OpenLens's
                # persistent "Logs from 2026-12-25T09:10:00Z" bottom status bar.
                assert_text_absent_containing(
                    driver, "2026-12-25T09:18:", timeout=4.0, exclude_prefixes=("Logs from",)
                )
                driver.click('label:"Show timestamps" nth=0')
                poll_until(
                    lambda: any(
                        (r.query_params().get("timestamps") or [""])[0].lower() in ("true", "1")
                        for r in srv.get_requests("GET", "/pods/crashloop-pod/log")
                    ),
                    timeout=10.0,
                    description="timestamps=true pod log request on crashloop-pod",
                )
                wait_for_text_containing(
                    driver, "2026-12-25T09:18:", timeout=10.0, exclude_prefixes=("Logs from",)
                )
                driver.click('label:"Show timestamps" nth=0')
                assert_text_absent_containing(
                    driver, "2026-12-25T09:18:", timeout=6.0, exclude_prefixes=("Logs from",)
                )

                # Search NEEDLE_ERROR_42 with Enter / Shift+Enter match traversal.
                driver.click('label:"Search logs" nth=0')
                driver.type_text("NEEDLE_ERROR_42")
                driver.wait_for('label:"1 / 2"')
                driver.key("enter")
                driver.wait_for('label:"2 / 2"')
                driver.key("shift-enter")
                driver.wait_for('label:"1 / 2"')
                driver.key("escape")

                # Load older +500 lines -> tailLines >= 1000.
                driver.click('label:"Load more logs" nth=0')
                poll_until(
                    lambda: any(
                        int((r.query_params().get("tailLines") or ["0"])[0]) >= 1000
                        for r in srv.get_requests("GET", "/pods/crashloop-pod/log")
                    ),
                    timeout=12.0,
                    description="tailLines >= 1000 on +500 scroll-up",
                )

                # Toggle previous terminated container logs.
                driver.click('label:"Show previous terminated container" nth=0')
                wait_for_text_containing(driver, "OOMKilled previous worker exit=137", timeout=12.0)
                poll_until(
                    lambda: any(
                        (r.query_params().get("previous") or [""])[0].lower() in ("true", "1")
                        for r in srv.get_requests("GET", "/pods/crashloop-pod/log")
                    ),
                    timeout=10.0,
                    description="previous=true pod log fetch",
                )
                driver.click('label:"Show previous terminated container" nth=0')

                # Download -> All logs issues uncapped /log query.
                srv.clear_requests()
                driver.click('label:"Download" nth=0')
                driver.click('label:"All logs" nth=0')
                poll_until(
                    lambda: any(
                        "tailLines" not in r.query_params()
                        for r in srv.get_requests("GET", "/pods/crashloop-pod/log")
                    ),
                    timeout=12.0,
                    description="uncapped /pods/crashloop-pod/log download request",
                )

                # Close Pod Logs Dock tab, minimize Dock, and close Pod Details Drawer BEFORE
                # navigating to Pods & asserting crashloop-pod is absent after eviction.
                driver.click('label:"Close Tab" nth=0')
                driver.key("shift-escape")
                assert_absent(driver, 'label:"Close Dock"', timeout=6.0)
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # 3. Evict crashloop-pod via real /eviction subresource -> Watch DELETED removes row.
                open_sidebar_view(driver, "Pods", "Workloads")
                open_row_menu(driver, "crashloop-pod")
                driver.click('label:"Evict" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Evict")

                poll_until(
                    lambda: (
                        srv.get_resource("", "v1", "pods", "crashloop-pod", "default") is None
                        and any(
                            r.status_code in (200, 201)
                            for r in srv.get_requests("POST", "/pods/crashloop-pod/eviction")
                        )
                    ),
                    timeout=15.0,
                    description="POST /eviction and removal of crashloop-pod",
                )
                assert_absent(driver, 'label:"crashloop-pod"')
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F06", "F13", "F24", "F26", "F32", "F33"],
        summary="S8: Workload lifecycle (templates -> multi-doc create -> high-scale -> restart -> RFC6902 edit -> CronJob -> bulk delete)",
    )
    def test_s08_full_workload_lifecycle_templates_create_scale_restart_edit_cronjob_bulk_delete(
        self,
    ) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            env.write_user_template(
                "custom/my-cm.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: tpl-cm\n  namespace: default\ndata:\n  source: user-template\n",
            )
            for idx in range(1, 7):
                srv.put_resource(
                    "",
                    "v1",
                    "pods",
                    {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {"name": f"bulk-pod-{idx}", "namespace": "default"},
                        "spec": {"nodeName": "worker-0", "containers": [{"name": "c", "image": "busybox:1.36"}]},
                        "status": {"phase": "Running"},
                    },
                    namespace="default",
                )
            kc_path = env.write_kubeconfig(
                "s08-workloads.yaml",
                contexts=[
                    {
                        "name": "workloads-ctx",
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
                connect_cluster_via_catalog(driver, "workloads-ctx")

                # 1. Built-in (incl. DeamonSet.yaml) + user templates + multi-doc YAML create.
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Create resource" nth=0')
                driver.click('label:"Select Template" nth=0')
                driver.wait_for('label:"Deployment.yaml"')
                driver.wait_for('label:"DeamonSet.yaml"')
                driver.wait_for('label:"ConfigMap.yaml"')
                driver.wait_for('label:"my-cm.yaml"')
                driver.key("escape")

                multi_doc = (
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "metadata:\n"
                    "  name: lifecycle-deploy\n"
                    "  namespace: default\n"
                    "spec:\n"
                    "  replicas: 2\n"
                    "  selector:\n"
                    "    matchLabels:\n"
                    "      app: lifecycle\n"
                    "  template:\n"
                    "    metadata:\n"
                    "      labels:\n"
                    "        app: lifecycle\n"
                    "    spec:\n"
                    "      containers:\n"
                    "        - name: web\n"
                    "          image: nginx:1.25\n"
                    "---\n"
                    "apiVersion: v1\n"
                    "kind: ConfigMap\n"
                    "metadata:\n"
                    "  name: lifecycle-cm\n"
                    "  namespace: default\n"
                    "data:\n"
                    "  stage: created\n"
                )
                driver.click('label:"YAML Editor" nth=0')
                driver.key("ctrl-a")
                driver.type_text(multi_doc)
                driver.click('label:"Create" nth=0')

                poll_until(
                    lambda: (
                        srv.get_resource("apps", "v1", "deployments", "lifecycle-deploy", "default") is not None
                        and srv.get_resource("", "v1", "configmaps", "lifecycle-cm", "default") is not None
                    ),
                    timeout=15.0,
                    description="multi-doc lifecycle-deploy and lifecycle-cm created",
                )

                # Clickable success toast opens lifecycle-deploy Drawer.
                driver.click('label:"lifecycle-deploy" nth=0')
                driver.wait_for('label:"Close Drawer"')

                # 2. Scale with high-scale warning (2 -> 95 shows warning, then scale to 4).
                driver.click('label:"Scale" nth=0')
                driver.wait_for('label:"Desired number of replicas"')
                driver.click('label:"Desired number of replicas" nth=0')
                driver.key("ctrl-a")
                driver.type_text("95")
                driver.wait_for('label:"High number of replicas"')
                driver.key("ctrl-a")
                driver.type_text("4")
                click_dialog_option(driver, "Scale")

                poll_until(
                    lambda: (
                        (dep := srv.get_resource("apps", "v1", "deployments", "lifecycle-deploy", "default"))
                        is not None
                        and (dep.get("spec") or {}).get("replicas") == 4
                    ),
                    timeout=12.0,
                    description="lifecycle-deploy scaled to 4",
                )

                # 3. Restart Deployment -> restartedAt annotation patch.
                driver.click('label:"Restart" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Restart")
                poll_until(
                    lambda: bool(
                        (
                            (
                                (
                                    (srv.get_resource("apps", "v1", "deployments", "lifecycle-deploy", "default") or {})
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
                    description="restartedAt annotation set on lifecycle-deploy",
                )

                # 4. Edit Resource Dock tab -> RFC 6902 JSON Patch adding metadata.labels.edited="true".
                srv.clear_requests()
                driver.click('label:"Edit" nth=0')
                driver.wait_for('label:"Save & Close"')
                driver.click('label:"YAML Editor" nth=0')
                driver.key("ctrl-a")
                edited_deploy = (
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "metadata:\n"
                    "  name: lifecycle-deploy\n"
                    "  namespace: default\n"
                    "  labels:\n"
                    "    edited: \"true\"\n"
                    "spec:\n"
                    "  replicas: 4\n"
                    "  selector:\n"
                    "    matchLabels:\n"
                    "      app: lifecycle\n"
                    "  template:\n"
                    "    metadata:\n"
                    "      labels:\n"
                    "        app: lifecycle\n"
                    "    spec:\n"
                    "      containers:\n"
                    "        - name: web\n"
                    "          image: nginx:1.25\n"
                )
                driver.type_text(edited_deploy)
                driver.click('label:"Save & Close" nth=0')

                poll_until(
                    lambda: any(
                        "application/json-patch+json" in get_header(r, "content-type").lower()
                        for r in srv.get_requests(
                            "PATCH", "/apis/apps/v1/namespaces/default/deployments/lifecycle-deploy"
                        )
                    ),
                    timeout=12.0,
                    description="RFC 6902 JSON Patch on lifecycle-deploy",
                )
                dep_after = srv.get_resource("apps", "v1", "deployments", "lifecycle-deploy", "default")
                self.assertEqual(
                    ((dep_after or {}).get("metadata") or {}).get("labels", {}).get("edited"),
                    "true",
                )
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # 5. CronJob Trigger, Suspend & Resume (with ConfirmDialog confirmation clicks).
                open_sidebar_view(driver, "Cron Jobs", "Workloads")
                driver.wait_for('label:"nightly-backup"')

                open_row_menu(driver, "nightly-backup")
                driver.click('label:"Trigger" nth=0')
                driver.wait_for('label:"Job name"')
                driver.click('label:"Job name" nth=0')
                driver.key("ctrl-a")
                driver.type_text("nightly-manual-1")
                click_dialog_option(driver, "Trigger")
                poll_until(
                    lambda: srv.get_resource("batch", "v1", "jobs", "nightly-manual-1", "default") is not None,
                    timeout=12.0,
                    description="CronJob manual Job nightly-manual-1 created",
                )

                open_row_menu(driver, "nightly-backup")
                driver.click('label:"Suspend" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Suspend")
                poll_until(
                    lambda: (
                        (cj := srv.get_resource("batch", "v1", "cronjobs", "nightly-backup", "default"))
                        is not None
                        and (cj.get("spec") or {}).get("suspend") is True
                    ),
                    timeout=12.0,
                    description="CronJob nightly-backup suspended",
                )

                open_row_menu(driver, "nightly-backup")
                driver.click('label:"Resume" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Resume")
                poll_until(
                    lambda: (
                        (cj := srv.get_resource("batch", "v1", "cronjobs", "nightly-backup", "default"))
                        is not None
                        and (cj.get("spec") or {}).get("suspend") is False
                    ),
                    timeout=12.0,
                    description="CronJob nightly-backup resumed",
                )

                # 6. Bulk Delete 6 Pods -> ConfirmDialog >5 truncation ("and 1 more").
                open_sidebar_view(driver, "Pods", "Workloads")
                driver.key("ctrl-f")
                driver.type_text("bulk-pod-")
                driver.wait_ms(400)
                driver.click('label:"Select All" nth=0')
                driver.click('label:"Remove selected items" nth=0')
                wait_for_text_containing(driver, "and 1 more", timeout=10.0)
                click_dialog_option(driver, "Remove")

                poll_until(
                    lambda: all(
                        srv.get_resource("", "v1", "pods", f"bulk-pod-{i}", "default") is None
                        for i in range(1, 7)
                    ),
                    timeout=15.0,
                    description="all 6 bulk-pod-* deleted from MockK8sServer",
                )
                assert_absent(driver, 'label:"bulk-pod-1"')
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F13", "F27", "F32"],
        summary="S9: All 12 Config views (Secret base64 reveal/invalid guard, ConfigMap inline save, Quotas, VPA/HPA/Webhooks)",
    )
    def test_s09_config_and_secrets_all_12_views_reveal_invalid_guard_quotas(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "secrets",
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "broken-b64-secret", "namespace": "default"},
                    "type": "Opaque",
                    "data": {
                        "bad": "!!!not-valid-base64!!!",
                        "ok": base64.b64encode(b"hello").decode("ascii"),
                    },
                },
                namespace="default",
            )
            kc_path = env.write_kubeconfig(
                "s09-config.yaml",
                contexts=[
                    {
                        "name": "config-s9-ctx",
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
                connect_cluster_via_catalog(driver, "config-s9-ctx")

                # 1. Visit ALL 12 Config views and verify seeded items + Details Drawer render cleanly.
                all_12_views = [
                    ("Config Maps", "app-config"),
                    ("Secrets", "app-secret"),
                    ("Resource Quotas", "default-quota"),
                    ("Limit Ranges", "default-limits"),
                    ("Horizontal Pod Autoscalers", "web-app-hpa"),
                    ("Vertical Pod Autoscalers", "web-app-vpa"),
                    ("Pod Disruption Budgets", "web-app-pdb"),
                    ("Priority Classes", "high-priority"),
                    ("Runtime Classes", "runc"),
                    ("Leases", "kube-controller-manager"),
                    ("Mutating Webhook Configs", "sidecar-injector"),
                    ("Validating Webhook Configs", "policy-validator"),
                ]
                for view_label, item_name in all_12_views:
                    open_sidebar_view(driver, view_label, "Config")
                    if view_label == "Leases":
                        # kube-controller-manager Lease is seeded in kube-system (outside default filter).
                        select_all_namespaces(driver)
                    driver.wait_for(f'label:"{item_name}"', timeout=15.0)
                    driver.click(f'label:"{item_name}" nth=0')
                    driver.wait_for('label:"Close Drawer"')
                    driver.click('label:"Close Drawer" nth=0')
                    assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # 2. ConfigMap inline edit & Save.
                open_sidebar_view(driver, "Config Maps", "Config")
                driver.click('label:"app-config" nth=0')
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
                    description="ConfigMap app-config LOG_LEVEL saved as debug",
                )
                driver.key("escape")

                # 3. Secret base64 reveal, edit & auto re-encode + invalid base64 guard + AddSecretDialog.
                driver.click('label:"Secrets" nth=0')
                driver.click('label:"app-secret" nth=0')
                assert_absent(driver, 'label:"admin"', timeout=2.0)
                driver.click('label:"Reveal username" nth=0')
                driver.wait_for('label:"admin"')
                driver.click('label:"admin" nth=0')
                driver.key("ctrl-a")
                driver.type_text("superadmin")
                driver.click('label:"Save" nth=0')

                expected_super = base64.b64encode(b"superadmin").decode("ascii")
                poll_until(
                    lambda: (
                        (sec := srv.get_resource("", "v1", "secrets", "app-secret", "default"))
                        is not None
                        and (sec.get("data") or {}).get("username") == expected_super
                    ),
                    timeout=12.0,
                    description="Secret app-secret username saved as base64(superadmin)",
                )
                driver.key("escape")

                # Invalid base64 key 'bad' hides reveal toggle without crash; valid key 'ok' still reveals.
                driver.click('label:"broken-b64-secret" nth=0')
                driver.wait_for('label:"bad"')
                assert_absent(driver, 'label:"Reveal bad"', timeout=2.0)
                driver.click('label:"Reveal ok" nth=0')
                driver.wait_for('label:"hello"')
                driver.key("escape")

                # Create new Secret via AddSecretDialog.
                driver.click('label:"Add Secret" nth=0')
                driver.click('label:"Secret name" nth=0')
                driver.type_text("e2e-new-secret")
                driver.click('label:"Key" nth=0')
                driver.type_text("api_key")
                driver.click('label:"Value" nth=0')
                driver.type_text("tok123")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("", "v1", "secrets", "e2e-new-secret", "default") is not None,
                    timeout=12.0,
                    description="Secret default/e2e-new-secret created via AddSecretDialog",
                )

                # 4. Create new ResourceQuota via AddResourceQuotaDialog.
                driver.click('label:"Resource Quotas" nth=0')
                driver.click('label:"Add ResourceQuota" nth=0')
                driver.click('label:"ResourceQuota name" nth=0')
                driver.type_text("e2e-quota")
                driver.click('label:"Quota" nth=0')
                driver.type_text("pods")
                driver.click('label:"Limit" nth=0')
                driver.type_text("20")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("", "v1", "resourcequotas", "e2e-quota", "default") is not None,
                    timeout=12.0,
                    description="ResourceQuota default/e2e-quota created via AddResourceQuotaDialog",
                )
                driver.quit()

            # Verify VPA and Webhook API endpoints were genuinely queried.
            self.assertGreater(len(srv.get_requests("GET", "verticalpodautoscalers")), 0)
            self.assertGreater(len(srv.get_requests("GET", "mutatingwebhookconfigurations")), 0)
            self.assertGreater(len(srv.get_requests("GET", "validatingwebhookconfigurations")), 0)

    @e2e_test(
        tier=4,
        features=["F13", "F14", "F28", "F32"],
        summary="S10: All 6 Network views, IngressClass Set as default & auto-restarting Pod/Service Port Forwards",
    )
    def test_s10_networking_all_6_views_ingressclass_default_port_forwards_autorestart(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.put_resource(
                "networking.k8s.io",
                "v1",
                "ingressclasses",
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "IngressClass",
                    "metadata": {"name": "traefik", "annotations": {}},
                    "spec": {"controller": "traefik.io/ingress-controller"},
                },
            )
            kc_path = env.write_kubeconfig(
                "s10-net.yaml",
                contexts=[
                    {
                        "name": "net-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "net-ctx")
            explicit_port = find_free_local_port()

            # Session 1: Inspect all 6 Network views, set default IngressClass, create Service + Pod forwards.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver1:
                connect_cluster_via_catalog(driver1, "net-ctx")

                for view_label, expected_obj in (
                    ("Services", "web-svc"),
                    ("Endpoints", "web-svc"),
                    ("Ingresses", "web-ingress"),
                    ("Ingress Classes", "traefik"),
                    ("Network Policies", "web-netpol"),
                ):
                    open_sidebar_view(driver1, view_label, "Network")
                    driver1.wait_for(f'label:"{expected_obj}"', timeout=15.0)

                # IngressClass Set as default -> annotation patch.
                open_sidebar_view(driver1, "Ingress Classes", "Network")
                open_row_menu(driver1, "traefik")
                driver1.click('label:"Set as default" nth=0')
                poll_until(
                    lambda: (
                        (ic := srv.get_resource("networking.k8s.io", "v1", "ingressclasses", "traefik"))
                        is not None
                        and ((ic.get("metadata") or {}).get("annotations") or {}).get(
                            "ingressclass.kubernetes.io/is-default-class"
                        )
                        == "true"
                    ),
                    timeout=12.0,
                    description="IngressClass traefik marked default",
                )

                # Service inline Port Forward (explicit local port).
                open_sidebar_view(driver1, "Services", "Network")
                driver1.click('label:"web-svc" nth=0')
                driver1.click('label:"Forward..." nth=0')
                driver1.click('label:"Local port" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text(str(explicit_port))
                driver1.click('label:"Open in Browser" nth=0')
                click_dialog_option(driver1, "Start")
                driver1.click('label:"Close Drawer" nth=0')
                assert_absent(driver1, 'label:"Close Drawer"', timeout=6.0)

                # Pod inline Port Forward (random 0 port -> assigned non-zero port).
                open_sidebar_view(driver1, "Pods", "Workloads")
                driver1.click('label:"web-app-0" nth=0')
                driver1.click('label:"Forward..." nth=0')
                driver1.click('label:"Local port" nth=0')
                driver1.key("ctrl-a")
                driver1.type_text("0")
                driver1.click('label:"Open in Browser" nth=0')
                click_dialog_option(driver1, "Start")
                driver1.click('label:"Close Drawer" nth=0')
                assert_absent(driver1, 'label:"Close Drawer"', timeout=6.0)

                # Verify both in Port Forwarding view (idempotent navigation) -> Edit/Stop/Start Pod forward.
                open_sidebar_view(driver1, "Port Forwarding", "Network")
                driver1.wait_for('label:"web-svc"')
                driver1.wait_for('label:"web-app-0"')

                open_row_menu(driver1, "web-app-0")
                driver1.click('label:"Edit" nth=0')
                click_dialog_option(driver1, "https")
                click_dialog_option(driver1, "Modify")
                open_row_menu(driver1, "web-app-0")
                driver1.click('label:"Stop" nth=0')
                driver1.wait_for('label:"Disabled"')
                open_row_menu(driver1, "web-app-0")
                driver1.click('label:"Start" nth=0')
                driver1.wait_for('label:"Active"')

                poll_until(
                    lambda: len(srv.get_requests(path_contains="/portforward")) > 0,
                    timeout=15.0,
                    description="/portforward API requests on MockK8sServer",
                )
                t2_pfs = wait_for_tier2_store(
                    env,
                    cid,
                    lambda d: (
                        isinstance(d.get("port_forwards"), list)
                        and any(
                            isinstance(e, dict)
                            and e.get("name") == "web-svc"
                            and _pf_local_port(e) == explicit_port
                            for e in (d.get("port_forwards") or [])
                        )
                        and any(
                            isinstance(e, dict)
                            and e.get("name") == "web-app-0"
                            and _pf_local_port(e) > 0
                            and str(e.get("protocol", "")).lower() == "https"
                            for e in (d.get("port_forwards") or [])
                        )
                    ),
                    description="persisted port_forwards with web-svc explicit_port and web-app-0 resolved port + https",
                )
                pf_rows = t2_pfs.get("port_forwards") or []
                svc_pf = next((e for e in pf_rows if isinstance(e, dict) and e.get("name") == "web-svc"), None)
                pod_pf = next((e for e in pf_rows if isinstance(e, dict) and e.get("name") == "web-app-0"), None)
                self.assertIsNotNone(svc_pf, f"Missing web-svc entry in port_forwards: {pf_rows!r}")
                self.assertIsNotNone(pod_pf, f"Missing web-app-0 entry in port_forwards: {pf_rows!r}")
                assert svc_pf is not None and pod_pf is not None
                self.assertEqual(_pf_local_port(svc_pf), explicit_port)
                self.assertGreater(_pf_local_port(pod_pf), 0)
                self.assertEqual(str(pod_pf.get("protocol", "")).lower(), "https")
                driver1.quit()

            # Session 2: Relaunch verifies auto-restarting active port forwards, then Remove cleans storage.
            srv.clear_requests()
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver2:
                connect_cluster_via_catalog(driver2, "net-ctx")
                open_sidebar_view(driver2, "Port Forwarding", "Network")
                driver2.wait_for('label:"web-svc"', timeout=15.0)
                driver2.wait_for('label:"Active"')

                poll_until(
                    lambda: len(srv.get_requests(path_contains="/portforward")) > 0,
                    timeout=15.0,
                    description="auto-restarted /portforward request on cluster reload",
                )

                for name in ("web-svc", "web-app-0"):
                    open_row_menu(driver2, name)
                    driver2.click('label:"Remove" nth=0')
                    driver2.wait_for('label:"Cancel"')
                    click_dialog_option(driver2, "Remove")

                wait_for_tier2_store(
                    env,
                    cid,
                    lambda d: len(d.get("port_forwards") or []) == 0,
                    description="port_forwards cleared after Remove",
                )
                driver2.quit()

    @e2e_test(
        tier=4,
        features=["F13", "F29", "F31", "F32"],
        summary="S11: Storage (PVC/PV/SC), HNC tree & anchor-first delete, Access Control (6 views, SA kubeconfig & 404)",
    )
    def test_s11_storage_hnc_subnamespaces_anchor_delete_access_control_sa_kubeconfig(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "s11-storage-rbac.yaml",
                contexts=[
                    {
                        "name": "storage-rbac-ctx",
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
                connect_cluster_via_catalog(driver, "storage-rbac-ctx")

                # 1. Storage (all 3 views: PVCs, PVs, StorageClasses).
                for view_label, obj_name in (
                    ("Persistent Volume Claims", "data-pvc"),
                    ("Persistent Volumes", "pv-data-0"),
                    ("Storage Classes", "standard"),
                ):
                    open_sidebar_view(driver, view_label, "Storage")
                    driver.wait_for(f'label:"{obj_name}"', timeout=15.0)
                    driver.click(f'label:"{obj_name}" nth=0')
                    driver.wait_for('label:"Close Drawer"')
                    driver.click('label:"Close Drawer" nth=0')
                    assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # 2. Namespaces: AddNamespaceDialog + HNC NamespaceTreeView + strict anchor-first delete.
                driver.click('label:"Namespaces" nth=0')
                driver.click('label:"Add Namespace" nth=0')
                driver.click('label:"Namespace name" nth=0')
                driver.type_text("e2e-ns")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("", "v1", "namespaces", "e2e-ns") is not None,
                    timeout=12.0,
                    description="Namespace e2e-ns created",
                )

                driver.click('label:"team-child" nth=0')
                driver.wait_for('label:"Tree View"')
                driver.wait_for('label:"team-parent"')

                srv.clear_requests()
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Remove")
                poll_until(
                    lambda: srv.get_resource("", "v1", "namespaces", "team-child") is None,
                    timeout=15.0,
                    description="HNC subnamespace team-child deleted",
                )

                anchor_idx = next(
                    (
                        i
                        for i, r in enumerate(srv.recorded_requests)
                        if r.method == "DELETE"
                        and "subnamespaceanchors" in r.path
                        and "team-child" in r.path
                    ),
                    None,
                )
                ns_idx = next(
                    (
                        i
                        for i, r in enumerate(srv.recorded_requests)
                        if r.method == "DELETE" and r.path.rstrip("/").endswith("/api/v1/namespaces/team-child")
                    ),
                    None,
                )
                self.assertIsNotNone(anchor_idx)
                self.assertIsNotNone(ns_idx)
                assert anchor_idx is not None and ns_idx is not None
                self.assertLess(anchor_idx, ns_idx, "HNC SubnamespaceAnchor must be deleted before Namespace")

                # 3. Events view (Normal + Warning events).
                driver.click('label:"Events" nth=0')
                driver.wait_for('label:"BackOff"')

                # 4. Access Control (all 6 views incl. Pod Security Policies + creation dialogs + SA Kubeconfig).
                for view_label, obj_name in (
                    ("Service Accounts", "default"),
                    ("Cluster Roles", "cluster-reader"),
                    ("Roles", "ns-editor"),
                    ("Cluster Role Bindings", "cluster-reader-binding"),
                    ("Role Bindings", "ns-editor-binding"),
                    ("Pod Security Policies", "restricted"),
                ):
                    open_sidebar_view(driver, view_label, "Access Control")
                    driver.wait_for(f'label:"{obj_name}"', timeout=15.0)

                # Create ServiceAccount (tokenless -> later triggers 404 on Kubeconfig).
                open_sidebar_view(driver, "Service Accounts", "Access Control")
                driver.click('label:"Create new ServiceAccount" nth=0')
                driver.click('label:"ServiceAccount name" nth=0')
                driver.type_text("e2e-sa")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("", "v1", "serviceaccounts", "e2e-sa", "default") is not None,
                    timeout=12.0,
                    description="ServiceAccount default/e2e-sa created",
                )

                # Create Role & ClusterRole.
                driver.click('label:"Roles" nth=0')
                driver.click('label:"Create new Role" nth=0')
                driver.click('label:"Role name" nth=0')
                driver.type_text("e2e-role")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "roles", "e2e-role", "default")
                    is not None,
                    timeout=12.0,
                    description="Role default/e2e-role created",
                )

                driver.click('label:"Cluster Roles" nth=0')
                driver.click('label:"Create new ClusterRole" nth=0')
                driver.click('label:"ClusterRole name" nth=0')
                driver.type_text("e2e-crole")
                click_dialog_option(driver, "Create")
                poll_until(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "clusterroles", "e2e-crole")
                    is not None,
                    timeout=12.0,
                    description="ClusterRole e2e-crole created",
                )

                # Edit RoleBinding & ClusterRoleBinding via RoleBindingDialog / ClusterRoleBindingDialog.
                driver.click('label:"Role Bindings" nth=0')
                driver.click('label:"ns-editor-binding" nth=0')
                driver.click('label:"Add bindings" nth=0')
                driver.click('label:"Users" nth=0')
                driver.type_text("e2e-user")
                driver.key("enter")
                click_dialog_option(driver, "Update")
                poll_until(
                    lambda: any(
                        s.get("name") == "e2e-user"
                        for s in (
                            (
                                srv.get_resource(
                                    "rbac.authorization.k8s.io",
                                    "v1",
                                    "rolebindings",
                                    "ns-editor-binding",
                                    "default",
                                )
                                or {}
                            ).get("subjects")
                            or []
                        )
                    ),
                    timeout=12.0,
                    description="subject e2e-user added to RoleBinding ns-editor-binding",
                )
                driver.key("escape")

                driver.click('label:"Cluster Role Bindings" nth=0')
                driver.click('label:"cluster-reader-binding" nth=0')
                driver.click('label:"Add bindings" nth=0')
                driver.click('label:"Users" nth=0')
                driver.type_text("e2e-cluster-user")
                driver.key("enter")
                click_dialog_option(driver, "Update")
                poll_until(
                    lambda: any(
                        s.get("name") == "e2e-cluster-user"
                        for s in (
                            (
                                srv.get_resource(
                                    "rbac.authorization.k8s.io",
                                    "v1",
                                    "clusterrolebindings",
                                    "cluster-reader-binding",
                                )
                                or {}
                            ).get("subjects")
                            or []
                        )
                    ),
                    timeout=12.0,
                    description="subject e2e-cluster-user added to ClusterRoleBinding cluster-reader-binding",
                )
                driver.key("escape")

                # SA Kubeconfig valid (default/default has token) vs 404 (e2e-sa has no token secret).
                open_sidebar_view(driver, "Service Accounts", "Access Control")
                open_row_menu(driver, "default")
                driver.click('label:"Kubeconfig" nth=0')
                wait_for_text_containing(driver, "apiVersion: v1", timeout=12.0)
                driver.wait_for('label:"Copy"')
                driver.key("escape")

                open_row_menu(driver, "e2e-sa")
                driver.click('label:"Kubeconfig" nth=0')
                wait_for_text_containing(driver, "No secret found", timeout=12.0)
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F16", "F21", "F30", "F32", "F33"],
        summary="S12: Full Helm lifecycle against auth+TLS MockHelmRepoServer (add repo, deprecated guard, install, notes, upgrade, rollback, uninstall)",
    )
    def test_s12_full_helm_lifecycle_auth_tls_repo_deprecated_install_upgrade_rollback_uninstall(
        self,
    ) -> None:
        with (
            MockK8sServer(use_tls=True) as srv,
            MockHelmRepoServer(use_tls=True, username="helmuser", password="helmpass") as repo,
            IsolatedTestEnv() as env,
        ):
            srv.seed_default_cluster()
            delete_dummy_helm_secret(srv)
            kc_path = env.write_kubeconfig(
                "s12-helm.yaml",
                contexts=[
                    {
                        "name": "helm-full-ctx",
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
                # 1. Add custom authenticated TLS Helm repo.
                driver.key("ctrl-,")
                driver.click('label:"Kubernetes" nth=0')
                driver.click('label:"Add Custom Helm Repo" nth=0')
                driver.click('label:"Helm repo name" nth=0')
                driver.type_text("e2e-repo")
                driver.click('label:"URL" nth=0')
                driver.type_text(repo.url)
                driver.click('label:"Username" nth=0')
                driver.type_text("helmuser")
                driver.click('label:"Password" nth=0')
                driver.type_text("helmpass")
                driver.click('label:"CA file" nth=0')
                driver.type_text(str(repo.ca_cert_path))
                click_dialog_option(driver, "Add")
                driver.wait_for('label:"e2e-repo"', timeout=15.0)
                driver.key("escape")

                # 2. Browse Charts -> verify Markdown README + deprecated 0.9.0-deprecated disabled -> install 1.0.0.
                connect_cluster_via_catalog(driver, "helm-full-ctx")
                open_sidebar_view(driver, "Charts", "Helm")
                driver.click('label:"sample-app" nth=0')
                driver.wait_for('label:"Close Drawer"')
                wait_for_text_containing(driver, "Configuration", timeout=12.0)
                wait_for_text_containing(driver, "sample-app", timeout=12.0)

                click_bottom_most(driver, "Version")
                assert_disabled(driver, 'label:"0.9.0-deprecated" nth=0')
                click_dropdown_option(driver, "1.0.0")
                driver.click('label:"Install" nth=0')

                driver.wait_for('label:"Release Name"')
                driver.click('label:"Release Name" nth=0')
                driver.key("ctrl-a")
                driver.type_text("demo-rel")
                driver.click('label:"Values Editor" nth=0')
                driver.key("ctrl-a")
                driver.type_text("replicaCount: 2\n")
                click_bottom_most(driver, "Install")

                driver.wait_for('label:"Installation complete!"', timeout=30.0)
                driver.click('label:"Show Notes" nth=0')
                wait_for_text_containing(driver, "demo-rel", timeout=10.0)
                driver.key("escape")
                driver.click('label:"View Helm Release" nth=0')

                # 3. ReleaseDetailsDrawer inline values edit -> Revision 2.
                driver.wait_for('label:"demo-rel"', timeout=15.0)
                driver.click('label:"demo-rel" nth=0')
                driver.wait_for('label:"Resources"')
                driver.click('label:"Values Editor" nth=0')
                driver.key("ctrl-a")
                driver.type_text("replicaCount: 3\n")
                driver.click('label:"Save" nth=0')
                poll_until(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.demo-rel.v2", "default"),
                    timeout=20.0,
                    description="Helm release demo-rel revision 2",
                )

                # 4. Upgrade Chart -> 1.1.0 -> Revision 3.
                driver.click('label:"Upgrade" nth=0')
                driver.wait_for('label:"Upgrade & Close"')
                click_bottom_most(driver, "Version")
                click_dropdown_option(driver, "1.1.0")
                driver.click('label:"Upgrade & Close" nth=0')
                poll_until(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.demo-rel.v3", "default"),
                    timeout=25.0,
                    description="Helm release demo-rel revision 3 (1.1.0)",
                )

                # Close ReleaseDetailsDrawer before opening trailing 3-dot row menu for Rollback/Uninstall.
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # 5. Rollback -> Revision 1 -> Revision 4 (1.0.0).
                open_row_menu(driver, "demo-rel")
                driver.click('label:"Rollback" nth=0')
                driver.wait_for('label:"Select revision"')
                click_dialog_option(driver, "Select revision")
                click_dialog_option(driver, "1")
                click_dialog_option(driver, "Rollback")
                poll_until(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.demo-rel.v4", "default"),
                    timeout=25.0,
                    description="Helm release demo-rel revision 4 (rolled back to 1.0.0)",
                )

                # 6. Uninstall -> release & secrets removed.
                open_row_menu(driver, "demo-rel")
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Remove")
                poll_until(
                    lambda: all(
                        not str((s.get("metadata") or {}).get("name", "")).startswith(
                            "sh.helm.release.v1.demo-rel."
                        )
                        for s in srv.list_resources("", "v1", "secrets", namespace="default")
                    ),
                    timeout=20.0,
                    description="all demo-rel helm secrets removed on uninstall",
                )
                assert_absent(driver, 'label:"demo-rel"')
                driver.quit()

            paths_ok = {
                r.path
                for r in repo.recorded_requests
                if r.status_code == 200 and get_header(r, "authorization").startswith("Basic ")
            }
            self.assertIn("/index.yaml", paths_ok)
            self.assertIn("/charts/sample-app-1.0.0.tgz", paths_ok)
            self.assertIn("/charts/sample-app-1.1.0.tgz", paths_ok)

    @e2e_test(
        tier=4,
        features=["F11", "F13", "F23", "F31"],
        summary="S13: CRDs & dynamic JSONPath CRUD (dynamic sidebar, priority=0/1 columns, served:false warning)",
    )
    def test_s13_custom_resources_dynamic_sidebar_jsonpath_crud_unserved_warning(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "legacyitems.broken.kube-horizon.io"},
                    "spec": {
                        "group": "broken.kube-horizon.io",
                        "scope": "Namespaced",
                        "names": {
                            "plural": "legacyitems",
                            "singular": "legacyitem",
                            "kind": "LegacyItem",
                            "listKind": "LegacyItemList",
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
                "s13-crd.yaml",
                contexts=[
                    {
                        "name": "crd-s13-ctx",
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
                connect_cluster_via_catalog(driver, "crd-s13-ctx")
                open_sidebar_view(driver, "Definitions", "Custom Resources")
                driver.wait_for('label:"widgets.example.kube-horizon.io"')
                driver.wait_for('label:"legacyitems.broken.kube-horizon.io"')

                # Inspect CRD Details Drawer.
                driver.click('label:"widgets.example.kube-horizon.io" nth=0')
                driver.wait_for('label:"Additional Printer Columns"')
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # Navigate dynamic CRD sidebar group -> Widget.
                grp_label = _resolve_sidebar_crd_group(driver, "example.kube-horizon.io")
                open_sidebar_view(driver, "Widget", grp_label)

                driver.wait_for('label:"alpha-widget"')
                driver.wait_for('label:"Replicas"')
                driver.wait_for('label:"Phase"')
                assert_absent(driver, 'label:"Endpoint"', timeout=2.0)

                # Details Drawer shows priority=1 Endpoint column + Edit CR replicas 3 -> 5.
                driver.click('label:"alpha-widget" nth=0')
                driver.wait_for('label:"Endpoint"')
                driver.wait_for('label:"https://alpha.widgets.local"')

                driver.click('label:"Edit" nth=0')
                driver.click('label:"YAML Editor" nth=0')
                driver.key("ctrl-a")
                driver.type_text(
                    "apiVersion: example.kube-horizon.io/v1\n"
                    "kind: Widget\n"
                    "metadata:\n"
                    "  name: alpha-widget\n"
                    "  namespace: default\n"
                    "spec:\n"
                    "  replicas: 5\n"
                    "  endpoint: https://alpha.widgets.local\n"
                )
                driver.click('label:"Save & Close" nth=0')
                poll_until(
                    lambda: (
                        (w := srv.get_resource("example.kube-horizon.io", "v1", "widgets", "alpha-widget", "default"))
                        is not None
                        and (w.get("spec") or {}).get("replicas") == 5
                    ),
                    timeout=12.0,
                    description="alpha-widget spec.replicas updated to 5",
                )
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)

                # Switch to All Namespaces so production/beta-widget is visible before deleting it.
                select_all_namespaces(driver)
                driver.wait_for('label:"beta-widget"', timeout=12.0)
                open_row_menu(driver, "beta-widget")
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')
                click_dialog_option(driver, "Remove")
                poll_until(
                    lambda: srv.get_resource("example.kube-horizon.io", "v1", "widgets", "beta-widget", "production")
                    is None,
                    timeout=12.0,
                    description="beta-widget deleted from MockK8sServer",
                )
                assert_absent(driver, 'label:"beta-widget"')

                # Unserved CRD (served: false) renders warning cleanly.
                # OpenLens formatResourceKind("LegacyItem") produces "Legacy Item"; accept either sidebar label.
                broken_grp_label = _resolve_sidebar_crd_group(driver, "broken.kube-horizon.io")

                def _find_legacy_sidebar_kind() -> str | None:
                    for kind_label in ("Legacy Item", "LegacyItem"):
                        reply = driver.find(f'label:"{kind_label}"')
                        if not reply.get("ok"):
                            raise AssertionError(
                                f"driver.find sidebar CRD kind {kind_label!r} failed: {reply!r}"
                            )
                        if any(
                            el.get("visible", True)
                            and not el.get("disabled", False)
                            and _is_sidebar_el(el)
                            for el in (reply.get("elements") or [])
                        ):
                            return kind_label
                    return None

                legacy_kind = _find_legacy_sidebar_kind()
                if legacy_kind is None:
                    grp_sel = f'label:"{broken_grp_label}"'

                    def _sidebar_group_indices() -> list[int]:
                        reply = driver.find(grp_sel)
                        if not reply.get("ok"):
                            raise AssertionError(
                                f"driver.find sidebar CRD group {broken_grp_label!r} failed: {reply!r}"
                            )
                        return [
                            idx
                            for idx, el in enumerate(reply.get("elements") or [])
                            if el.get("visible", True)
                            and not el.get("disabled", False)
                            and _is_sidebar_el(el)
                        ]

                    grp_indices = poll_until(
                        _sidebar_group_indices,
                        timeout=15.0,
                        description=f"visible sidebar group {broken_grp_label!r}",
                    )
                    driver.click(f"{grp_sel} nth={grp_indices[0]}")
                    legacy_kind = poll_until(
                        _find_legacy_sidebar_kind,
                        timeout=15.0,
                        description="visible sidebar CRD item 'Legacy Item' or 'LegacyItem'",
                    )
                open_sidebar_view(driver, legacy_kind, broken_grp_label)
                driver.wait_for('label:"Preferred version (broken.kube-horizon.io/v1alpha1) is not served"', timeout=12.0)
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F15", "F21", "F25"],
        summary="S14: All 5 Prometheus providers, overview switchers, over-limit warning, hiddenMetrics, flaky_500 vs http_400",
    )
    def test_s14_multi_provider_prometheus_all_5_providers_overlimit_hidden_retry_policy(self) -> None:
        # Part 1: Full primary 'lens' session testing Overview switchers, Over-limit, flaky_500, http_400, hiddenMetrics.
        with MockK8sServer(use_tls=True, prometheus_provider="lens") as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "s14-prom-lens.yaml",
                contexts=[
                    {
                        "name": "prom-s14-lens",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "prom-s14-lens")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as driver:
                connect_cluster_via_catalog(driver, "prom-s14-lens")
                poll_until(
                    lambda: len(
                        srv.get_requests(
                            path_contains="/api/v1/namespaces/lens-metrics/services/prometheus:80/proxy"
                        )
                    )
                    > 0,
                    timeout=18.0,
                    description="lens Prometheus proxy queries",
                )

                driver.click('label:"Master" nth=0')
                driver.click('label:"Memory" nth=0')
                driver.click('label:"Worker" nth=0')
                driver.click('label:"CPU" nth=0')

                # Over-limit warning.
                srv.set_prometheus_mode("over_limit")
                driver.click('label:"Memory" nth=0')
                driver.click('label:"CPU" nth=0')
                driver.wait_for('label:"Specified limits are higher than node capacity!"', timeout=15.0)

                # flaky_500 -> transient 500s recover via retry.
                srv.clear_requests()
                srv.set_prometheus_mode("flaky_500", fail_count=2)
                driver.click('label:"Nodes" nth=0')
                driver.click('label:"worker-0" nth=0')
                poll_until(
                    lambda: (
                        any(r.status_code == 500 for r in srv.get_requests(path_contains="/proxy/api/v1/query_range"))
                        and any(r.status_code == 200 for r in srv.get_requests(path_contains="/proxy/api/v1/query_range"))
                    ),
                    timeout=20.0,
                    description="flaky_500 recovery to HTTP 200",
                )
                driver.key("escape")

                # http_400 -> immediate fail-fast (zero retries per distinct PromQL query).
                srv.clear_requests()
                srv.set_prometheus_mode("http_400")
                open_sidebar_view(driver, "Pods", "Workloads")
                driver.click('label:"web-app-0" nth=0')
                poll_until(
                    lambda: any(
                        r.status_code == 400 for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                    ),
                    timeout=12.0,
                    description="HTTP 400 Prometheus response",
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
                    f"Expected >= 1 extracted PromQL query from HTTP 400 responses, got {q400_reqs!r}",
                )
                self.assertTrue(
                    all(cnt == 1 for cnt in counts.values()),
                    f"Expected zero retries on HTTP 400, got counts={dict(counts)}",
                )
                driver.click('label:"Close Drawer" nth=0')
                assert_absent(driver, 'label:"Close Drawer"', timeout=6.0)
                srv.set_prometheus_mode("ok")

                # hiddenMetrics Hide all / Reset.
                driver.key("ctrl-shift-c")
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "prom-s14-lens")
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
                    description="all 12 hiddenMetrics saved",
                )
                driver.click('label:"Reset" nth=0')
                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and len(((rec.get("preferences") or {}).get("hiddenMetrics")) or []) == 0
                    ),
                    description="hiddenMetrics reset to empty",
                )
                driver.quit()

        # Part 2: Remaining 4 Prometheus providers ('helm', 'helm14', 'operator', 'stacklight').
        # Note: 'helm' and 'helm14' share the same discovery service (monitoring/prometheus-server:80),
        # so for 'helm14' we explicitly select Helm 14.x in Entity Settings -> Metrics to verify all 5 providers distinctly.
        provider_targets = (
            ("helm", "/api/v1/namespaces/monitoring/services/prometheus-server:80/proxy"),
            ("helm14", "/api/v1/namespaces/monitoring/services/prometheus-server:80/proxy"),
            ("operator", "/api/v1/namespaces/monitoring/services/prometheus-operated:9090/proxy"),
            ("stacklight", "/api/v1/namespaces/stacklight/services/prometheus-server:9090/proxy"),
        )
        for provider, expected_proxy in provider_targets:
            with MockK8sServer(use_tls=True, prometheus_provider=provider) as srv, IsolatedTestEnv() as env:
                srv.seed_default_cluster()
                ctx_name = f"prom-{provider}-ctx"
                kc_path = env.write_kubeconfig(
                    f"s14-prom-{provider}.yaml",
                    contexts=[
                        {
                            "name": ctx_name,
                            "server": srv.url,
                            "ca_cert_b64": srv.ca_cert_b64,
                            "token": srv.token,
                        }
                    ],
                )
                prov_cid = cluster_id_for(kc_path, ctx_name)
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc_path,
                    disable_default_kube_sync=True,
                    env_overrides=env.app_env(),
                ) as driver:
                    if provider == "helm14":
                        driver.click('label:"Browse Clusters in Catalog"')
                        driver.click('label:"Clusters" nth=0')
                        open_row_menu(driver, ctx_name)
                        driver.click('label:"Settings" nth=0')
                        driver.click('label:"Metrics" nth=0')
                        driver.click('label:"Prometheus" nth=0')
                        helm14_reply = driver.find('label:"Helm 14.x"')
                        if not helm14_reply.get("ok"):
                            raise AssertionError(f"driver.find('label:\"Helm 14.x\"') failed: {helm14_reply!r}")
                        if int(helm14_reply.get("count", 0)) > 0:
                            driver.click('label:"Helm 14.x" nth=0')
                        else:
                            driver.click('label:"helm14" nth=0')
                        wait_for_tier1_store(
                            env,
                            "lens-cluster-store.json",
                            lambda s: _prometheus_provider_type(_find_cluster_record(s, prov_cid)) == "helm14",
                            description="explicit helm14 prometheusProvider persisted in lens-cluster-store.json",
                        )
                        driver.key("escape")
                        driver.click(f'label:"{ctx_name}" nth=0')
                        driver.wait_for('label:"Nodes"', timeout=20.0)
                    else:
                        connect_cluster_via_catalog(driver, ctx_name)

                    poll_until(
                        lambda: len(srv.get_requests(path_contains=expected_proxy)) > 0,
                        timeout=18.0,
                        description=f"configured/auto-detected {provider} proxy path {expected_proxy}",
                    )
                    driver.quit()

    @e2e_test(
        tier=4,
        features=["F10", "F13", "F17", "F18", "F21", "F26", "F32", "F33"],
        summary="S15: Cluster Terminal (isolated KUBECONFIG, 5k cap, restart), Node Shell nsenter cleanup & Node Cordon/Drain",
    )
    def test_s15_cluster_terminal_isolated_kubeconfig_5k_cap_node_shell_cordon_drain(self) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "s15-term.yaml",
                contexts=[
                    {
                        "name": "term-s15-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )
            cid = cluster_id_for(kc_path, "term-s15-ctx")
            sentinel_kc = "/tmp/host-leak-sentinel.yaml"
            probe_file = env.root / "term_probe.txt"
            restart_probe_file = env.root / "term_restart_probe.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env({"KUBECONFIG": sentinel_kc}),
            ) as driver:
                # 1. Configure Entity Settings Terminal (CWD + defaultNamespace) and Node Shell image/secret.
                driver.click('label:"Browse Clusters in Catalog"')
                driver.click('label:"Clusters" nth=0')
                open_row_menu(driver, "term-s15-ctx")
                driver.click('label:"Settings" nth=0')

                driver.click('label:"Terminal" nth=0')
                driver.click('label:"Working directory" nth=0')
                driver.key("ctrl-a")
                driver.type_text(str(env.root))
                driver.click('label:"Default namespace" nth=0')
                driver.key("ctrl-a")
                driver.type_text("production")

                driver.click('label:"Node Shell" nth=0')
                driver.click('label:"Node shell image" nth=0')
                driver.key("ctrl-a")
                driver.type_text("alpine:3.20-e2e")
                driver.click('label:"Image pull secret" nth=0')
                driver.key("ctrl-a")
                driver.type_text("regcred")
                driver.key("enter")
                driver.key("escape")

                wait_for_tier1_store(
                    env,
                    "lens-cluster-store.json",
                    lambda s: (
                        (rec := _find_cluster_record(s, cid)) is not None
                        and (prefs := (rec.get("preferences") or {})) is not None
                        and os.path.realpath(str(prefs.get("terminalCWD") or ""))
                        == os.path.realpath(str(env.root))
                        and prefs.get("defaultNamespace") == "production"
                        and prefs.get("nodeShellImage") == "alpine:3.20-e2e"
                        and prefs.get("imagePullSecret") == "regcred"
                    ),
                    description="Entity Settings Terminal (terminalCWD, defaultNamespace) & Node Shell preferences persisted",
                )

                # 2. Cluster Terminal: verify isolated 0o600 KUBECONFIG (not sentinel), CWD, 5k cap, Restart session.
                driver.click('label:"term-s15-ctx" nth=0')
                driver.wait_for('label:"Nodes"', timeout=20.0)
                driver.click('label:"Open Dock" nth=0')
                driver.click('label:"New Dock Tab" nth=0')
                driver.click('label:"Terminal session" nth=0')
                driver.wait_ms(600)

                driver.type_text(f'printf "KC=%s\\nPWD=%s\\n" "$KUBECONFIG" "$PWD" > "{probe_file}"')
                driver.key("enter")

                probe_text = poll_until(
                    lambda: probe_file.read_text(encoding="utf-8") if probe_file.exists() else None,
                    timeout=15.0,
                    description="terminal environment probe file",
                )
                kc_match = re.search(r"^KC=(.+)$", probe_text, re.MULTILINE)
                pwd_match = re.search(r"^PWD=(.+)$", probe_text, re.MULTILINE)
                self.assertIsNotNone(kc_match, f"Missing KC in probe: {probe_text!r}")
                self.assertIsNotNone(pwd_match, f"Missing PWD in probe: {probe_text!r}")
                assert kc_match is not None and pwd_match is not None
                term_kc = kc_match.group(1).strip()
                self.assertNotEqual(term_kc, sentinel_kc, "Host KUBECONFIG leaked into Cluster Terminal!")
                self.assertTrue(os.path.isfile(term_kc), f"Isolated terminal KUBECONFIG missing: {term_kc!r}")
                self.assertEqual(stat.S_IMODE(os.stat(term_kc).st_mode), 0o600)
                self.assertIn("production", Path(term_kc).read_text(encoding="utf-8"))
                self.assertEqual(os.path.realpath(pwd_match.group(1).strip()), os.path.realpath(str(env.root)))

                # Emit 6,500 lines to exercise 5,000-line vt100 scrollback cap without crash/hang.
                driver.type_text("seq 1 6500")
                driver.key("enter")
                driver.wait_ms(800)

                # Exit shell -> Restart session -> confirm fresh interactive shell works.
                driver.type_text("exit 0")
                driver.key("enter")
                driver.wait_for('label:"Restart session"', timeout=12.0)
                driver.click('label:"Restart session" nth=0')
                driver.wait_ms(500)
                driver.type_text(f'echo RESTART_OK > "{restart_probe_file}"')
                driver.key("enter")
                restart_text = poll_until(
                    lambda: restart_probe_file.read_text(encoding="utf-8")
                    if restart_probe_file.exists()
                    else None,
                    timeout=12.0,
                    description="restarted terminal probe output",
                )
                self.assertIn("RESTART_OK", restart_text)

                # Close Cluster Terminal Dock tab BEFORE launching Node Shell so Node Shell is the
                # sole active Dock tab when closing it to verify node-shell-* auto-cleanup.
                driver.click('label:"Close Tab" nth=0')
                driver.key("shift-escape")
                assert_absent(driver, 'label:"Close Dock"', timeout=6.0)

                # 3. Node Shell (nsenter privileged pod with custom image/secret + cleanup on tab close).
                driver.click('label:"Nodes" nth=0')
                driver.wait_for('label:"worker-0"')
                with NodeShellReadyWatcher(srv, namespace="kube-system") as watcher:
                    open_row_menu(driver, "worker-0")
                    driver.click('label:"Shell" nth=0')
                    pod = poll_until(
                        lambda: watcher.captured_pods[0] if watcher.captured_pods else None,
                        timeout=18.0,
                        description="node-shell-<uuid> created on worker-0",
                    )
                    pod_name = str((pod.get("metadata") or {}).get("name", ""))
                    self.assertRegex(pod_name, r"^node-shell-[0-9a-f-]+$")
                    spec = pod.get("spec") or {}
                    self.assertEqual(spec.get("nodeName"), "worker-0")
                    self.assertTrue(spec.get("hostPID") and spec.get("hostIPC") and spec.get("hostNetwork"))
                    self.assertEqual(spec.get("priorityClassName"), "system-node-critical")
                    self.assertEqual(spec.get("imagePullSecrets"), [{"name": "regcred"}])
                    c0 = (spec.get("containers") or [{}])[0]
                    self.assertEqual(c0.get("image"), "alpine:3.20-e2e")
                    self.assertTrue((c0.get("securityContext") or {}).get("privileged"))
                    self.assertIn(
                        "nsenter",
                        " ".join(str(x) for x in ((c0.get("command") or []) + (c0.get("args") or []))),
                    )

                    driver.wait_for('label:"Close Tab"', timeout=15.0)
                    driver.click('label:"Close Tab" nth=0')
                    poll_until(
                        lambda: srv.get_resource("", "v1", "pods", pod_name, "kube-system") is None,
                        timeout=15.0,
                        description=f"auto-cleanup DELETE of {pod_name}",
                    )

                # 4. Node Cordon -> Uncordon -> Drain.
                open_row_menu(driver, "worker-0")
                driver.click('label:"Cordon" nth=0')
                poll_until(
                    lambda: (srv.get_resource("", "v1", "nodes", "worker-0") or {}).get("spec", {}).get("unschedulable")
                    is True,
                    timeout=12.0,
                    description="worker-0 cordoned",
                )
                open_row_menu(driver, "worker-0")
                driver.click('label:"Uncordon" nth=0')
                poll_until(
                    lambda: not bool(
                        (srv.get_resource("", "v1", "nodes", "worker-0") or {}).get("spec", {}).get("unschedulable")
                    ),
                    timeout=12.0,
                    description="worker-0 uncordoned",
                )
                srv.clear_requests()
                open_row_menu(driver, "worker-0")
                driver.click('label:"Drain" nth=0')
                driver.wait_for('label:"Drain Node"')
                click_dialog_option(driver, "Drain")
                poll_until(
                    lambda: (
                        (srv.get_resource("", "v1", "nodes", "worker-0") or {}).get("spec", {}).get("unschedulable")
                        is True
                        and len(srv.get_requests("POST", "/eviction")) > 0
                    ),
                    timeout=15.0,
                    description="worker-0 drained via real /eviction API",
                )
                driver.quit()

    @e2e_test(
        tier=4,
        features=["F02", "F08", "F12", "F22", "F23", "F24", "F33", "F34"],
        summary="S16: Keyboard-only power-user (Command Palette 29 cmds, shortcuts, layered Escape, Dark<->Light X11 theme toggle, lens:// deep-links, 410 Gone recovery)",
    )
    def test_s16_keyboard_only_power_user_palette_shortcuts_escape_deeplinks_theme_410_recovery(
        self,
    ) -> None:
        with MockK8sServer(use_tls=True) as srv, IsolatedTestEnv() as env:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "s16-power.yaml",
                contexts=[
                    {
                        "name": "power-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
            )

            # Part A: Cold launch directly into Preferences via lens:// deep-link + Keyboard Dark<->Light X11 pixel audit.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                open_url="lens://app/preferences?highlight=editor",
                env_overrides=env.app_env(),
            ) as driver:
                driver.wait_for('label:"Editor"', timeout=15.0)
                driver.frame(3)
                driver.wait_ms(300)

                img_dark = driver.capture_screenshot(crop_to_window=True)
                driver.assert_non_blank_render(img_dark)
                driver.assert_theme_palette(img_dark, expected="dark")
                with self.assertRaises(AssertionError):
                    driver.assert_theme_palette(img_dark, expected="light")

                # Keyboard-driven Dark -> Light -> Dark theme verification via Preferences (ctrl-,).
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

                driver.click('label:"Theme" nth=0')
                driver.click('label:"Dark" nth=0')
                driver.frame(4)
                driver.wait_ms(400)
                img_dark_restored = driver.capture_screenshot(crop_to_window=True)
                driver.assert_theme_palette(img_dark_restored, expected="dark")

                # Escape dismisses Preferences -> ctrl-shift-c -> Command Palette activates cluster.
                driver.key("escape")
                driver.key("ctrl-shift-c")
                driver.key("ctrl-shift-p")
                driver.type_text("Catalog: Activate Entity")
                driver.key("enter")
                driver.type_text("power-ctx")
                driver.key("enter")
                driver.wait_for('label:"Nodes"', timeout=20.0)

                # Command Palette: Cluster: View NetworkPolicies (upstream bug fix) + History Back/Forward.
                srv.clear_requests()
                driver.key("ctrl-shift-p")
                driver.type_text("Cluster: View NetworkPolicies")
                driver.wait_for('label:"Cluster: View NetworkPolicies"')
                driver.key("enter")
                driver.wait_for('label:"web-netpol"', timeout=15.0)
                poll_until(
                    lambda: len(srv.get_requests("GET", "networkpolicies")) > 0,
                    timeout=10.0,
                    description="GET networkpolicies triggered by Cluster: View NetworkPolicies",
                )

                driver.key("ctrl-[")
                assert_absent(driver, 'label:"web-netpol"')
                driver.key("ctrl-]")
                driver.wait_for('label:"web-netpol"', timeout=12.0)

                # Navigate to Pods via Command Palette.
                driver.key("ctrl-shift-p")
                driver.type_text("Cluster: View Pods")
                driver.key("enter")
                driver.wait_for('label:"web-app-0"', timeout=15.0)

                # Strict Layered Escape Priority: Dialog -> SearchInput -> Command Palette -> Drawer -> SettingLayout.
                driver.click('label:"web-app-0" nth=0')
                driver.wait_for('label:"Close Drawer"')
                driver.click('label:"Delete" nth=0')
                driver.wait_for('label:"Cancel"')

                driver.key("escape")  # closes Dialog only
                assert_absent(driver, 'label:"Cancel"')
                driver.wait_for('label:"Close Drawer"')

                driver.key("ctrl-f")
                driver.type_text("web-app")
                driver.wait_ms(400)
                assert_absent(driver, 'label:"crashloop-pod"', timeout=6.0)
                driver.key("escape")  # clears SearchInput only
                driver.wait_for('label:"Close Drawer"')
                driver.wait_for('label:"crashloop-pod"')

                driver.key("ctrl-shift-p")
                driver.wait_for('label:"Command Palette"')
                driver.key("escape")  # closes Command Palette only
                assert_absent(driver, 'label:"Command Palette"')
                driver.wait_for('label:"Close Drawer"')

                driver.key("escape")  # closes Drawer
                assert_absent(driver, 'label:"Close Drawer"')

                driver.key("ctrl-,")
                driver.wait_for('label:"Preferences"')
                driver.key("escape")  # closes SettingLayout
                assert_absent(driver, 'label:"Preferences"')

                # Dock keyboard shortcuts via Command Palette "Cluster: Open terminal".
                driver.key("ctrl-shift-p")
                driver.type_text("Cluster: Open terminal")
                driver.key("enter")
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
                assert_absent(driver, 'label:"Close Dock"', timeout=6.0)

                # 410 Gone watch expiration -> auto-recovery via fresh LIST + restarted 2nd watch.
                srv.clear_requests()
                srv.set_watch_error("pods", 410, once=True)
                srv.close_watches("pods")

                # Wait for BOTH the fresh non-watch LIST AND the 2nd (post-410) watch re-subscription
                # so the new watch subscription is registered before inserting post-410-pod.
                poll_until(
                    lambda: (
                        any(
                            "watch" not in r.query_params() and r.status_code == 200
                            for r in srv.get_requests("GET", "/pods")
                        )
                        and len(
                            [
                                r
                                for r in srv.get_requests("GET", "/pods")
                                if "watch" in r.query_params()
                            ]
                        )
                        >= 2
                    ),
                    timeout=15.0,
                    description="fresh Pod LIST and 2nd post-410 watch re-subscription on /pods",
                )
                srv.put_resource(
                    "",
                    "v1",
                    "pods",
                    {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {"name": "post-410-pod", "namespace": "default"},
                        "spec": {"nodeName": "worker-0", "containers": [{"name": "c", "image": "nginx:1.25"}]},
                        "status": {"phase": "Running"},
                    },
                    namespace="default",
                )
                driver.wait_for('label:"post-410-pod"', timeout=15.0)
                driver.quit()

            # Part B: Unknown lens:// deep-link gracefully falls back to Catalog without crashing.
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                open_url="lens://app/nonexistent-route-xyz",
                env_overrides=env.app_env(),
            ) as driver_bad_url:
                driver_bad_url.wait_for('label:"Clusters"', timeout=15.0)
                img_fallback = driver_bad_url.capture_screenshot(crop_to_window=True)
                driver_bad_url.assert_non_blank_render(img_fallback)
                driver_bad_url.quit()


if __name__ == "__main__":
    unittest.main()
