"""Tier 4 Hard Acceptance Gate & Live Smoke: Clean --release < 500 MB RSS Gate (S17) and Optional Live k3d Smoke (S18).

Scenario 17 (S17) is a MANDATORY hard gate: it MUST NEVER skip and MUST fail loudly
if the clean production ``--release`` binary is missing, contains driver markers,
fails to ingest the >= 5,000-object high-load cluster, or breaches 512,000 kB RSS/HWM
or the steady-state leak-slope ceiling.

Scenario 18 (S18) is the ONLY test in the entire E2E suite permitted to call
``self.skipTest(...)``, strictly when ``KUBE_HORIZON_SKIP_K3D=1`` or ``k3d``/Docker
cannot provision an ephemeral live cluster.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import unittest
import uuid
from typing import Any

from tests.e2e.harness import (
    DEFAULT_MAX_HWM_KB,
    DEFAULT_MAX_RSS_KB,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    cluster_id_for,
    e2e_test,
    resolve_driver_binary,
    resolve_release_binary,
    run_release_rss_gate,
    verify_clean_release_binary,
)
from tests.e2e.tier4 import (
    click_dropdown_option,
    connect_cluster_via_catalog,
    open_sidebar_view,
    poll_until,
    wait_for_text_containing,
)


def _make_bloated_watch_pod(seq: int) -> dict[str, Any]:
    """Construct a Pod payload carrying realistic managedFields and last-applied bloat."""
    base_spec = {
        "nodeName": f"worker-{seq % 16}",
        "containers": [
            {
                "name": "app",
                "image": "registry.local/high-load-service:1.4.2",
                "ports": [{"containerPort": 8080}],
                "env": [{"name": f"CFG_KEY_{k}", "value": f"value-{seq}-{k}" * 4} for k in range(12)],
            }
        ],
    }
    last_applied = json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": f"load-pod-{seq % 200}",
                "namespace": "default",
                "labels": {"app": "high-load", "churn": str(seq)},
            },
            "spec": base_spec,
        },
        separators=(",", ":"),
    )
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"load-pod-{seq % 200}",
            "namespace": "default",
            "uid": f"00000000-0000-4000-8000-{seq % 200:012d}",
            "resourceVersion": str(50000 + seq),
            "labels": {"app": "high-load", "churn": str(seq)},
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": last_applied,
            },
            "managedFields": [
                {
                    "manager": "kubectl-client-side-apply",
                    "operation": "Update",
                    "apiVersion": "v1",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {
                        "f:metadata": {"f:annotations": {".": {}, "f:kubectl.kubernetes.io/last-applied-configuration": {}}},
                        "f:spec": {"f:containers": {"k:{\"name\":\"app\"}": {"f:image": {}, "f:env": {}}}},
                    },
                },
                {
                    "manager": "kube-controller-manager",
                    "operation": "Update",
                    "apiVersion": "v1",
                    "subresource": "status",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:status": {"f:phase": {}, "f:containerStatuses": {}}},
                },
            ],
        },
        "spec": base_spec,
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {"name": "app", "ready": True, "restartCount": seq % 3, "state": {"running": {}}}
            ],
        },
    }


def _make_bloated_watch_event(seq: int) -> dict[str, Any]:
    """Construct an Event payload with managedFields bloat for watch churn stress."""
    return {
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": f"churn-event-{seq % 300}",
            "namespace": "default",
            "uid": f"11111111-0000-4000-8000-{seq % 300:012d}",
            "resourceVersion": str(80000 + seq),
            "managedFields": [
                {
                    "manager": "kubelet",
                    "operation": "Update",
                    "apiVersion": "v1",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:count": {}, "f:message": {}, "f:reason": {}},
                }
            ],
        },
        "involvedObject": {"kind": "Pod", "name": f"load-pod-{seq % 200}", "namespace": "default"},
        "reason": "Pulled",
        "message": f"Container image already present on machine (churn seq={seq})",
        "type": "Normal",
        "count": (seq % 10) + 1,
    }


class TestRssStressAndK3d(unittest.TestCase):
    """Tier 4 Scenario 17 (Mandatory Clean --release < 500 MB RSS Gate) and Scenario 18 (Optional Live k3d Smoke)."""

    @e2e_test(
        tier=4,
        features=["F01", "F12", "F17", "F33", "F34"],
        summary="S17: MANDATORY clean --release < 500 MB VmRSS & VmHWM heavy-load >=5,000-object stress & leak gate",
    )
    def test_s17_release_rss_stress_and_leak_gate(self) -> None:
        # 1. Resolve & statically verify clean production --release binary (ZERO driver markers).
        release_bin = resolve_release_binary()
        verify_clean_release_binary(release_bin)

        with (
            MockK8sServer(use_tls=True, git_version="v1.31.2+k3s1", prometheus_provider="lens") as srv,
            IsolatedTestEnv() as env,
        ):
            # 2. Seed >= 5,000-object high-load cluster with managedFields + last-applied bloat.
            total_objects = srv.seed_high_load(total_objects=5200, include_managed_fields=True)
            self.assertGreaterEqual(
                total_objects,
                5000,
                f"Expected >= 5,000 high-load objects, got {total_objects}",
            )

            # Seed 2,000-line ANSI pod logs on default/web-app-0 to stress bounded log buffers.
            ansi_lines = [
                f"2026-12-25T11:{(i // 60) % 60:02d}:{i % 60:02d}Z "
                f"\x1b[32m[INFO]\x1b[0m high-load-log-{i:04d} payload={'x' * 96}"
                for i in range(2000)
            ]
            srv.set_pod_logs("default", "web-app-0", "app", lines=ansi_lines)

            kc_path = env.write_kubeconfig(
                "high_load.yaml",
                contexts=[
                    {
                        "name": "high-load-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                ],
                current_context="high-load-ctx",
            )
            cid = cluster_id_for(kc_path, "high-load-ctx")

            # Pre-seed Tier 1 cluster entry and Tier 2 Dock state (Terminal + Pod Logs + Edit Resource)
            # so the non-driver clean --release binary auto-connects into full active cluster stress.
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc_path),
                            "contextName": "high-load-ctx",
                            "preferences": {"clusterName": "high-load-ctx"},
                            "accessibleNamespaces": [],
                            "labels": {},
                        }
                    ]
                },
            )
            env.seed_tier2_store(
                cid,
                {
                    "selected_namespaces": [],
                    "dock": {
                        "isOpen": True,
                        "height": 300,
                        "selectedTabId": "rss-pod-logs",
                        "tabs": [
                            {"id": "rss-term", "kind": "terminal", "title": "Terminal"},
                            {
                                "id": "rss-pod-logs",
                                "kind": "pod-logs",
                                "title": "Pod web-app-0",
                                "pinned": False,
                            },
                            {"id": "rss-edit", "kind": "edit-resource", "title": "Edit ConfigMap"},
                        ],
                    },
                    "pod_logs": {
                        "rss-pod-logs": {
                            "namespace": "default",
                            "podName": "web-app-0",
                            "selectedContainer": "app",
                            "showTimestamps": True,
                            "showPrevious": False,
                        }
                    },
                    "edit_resource_store": {
                        "rss-edit": {
                            "resource": "/api/v1/namespaces/default/configmaps/app-config",
                            "kind": "ConfigMap",
                            "namespace": "default",
                            "name": "app-config",
                        }
                    },
                },
            )

            # 3. Start bounded background watch-churn thread emitting bloated MODIFIED/ADDED events.
            stop_churn = threading.Event()
            churn_count = [0]

            def _watch_churn_loop() -> None:
                seq = 0
                while not stop_churn.is_set():
                    seq += 1
                    srv.emit_watch_event(("", "v1", "pods"), "MODIFIED", _make_bloated_watch_pod(seq))
                    srv.emit_watch_event(
                        ("", "v1", "events"),
                        "ADDED" if seq % 2 == 0 else "MODIFIED",
                        _make_bloated_watch_event(seq),
                    )
                    churn_count[0] = seq
                    stop_churn.wait(0.25)

            churn_thread = threading.Thread(
                target=_watch_churn_loop,
                name="s17-watch-churn",
                daemon=True,
            )
            churn_thread.start()
            try:
                report = run_release_rss_gate(
                    binary_path=release_bin,
                    config_dir=env.config_dir,
                    kubeconfig_path=kc_path,
                    duration_secs=35.0,
                    sample_interval=1.0,
                    max_rss_kb=DEFAULT_MAX_RSS_KB,
                    max_hwm_kb=DEFAULT_MAX_HWM_KB,
                    max_leak_slope_kb_per_s=512.0,
                    env_overrides=env.app_env(),
                    open_url=f"lens://app/cluster/{cid}",
                )
            finally:
                stop_churn.set()
                churn_thread.join(timeout=5.0)

            # 4. Strict memory ceiling & leak-slope assertions (< 500 MiB = 512,000 kB).
            self.assertTrue(
                report.passed,
                f"Clean --release RSS gate failed: reasons={report.failure_reasons!r}\n"
                f"smaps:\n{report.smaps_diagnostics}",
            )
            self.assertGreater(len(report.samples), 0, "Expected non-empty /proc memory samples")
            self.assertGreater(report.max_rss_kb, 0)
            self.assertLess(
                report.max_rss_kb,
                512000,
                f"VmRSS {report.max_rss_kb} kB breached < 512,000 kB (500 MiB) hard limit",
            )
            self.assertGreater(report.max_hwm_kb, 0)
            self.assertLess(
                report.max_hwm_kb,
                512000,
                f"VmHWM {report.max_hwm_kb} kB breached < 512,000 kB (500 MiB) hard limit",
            )
            self.assertLessEqual(
                report.leak_slope_kb_per_s,
                512.0,
                f"Steady-state RSS leak slope {report.leak_slope_kb_per_s:.2f} kB/s exceeded 512.0 kB/s",
            )
            self.assertGreater(churn_count[0], 0, "Background watch-churn thread never emitted events")

            # 5. Anti-tautology ingestion proof: clean release binary MUST genuinely contact MockK8sServer
            #    and ingest high-load Pods plus Nodes/Events (never passing on /namespaces alone).
            reqs = list(srv.recorded_requests)
            self.assertGreater(
                len(reqs),
                0,
                "Anti-tautology failure: clean --release binary made ZERO HTTP requests to MockK8sServer",
            )
            has_pods_ingestion = any(r.status_code == 200 and "/pods" in r.path for r in reqs)
            has_cluster_ingestion = any(
                r.status_code == 200 and ("/nodes" in r.path or "/events" in r.path) for r in reqs
            )
            self.assertTrue(
                has_pods_ingestion and has_cluster_ingestion,
                "Anti-tautology failure: clean --release binary must complete 200 OK list/watch "
                "for high-load /pods AND (/nodes or /events), not /namespaces alone; "
                f"has_pods={has_pods_ingestion}, has_nodes_or_events={has_cluster_ingestion}, "
                f"observed paths={[r.path for r in reqs[:25]]!r}",
            )

    @e2e_test(
        tier=4,
        features=["F10", "F13", "F16", "F17", "F34"],
        summary="S18: Optional live k3d real Kubernetes cluster smoke test (skips cleanly only if k3d/Docker unavailable or KUBE_HORIZON_SKIP_K3D=1)",
    )
    def test_s18_optional_live_k3d_cluster_smoke(self) -> None:
        # 1. Explicit opt-out env flag check first.
        if os.environ.get("KUBE_HORIZON_SKIP_K3D", "").strip() == "1":
            self.skipTest("KUBE_HORIZON_SKIP_K3D=1 set; skipping optional live k3d smoke test")

        # 2. Host k3d / Docker availability check.
        if shutil.which("k3d") is None or shutil.which("docker") is None:
            self.skipTest("k3d/Docker unavailable; skipping optional live k3d smoke test")

        try:
            docker_info = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.skipTest(f"k3d/Docker unavailable ({exc}); skipping optional live k3d smoke test")
        if docker_info.returncode != 0:
            self.skipTest("k3d/Docker unavailable; skipping optional live k3d smoke test")

        # 3. Resolve driver binary IMMEDIATELY BEFORE spinning up any k3d cluster so a missing
        #    kube-horizon binary ALWAYS fails loudly with AssertionError.
        driver_bin = resolve_driver_binary()

        cluster_name = f"kh-e2e-{uuid.uuid4().hex[:8]}"
        context_name = f"k3d-{cluster_name}"
        server_node_name = f"k3d-{cluster_name}-server-0"
        created = False

        with IsolatedTestEnv() as env:
            try:
                created = True
                create_proc = subprocess.run(
                    [
                        "k3d",
                        "cluster",
                        "create",
                        cluster_name,
                        "--wait",
                        "--timeout",
                        "120s",
                        "--no-lb",
                        "--kubeconfig-update-default=false",
                        "--kubeconfig-switch-context=false",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=150,
                    check=False,
                )
                if create_proc.returncode != 0:
                    self.skipTest(
                        "k3d unable to create ephemeral cluster in this environment: "
                        f"{create_proc.stderr.strip()[:400]}"
                    )

                kc_proc = subprocess.run(
                    ["k3d", "kubeconfig", "get", cluster_name],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                )
                kc_path = env.kubeconfigs_dir / f"{cluster_name}.yaml"
                kc_path.write_text(kc_proc.stdout, encoding="utf-8")
                os.chmod(kc_path, 0o600)

                # Launch real Kube Horizon driver binary against the live ephemeral k3d cluster.
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc_path,
                    disable_default_kube_sync=True,
                    env_overrides=env.app_env(),
                    binary_path=driver_bin,
                ) as driver:
                    connect_cluster_via_catalog(driver, context_name, ready_selector='label:"Nodes"')

                    # Verify live k3d server node appears.
                    driver.click('label:"Nodes" nth=0')
                    driver.wait_for(f'label:"{server_node_name}"', timeout=30.0)

                    # Verify live kube-system namespace & coredns pod appear.
                    driver.click('label:"Namespaces" nth=0')
                    driver.wait_for('label:"kube-system"', timeout=20.0)

                    open_sidebar_view(driver, "Pods", "Workloads")
                    driver.click('label:"Namespace Filter" nth=0')
                    click_dropdown_option(driver, "kube-system")
                    wait_for_text_containing(driver, "coredns", timeout=30.0)

                    # Verify genuine non-blank X11 render against the live cluster.
                    img = driver.capture_screenshot(crop_to_window=True)
                    driver.assert_non_blank_render(img)

                    # Exercise Cluster Terminal with kubectl & helm unconditionally against live k3d (F16/F17).
                    live_probe = env.root / "k3d_terminal_probe.txt"
                    driver.click('label:"Open Dock" nth=0')
                    driver.click('label:"New Dock Tab" nth=0')
                    driver.click('label:"Terminal session" nth=0')
                    driver.wait_ms(600)
                    driver.type_text(
                        f'(kubectl get nodes --no-headers && helm version --short) > "{live_probe}"'
                    )
                    driver.key("enter")
                    probe_out = poll_until(
                        lambda: live_probe.read_text(encoding="utf-8")
                        if live_probe.exists() and live_probe.stat().st_size > 0
                        else None,
                        timeout=25.0,
                        description="live k3d kubectl & helm terminal probe output",
                    )
                    self.assertIn(server_node_name, probe_out)
                    self.assertIn("v3.", probe_out)

                    driver.quit()
            finally:
                if created:
                    subprocess.run(
                        ["k3d", "cluster", "delete", cluster_name],
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )


if __name__ == "__main__":
    unittest.main()
