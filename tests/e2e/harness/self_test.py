"""Self-test, test-registry lister, tier runner, and F01–F34 coverage auditor.

CLI modes (invoked directly or via ``tests/e2e/run_e2e.sh``):
  - default / ``--self-test``: Runs live end-to-end verification of every harness
    module (``mock_k8s``, ``fixtures``, ``driver``, ``rss_gate``), X11 capture,
    fail-loud binary checks, and prints the F01–F34 coverage table.
  - ``--strict-coverage``: Enforces hard coverage thresholds across all 34
    features F01–F34 (Tier 1 >= 5/feature, Tier 2 >= 5/feature, Tier 3 >= 24
    & >= 1/feature, Tier 4 >= 18 & >= 1/feature, 0 untagged tests, 0 duplicate
    method names, live missing-binary failure check).
  - ``--list [--tier 1|2|3|4|all] [-k <pattern>]``: Lists discovered tests and
    prints the F01–F34 coverage matrix.
  - ``--run-tier <1|2|3|4|all> [-k <pattern>]``: Executes unittest suite for
    the selected tier(s), failing loudly on empty runs or unauthorized skips.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import py_compile
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

from tests.e2e.harness import (
    ALL_FEATURE_IDS,
    BUILTIN_RESOURCE_KINDS,
    BUILTIN_TEMPLATE_NAMES,
    PROMETHEUS_PROVIDER_SERVICES,
    REPO_ROOT,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    ProcMemorySample,
    assert_non_blank_render,
    assert_theme_palette,
    build_extension_tgz,
    capture_x11_image,
    cluster_id_for,
    collect_test_registry,
    compute_leak_slope_kb_per_sec,
    dump_yaml,
    e2e_test,
    read_proc_memory,
    resolve_driver_binary,
    resolve_release_binary,
    run_release_rss_gate,
    sample_process_memory,
    verify_clean_release_binary,
)
from tests.e2e.harness.mock_k8s import decode_k8s_protobuf


# ---------------------------------------------------------------------------
# HTTP / TLS / WebSocket Low-Level Helpers for Self-Test
# ---------------------------------------------------------------------------


def _http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    ca_cert_path: Path | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    ctx: ssl.SSLContext | None = None
    if url.startswith("https://"):
        ctx = ssl.create_default_context(cafile=str(ca_cert_path)) if ca_cert_path else ssl.create_default_context()
    req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def _ws_send_masked_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    mask = b"\x12\x34\x56\x78"
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_server_frame(sock: socket.socket) -> tuple[int, bytes]:
    def _exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            assert chunk, "Unexpected EOF reading WebSocket server frame"
            buf.extend(chunk)
        return bytes(buf)

    hdr = _exact(2)
    opcode = hdr[0] & 0x0F
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _exact(8))[0]
    payload = _exact(length) if length else b""
    return opcode, payload


# ---------------------------------------------------------------------------
# 1. Syntax & Import Check
# ---------------------------------------------------------------------------


def _check_syntax_and_imports() -> None:
    e2e_root = REPO_ROOT / "tests" / "e2e"
    py_files = sorted(e2e_root.rglob("*.py"))
    assert len(py_files) >= 7, f"Expected >= 7 Python files in tests/e2e, found {len(py_files)}"
    for p in py_files:
        py_compile.compile(str(p), doraise=True)

    # Validate @e2e_test input checks
    @e2e_test(tier=1, features=["F01", "F34"], summary="sample")
    def _dummy_test() -> None:
        pass

    assert getattr(_dummy_test, "_e2e_tier") == 1
    assert getattr(_dummy_test, "_e2e_features") == ("F01", "F34")
    for bad_tier in (0, 5):
        try:
            e2e_test(tier=bad_tier, features=["F01"])
            raise AssertionError(f"Expected ValueError for bad tier {bad_tier}")
        except ValueError:
            pass
    try:
        e2e_test(tier=1, features=["F99"])
        raise AssertionError("Expected ValueError for bad feature F99")
    except ValueError:
        pass

    # Verify collect_test_registry(base_dir=...) loads modules from custom directories cleanly
    with tempfile.TemporaryDirectory(prefix="kh_reg_selftest_") as td:
        synth_root = Path(td)
        t1_dir = synth_root / "tier1"
        t1_dir.mkdir(parents=True)
        (t1_dir / "test_custom_discovery.py").write_text(
            textwrap.dedent(
                """
                import unittest
                from tests.e2e.harness.driver import e2e_test

                class CustomSynthCase(unittest.TestCase):
                    @e2e_test(tier=1, features=["F01"], summary="tagged synth test")
                    def test_tagged_one(self):
                        pass

                    def test_untagged_one(self):
                        pass
                """
            ),
            encoding="utf-8",
        )
        custom_reg = collect_test_registry(base_dir=synth_root)
        assert not custom_reg["import_errors"], f"Unexpected custom base_dir import_errors: {custom_reg['import_errors']}"
        assert len(custom_reg["by_tier"][1]) == 1, f"Expected 1 tagged test, got {custom_reg['by_tier'][1]}"
        assert len(custom_reg["untagged"]) == 1, f"Expected 1 untagged test, got {custom_reg['untagged']}"
        assert custom_reg["feature_counts"]["F01"][1] == 1


# ---------------------------------------------------------------------------
# 2. MockK8sServer Comprehensive Verification
# ---------------------------------------------------------------------------


def _check_mock_k8s() -> None:
    # 2a. HTTP mode quick sanity
    with MockK8sServer(use_tls=False, git_version="v1.31.2+k3s1") as http_srv:
        assert http_srv.url.startswith("http://127.0.0.1:")
        code, _, body = _http_req(f"{http_srv.url}/version")
        assert code == 200
        ver = json.loads(body)
        assert ver["major"] == "1" and ver["minor"] == "31" and ver["gitVersion"] == "v1.31.2+k3s1"

    # 2b. Full HTTPS+TLS mode with OpenShift + extra SAN host verification
    with MockK8sServer(
        use_tls=True,
        git_version="v1.30.2+openshift1",
        distribution_hints={
            "openshift": True,
            "extra_san_hosts": ["aks-test.azmk8s.io", "k8s.ondigitalocean.com"],
        },
        prometheus_provider="lens",
    ) as srv:
        assert srv.url.startswith("https://127.0.0.1:")
        assert srv.ca_cert_path is not None and srv.ca_cert_path.exists()
        assert len(srv.ca_cert_b64) > 100
        srv.seed_default_cluster()

        # Verify OpenSSL leaf cert SAN includes 127.0.0.1, localhost, and extra_san_hosts
        assert srv._server_cert_path is not None
        cert_txt = subprocess.run(
            ["openssl", "x509", "-in", str(srv._server_cert_path), "-noout", "-text"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        assert "IP Address:127.0.0.1" in cert_txt
        assert "DNS:localhost" in cert_txt
        assert "DNS:aks-test.azmk8s.io" in cert_txt
        assert "DNS:k8s.ondigitalocean.com" in cert_txt

        # Verify OpenShift root paths, discovery endpoints, and live projects endpoint
        code, _, raw = _http_req(f"{srv.url}/", ca_cert_path=srv.ca_cert_path)
        assert code == 200
        root_paths = json.loads(raw)["paths"]
        assert "/apis/project.openshift.io" in root_paths
        assert "/api/v1" in root_paths and "/apis" in root_paths
        assert "/openapi/v2" in root_paths and "/openapi/v3" in root_paths

        for ep in ("/api", "/api/v1", "/apis", "/apis/apps", "/apis/apps/v1", "/apis/project.openshift.io", "/apis/project.openshift.io/v1"):
            code, _, raw = _http_req(f"{srv.url}{ep}", ca_cert_path=srv.ca_cert_path)
            assert code == 200, f"Discovery {ep} returned {code}"
        code, _, raw = _http_req(f"{srv.url}/apis/project.openshift.io/v1/projects", ca_cert_path=srv.ca_cert_path)
        assert code == 200, f"OpenShift projects endpoint returned {code}"
        os_projects = json.loads(raw)["items"]
        assert len(os_projects) >= 1 and os_projects[0]["kind"] == "Project"

        # Verify ALL 43 built-in K8s kinds (41 listable seeded + 2 create-only authorization kinds)
        assert len(BUILTIN_RESOURCE_KINDS) == 43, f"Expected 43 built-in kinds, got {len(BUILTIN_RESOURCE_KINDS)}"
        verified_kinds = 0
        for spec in BUILTIN_RESOURCE_KINDS:
            prefix = "/api/v1" if not spec.group else f"/apis/{spec.group}/{spec.version}"
            if spec.plural in ("selfsubjectaccessreviews", "selfsubjectrulesreviews"):
                payload = (
                    {"spec": {"resourceAttributes": {"namespace": "kube-system", "verb": "create", "resource": "*"}}}
                    if spec.plural == "selfsubjectaccessreviews"
                    else {"spec": {"namespace": "default"}}
                )
                code, _, raw = _http_req(
                    f"{srv.url}{prefix}/{spec.plural}",
                    method="POST",
                    body=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json"},
                    ca_cert_path=srv.ca_cert_path,
                )
                assert code == 201, f"POST {spec.plural} failed with {code}"
                verified_kinds += 1
            else:
                code, _, raw = _http_req(f"{srv.url}{prefix}/{spec.plural}", ca_cert_path=srv.ca_cert_path)
                assert code == 200, f"GET {prefix}/{spec.plural} returned {code}"
                items = json.loads(raw)["items"]
                assert len(items) >= 1, f"Expected >=1 seeded item for {spec.kind} ({prefix}/{spec.plural})"
                verified_kinds += 1
        assert verified_kinds == 43, f"Verified {verified_kinds}/43 built-in kinds"

        # Verify bonus NodeMetrics, HNC SubnamespaceAnchor, Widget CRD & CRs
        code, _, raw = _http_req(f"{srv.url}/apis/metrics.k8s.io/v1beta1/nodes", ca_cert_path=srv.ca_cert_path)
        assert code == 200 and len(json.loads(raw)["items"]) >= 1
        code, _, raw = _http_req(f"{srv.url}/apis/example.kube-horizon.io/v1/widgets", ca_cert_path=srv.ca_cert_path)
        assert code == 200 and len(json.loads(raw)["items"]) >= 2
        crd = srv.get_resource("apiextensions.k8s.io", "v1", "customresourcedefinitions", "widgets.example.kube-horizon.io")
        assert crd is not None
        pcols = crd["spec"]["versions"][0]["additionalPrinterColumns"]
        assert any(c.get("priority") == 0 for c in pcols) and any(c.get("priority") == 1 for c in pcols)

        # Verify gitVersion-detected distro strings parse cleanly via /version
        # (remaining distros such as AKS, DigitalOcean, minikube, microk8s, kind, docker-desktop
        # are identified by API URL hostnames / context names / node labels via distribution_hints & extra_san_hosts)
        distro_versions = [
            "v1.28.5-rancher1-1",
            "v1.29.2+k3s1",
            "v1.31.2+k3s1",
            "v1.30.4-gke.1282000",
            "v1.31.1-eks-a737599",
            "v1.30.3+IKS",
            "v1.31.2+k0s.0",
            "v1.29.4+vmware.1",
            "v1.29.3-mirantis-1",
            "v1.30.1-aliyun.1",
            "v1.29.1-r0-CCE24.1",
            "v1.30.0-tke.1",
            "v1.30.2+openshift1",
            "v1.31.2+custom1",
            "v1.31.2",
        ]
        for gv in distro_versions:
            srv.git_version = gv
            code, _, raw = _http_req(f"{srv.url}/version", ca_cert_path=srv.ca_cert_path)
            assert code == 200
            vinfo = json.loads(raw)
            assert vinfo["gitVersion"] == gv and vinfo["major"] == "1" and vinfo["minor"].isdigit()
        srv.git_version = "v1.31.2+k3s1"

        # RBAC: SSAR, SSRR, 403 namespace listing & SSAR consistency with forbid_list_namespaces=True
        srv.set_rbac(is_admin=True, global_watch=True, forbid_list_namespaces=True, allowed_rules=None)
        code, _, raw = _http_req(
            f"{srv.url}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            method="POST",
            body=json.dumps({"spec": {"resourceAttributes": {"group": "", "resource": "namespaces", "verb": "list"}}}).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 201 and json.loads(raw)["status"]["allowed"] is False

        srv.set_rbac(
            is_admin=False,
            global_watch=False,
            forbid_list_namespaces=True,
            allowed_rules=[{"verbs": ["get", "list"], "apiGroups": [""], "resources": ["pods"]}],
        )
        code, _, raw = _http_req(f"{srv.url}/api/v1/namespaces", ca_cert_path=srv.ca_cert_path)
        assert code == 403 and json.loads(raw)["reason"] == "Forbidden"
        code, _, raw = _http_req(
            f"{srv.url}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            method="POST",
            body=json.dumps({"spec": {"resourceAttributes": {"namespace": "kube-system", "verb": "create", "resource": "*"}}}).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 201 and json.loads(raw)["status"]["allowed"] is False
        code, _, raw = _http_req(
            f"{srv.url}/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            method="POST",
            body=json.dumps({"spec": {"namespace": "default"}}).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 201 and json.loads(raw)["status"]["resourceRules"][0]["resources"] == ["pods"]
        srv.set_rbac(is_admin=True, global_watch=True, forbid_list_namespaces=False, allowed_rules=None)

        # API version fallback: full group/version AND bare version args (preserving non-core group)
        srv.set_fallback_api_version("ingresses", "networking.k8s.io/v1", "extensions/v1beta1")
        code404, _, _ = _http_req(f"{srv.url}/apis/networking.k8s.io/v1/ingresses", ca_cert_path=srv.ca_cert_path)
        assert code404 == 404
        code200, _, raw = _http_req(f"{srv.url}/apis/extensions/v1beta1/ingresses", ca_cert_path=srv.ca_cert_path)
        assert code200 == 200
        ing_items = json.loads(raw)["items"]
        assert len(ing_items) >= 1 and ing_items[0]["apiVersion"] == "extensions/v1beta1"

        srv.set_fallback_api_version(("autoscaling", "v2", "horizontalpodautoscalers"), "v2", "v2beta2")
        code404, _, _ = _http_req(f"{srv.url}/apis/autoscaling/v2/horizontalpodautoscalers", ca_cert_path=srv.ca_cert_path)
        assert code404 == 404, f"Bare fallback failed to disable autoscaling/v2 (got {code404})"
        code200, _, raw = _http_req(f"{srv.url}/apis/autoscaling/v2beta2/horizontalpodautoscalers", ca_cert_path=srv.ca_cert_path)
        assert code200 == 200, f"Bare fallback failed to serve autoscaling/v2beta2 (got {code200})"
        hpa_items = json.loads(raw)["items"]
        assert len(hpa_items) >= 1 and hpa_items[0]["apiVersion"] == "autoscaling/v2beta2"

        # CRUD + ALL 4 Patch Strategies
        # POST / GET / PUT / DELETE
        cm_obj = {
            "kind": "ConfigMap",
            "metadata": {"name": "patch-target", "labels": {"a/b": "v1", "c~d": "v2", "~1": "orig"}},
            "data": {"k1": "one", "k2": "two"},
        }
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps",
            method="POST",
            body=json.dumps(cm_obj).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 201
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["data"]["k1"] == "one"
        put_obj = json.loads(raw)
        put_obj["data"]["k_put"] = "updated"
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PUT",
            body=json.dumps(put_obj).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["data"]["k_put"] == "updated"
        code, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="DELETE",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and srv.get_resource("", "v1", "configmaps", "patch-target", namespace="default") is None

        # RFC 6902 JSON Patch: ALL 6 ops (test, add, replace, copy, move, remove) + ~1 then ~0 unescaping + '-' append
        srv.put_resource(
            "",
            "v1",
            "configmaps",
            {
                "kind": "ConfigMap",
                "metadata": {"name": "patch-target", "labels": {"a/b": "v1", "~1": "tilde-one"}},
                "data": {"k1": "one", "k2": "two", "list": ["x", "y"]},
            },
            namespace="default",
        )
        ops_ok = [
            {"op": "test", "path": "/metadata/labels/a~1b", "value": "v1"},
            {"op": "test", "path": "/metadata/labels/~01", "value": "tilde-one"},  # ~01 -> ~1, NOT /
            {"op": "add", "path": "/data/list/-", "value": "z"},
            {"op": "replace", "path": "/data/k1", "value": "ONE"},
            {"op": "copy", "from": "/data/k1", "path": "/data/k1_copy"},
            {"op": "move", "from": "/data/k2", "path": "/data/k2_moved"},
            {"op": "remove", "path": "/metadata/labels/a~1b"},
        ]
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PATCH",
            body=json.dumps(ops_ok).encode(),
            headers={"Content-Type": "application/json-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200, f"RFC 6902 patch failed: {code} {raw!r}"
        patched_cm = json.loads(raw)
        assert patched_cm["data"]["list"] == ["x", "y", "z"]
        assert patched_cm["data"]["k1"] == "ONE" and patched_cm["data"]["k1_copy"] == "ONE"
        assert "k2" not in patched_cm["data"] and patched_cm["data"]["k2_moved"] == "two"
        assert "a/b" not in patched_cm["metadata"]["labels"]

        # RFC 6902 atomic rollback on failed 'test' -> HTTP 422 and zero mutation!
        ops_fail = [
            {"op": "replace", "path": "/data/k1", "value": "SHOULD_ROLLBACK"},
            {"op": "test", "path": "/data/k1_copy", "value": "WRONG_VALUE"},
        ]
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PATCH",
            body=json.dumps(ops_fail).encode(),
            headers={"Content-Type": "application/json-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 422, f"Expected 422 on failed RFC 6902 test, got {code}"
        unchanged = srv.get_resource("", "v1", "configmaps", "patch-target", namespace="default")
        assert unchanged is not None and unchanged["data"]["k1"] == "ONE"

        # RFC 7396 JSON Merge Patch
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PATCH",
            body=json.dumps({"data": {"k1_copy": None, "merged": "yes"}}).encode(),
            headers={"Content-Type": "application/merge-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        mp_res = json.loads(raw)
        assert "k1_copy" not in mp_res["data"] and mp_res["data"]["merged"] == "yes"

        # Strategic Merge Patch (keyed containers list + $patch: delete)
        smp_body = {
            "spec": {
                "containers": [
                    {"name": "app", "image": "nginx:1.28-alpine"},
                    {"name": "sidecar", "$patch": "delete"},
                ]
            }
        }
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0",
            method="PATCH",
            body=json.dumps(smp_body).encode(),
            headers={"Content-Type": "application/strategic-merge-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        pod_smp = json.loads(raw)
        c_names = [c["name"] for c in pod_smp["spec"]["containers"]]
        assert c_names == ["app"] and pod_smp["spec"]["containers"][0]["image"] == "nginx:1.28-alpine"

        # Server-Side Apply upsert
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/ssa-cm?fieldManager=kh&force=true",
            method="PATCH",
            body=json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "data": {"ssa": "true"}}).encode(),
            headers={"Content-Type": "application/apply-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["data"]["ssa"] == "true"

        # Iteration 1 regression checks: non-dict JSON 400/422, RFC 6901 tilde check, root self-move,
        # SMP absent-list $patch:delete stripping, concurrent PATCH atomicity & Watch RV monotonicity
        code_post_list, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps",
            method="POST",
            body=b"[]",
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code_post_list == 400, f"Expected 400 for POST [], got {code_post_list}"
        code_put_str, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PUT",
            body=b'"not-an-object"',
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code_put_str == 400, f"Expected 400 for PUT string, got {code_put_str}"
        for ctype, payload in (
            ("application/json-patch+json", json.dumps([{"op": "replace", "path": "", "value": "scalar"}]).encode()),
            ("application/merge-patch+json", b'"scalar"'),
            ("application/strategic-merge-patch+json", b'{"$patch":"delete"}'),
            ("application/json-patch+json", json.dumps([{"op": "add", "path": "/data/bad~2key", "value": "x"}]).encode()),
            ("application/json-patch+json", json.dumps([{"op": "add", "path": "/data/trailing~", "value": "x"}]).encode()),
        ):
            code_bad, _, _ = _http_req(
                f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
                method="PATCH",
                body=payload,
                headers={"Content-Type": ctype},
                ca_cert_path=srv.ca_cert_path,
            )
            assert code_bad == 422, f"Expected 422 for {ctype} {payload!r}, got {code_bad}"
        # RFC 6902 root self-move is a valid no-op
        code_self_move, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/configmaps/patch-target",
            method="PATCH",
            body=json.dumps([{"op": "move", "from": "", "path": ""}]).encode(),
            headers={"Content-Type": "application/json-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code_self_move == 200
        # SMP $patch:delete on an absent keyed list must not leak the directive
        srv.put_resource("", "v1", "nodes", {"kind": "Node", "metadata": {"name": "smp-node"}, "spec": {}})
        code_smp_abs, _, raw = _http_req(
            f"{srv.url}/api/v1/nodes/smp-node",
            method="PATCH",
            body=json.dumps({"spec": {"taints": [{"key": "k", "effect": "NoSchedule", "$patch": "delete"}]}}).encode(),
            headers={"Content-Type": "application/strategic-merge-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code_smp_abs == 200
        assert "$patch" not in raw.decode("utf-8"), f"$patch leaked into absent list: {raw!r}"
        srv.delete_resource("", "v1", "nodes", "smp-node")

        # Concurrent HTTP PATCH atomicity (zero lost updates) + Watch RV strict monotonicity
        srv.put_resource(
            "",
            "v1",
            "configmaps",
            {"kind": "ConfigMap", "metadata": {"name": "race-cm", "namespace": "default"}, "data": {f"base_{i}": str(i) for i in range(40)}},
            namespace="default",
        )
        race_rvs: list[int] = []
        race_watch_ready = threading.Event()

        def _race_watcher() -> None:
            ctx = ssl.create_default_context(cafile=str(srv.ca_cert_path))
            conn = http.client.HTTPSConnection("127.0.0.1", srv.port, context=ctx, timeout=8.0)
            conn.request("GET", "/api/v1/namespaces/default/configmaps?watch=true&fieldSelector=metadata.name=race-cm")
            resp = conn.getresponse()
            assert resp.status == 200
            race_watch_ready.set()
            while True:
                line = resp.readline()
                if not line:
                    break
                txt = line.decode("utf-8").strip()
                if txt:
                    ev = json.loads(txt)
                    rv_val = int((ev.get("object") or {}).get("metadata", {}).get("resourceVersion", "0"))
                    race_rvs.append(rv_val)
            conn.close()

        t_rw = threading.Thread(target=_race_watcher, daemon=True)
        t_rw.start()
        assert race_watch_ready.wait(timeout=3.0)
        time.sleep(0.05)

        patch_errors: list[str] = []

        def _patch_worker(idx: int) -> None:
            c, _, body_b = _http_req(
                f"{srv.url}/api/v1/namespaces/default/configmaps/race-cm",
                method="PATCH",
                body=json.dumps([{"op": "add", "path": f"/data/conc_{idx}", "value": f"v{idx}"}]).encode(),
                headers={"Content-Type": "application/json-patch+json"},
                ca_cert_path=srv.ca_cert_path,
            )
            if c != 200:
                patch_errors.append(f"idx={idx}: status={c} body={body_b!r}")

        workers = [threading.Thread(target=_patch_worker, args=(i,)) for i in range(24)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=10.0)
        assert not patch_errors, f"Concurrent PATCH errors: {patch_errors}"
        race_cm = srv.get_resource("", "v1", "configmaps", "race-cm", namespace="default")
        assert race_cm is not None
        missing_keys = [f"conc_{i}" for i in range(24) if f"conc_{i}" not in race_cm["data"]]
        assert not missing_keys, f"Concurrent PATCH lost updates: missing {missing_keys}"

        time.sleep(0.05)
        srv.close_watches("configmaps")
        t_rw.join(timeout=3.0)
        assert len(race_rvs) >= 25, f"Expected >=25 watch events (1 snapshot + 24 patches), got {len(race_rvs)}"
        for i in range(1, len(race_rvs)):
            assert race_rvs[i] > race_rvs[i - 1], f"Non-monotonic watch RV at {i}: {race_rvs[i - 1]} -> {race_rvs[i]}"
        srv.delete_resource("", "v1", "configmaps", "race-cm", namespace="default")

        # /scale subresource
        code, _, raw = _http_req(
            f"{srv.url}/apis/apps/v1/namespaces/default/deployments/web-app/scale",
            method="PATCH",
            body=json.dumps({"spec": {"replicas": 5}}).encode(),
            headers={"Content-Type": "application/merge-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["spec"]["replicas"] == 5
        scaled_dep = srv.get_resource("apps", "v1", "deployments", "web-app", namespace="default")
        assert scaled_dep is not None and scaled_dep["spec"]["replicas"] == 5 and scaled_dep["status"]["replicas"] == 5

        # Node cordon/uncordon + fieldSelector=spec.nodeName=worker-0
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/nodes/worker-0",
            method="PATCH",
            body=json.dumps({"spec": {"unschedulable": True}}).encode(),
            headers={"Content-Type": "application/merge-patch+json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["spec"]["unschedulable"] is True
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/pods?fieldSelector=spec.nodeName=worker-0",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        worker_pods = [p["metadata"]["name"] for p in json.loads(raw)["items"]]
        assert "web-app-0" in worker_pods and "coredns-0" not in worker_pods

        # /eviction: 429 on PDB disruptionsAllowed==0, 201 on allowed pod, 404 on missing pod
        pdb = srv.get_resource("policy", "v1", "poddisruptionbudgets", "web-app-pdb", namespace="default")
        assert pdb is not None
        pdb["status"]["disruptionsAllowed"] = 0
        srv.put_resource("policy", "v1", "poddisruptionbudgets", pdb, namespace="default")
        code429, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/eviction",
            method="POST",
            body=json.dumps({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "web-app-0"}}).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code429 == 429
        code201, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/crashloop-pod/eviction",
            method="POST",
            body=json.dumps({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "crashloop-pod"}}).encode(),
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code201 == 201 and srv.get_resource("", "v1", "pods", "crashloop-pod", namespace="default") is None
        code404, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/crashloop-pod/eviction",
            method="POST",
            body=b"{}",
            headers={"Content-Type": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code404 == 404

        # Pod /log (>1,000 lines, ANSI, tailLines, timestamps, sinceTime, previous present & 400 absent, follow)
        big_logs = [f"\x1b[32m[LINE {i:04d}]\x1b[0m payload-entry-{i}" for i in range(1200)]
        srv.set_pod_logs("default", "web-app-0", "app", lines=big_logs, previous_lines=["prev-crash-line"])
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/log?container=app&tailLines=5&timestamps=true",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        log_lines = raw.decode("utf-8").strip().splitlines()
        assert len(log_lines) == 5 and "\x1b[32m[LINE 1199]\x1b[0m" in log_lines[-1]
        ts_cutoff = log_lines[2].split(" ", 1)[0]
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/log?container=app&timestamps=true&sinceTime={urllib.parse.quote(ts_cutoff)}",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and len(raw.decode("utf-8").strip().splitlines()) == 3
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/log?container=app&previous=true",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and "prev-crash-line" in raw.decode("utf-8")
        srv.set_pod_logs("default", "web-app-0", "app", lines=big_logs, previous_lines=None)
        code400, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/log?container=app&previous=true",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code400 == 400
        code, _, raw = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/log?container=app&tailLines=2&follow=true",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and len(raw.decode("utf-8").strip().splitlines()) == 2

        # Pod /exec & /portforward WebSocket RFC 6455 handshake + binary channel echo
        ws_ctx = ssl.create_default_context(cafile=str(srv.ca_cert_path))
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5.0) as raw_sock:
            with ws_ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
                ws_key = base64.b64encode(b"kube-horizon-key").decode("ascii")
                expected_accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                ).decode("ascii")
                handshake = (
                    "GET /api/v1/namespaces/default/pods/web-app-0/exec?container=app&stdin=true&stdout=true HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n"
                )
                tls_sock.sendall(handshake.encode("ascii"))
                resp_hdr = b""
                while b"\r\n\r\n" not in resp_hdr:
                    resp_hdr += tls_sock.recv(1024)
                hdr_txt = resp_hdr.decode("ascii")
                assert "101 Switching Protocols" in hdr_txt and expected_accept in hdr_txt
                op, greeting = _ws_recv_server_frame(tls_sock)
                assert op == 2 and greeting.startswith(b"\x01connected:exec:default/web-app-0")
                _ws_send_masked_frame(tls_sock, 0x2, b"\x00echo hi\n")
                op2, echoed = _ws_recv_server_frame(tls_sock)
                assert op2 == 2 and echoed == b"\x01echo hi\n"
                _ws_send_masked_frame(tls_sock, 0x8, b"")

        # Portforward probe recorded + invalid ports rejected pre-upgrade with 400
        code, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/portforward?ports=8080",
            method="POST",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        code_bad_pf, _, _ = _http_req(
            f"{srv.url}/api/v1/namespaces/default/pods/web-app-0/portforward?ports=abc",
            method="GET",
            headers={
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": base64.b64encode(b"bad-pf-key-12345").decode("ascii"),
                "Sec-WebSocket-Version": "13",
            },
            ca_cert_path=srv.ca_cert_path,
        )
        assert code_bad_pf == 400, f"Expected 400 pre-upgrade for invalid portforward ports=abc, got {code_bad_pf}"
        assert len(srv.get_requests(path_contains="/exec")) >= 1
        assert len(srv.get_requests(path_contains="/portforward")) >= 1

        # HNC SubnamespaceAnchor delete (namespaced & cluster-scoped path compatibility)
        srv.clear_requests()
        code, _, _ = _http_req(
            f"{srv.url}/apis/hnc.x-k8s.io/v1alpha2/namespaces/team-parent/subnamespaceanchors/team-child",
            method="DELETE",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        # Re-seed & test cluster-scoped HNC delete compatibility
        srv.put_resource("hnc.x-k8s.io", "v1alpha2", "subnamespaceanchors", {"metadata": {"name": "team-child"}}, namespace="team-parent")
        code, _, _ = _http_req(
            f"{srv.url}/apis/hnc.x-k8s.io/v1alpha2/subnamespaceanchors/team-child",
            method="DELETE",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        code, _, _ = _http_req(f"{srv.url}/api/v1/namespaces/team-child", method="DELETE", ca_cert_path=srv.ca_cert_path)
        assert code == 200
        del_paths = [r.path for r in srv.get_requests(method="DELETE")]
        assert del_paths[0].endswith("/subnamespaceanchors/team-child") and del_paths[-1].endswith("/namespaces/team-child")

        # SA token toggle
        srv.set_sa_token_present("default", "default", False)
        secrets_after = srv.list_resources("", "v1", "secrets", namespace="default")
        assert not any(
            (s.get("metadata") or {}).get("annotations", {}).get("kubernetes.io/service-account.name") == "default"
            for s in secrets_after
        )
        srv.set_sa_token_present("default", "default", True)
        secrets_restored = srv.list_resources("", "v1", "secrets", namespace="default")
        assert any(
            (s.get("metadata") or {}).get("annotations", {}).get("kubernetes.io/service-account.name") == "default"
            for s in secrets_restored
        )

        # Dynamic CRD served=True vs served=False
        unserved_crd = {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "ghosts.example.kube-horizon.io"},
            "spec": {
                "group": "example.kube-horizon.io",
                "scope": "Namespaced",
                "names": {"kind": "Ghost", "listKind": "GhostList", "plural": "ghosts", "singular": "ghost"},
                "versions": [{"name": "v1alpha1", "served": False, "storage": True}],
            },
        }
        srv.register_crd(unserved_crd, served=False)
        code404, _, _ = _http_req(f"{srv.url}/apis/example.kube-horizon.io/v1alpha1/ghosts", ca_cert_path=srv.ca_cert_path)
        assert code404 == 404
        assert srv.get_resource("apiextensions.k8s.io", "v1", "customresourcedefinitions", "ghosts.example.kube-horizon.io") is not None

        # Watch NDJSON: ?watch=true, ADDED/MODIFIED/DELETED/BOOKMARK, all 3 key formats, 410/401/404/500
        watch_events: list[dict[str, Any]] = []
        watch_ready = threading.Event()

        def _watch_worker() -> None:
            ctx = ssl.create_default_context(cafile=str(srv.ca_cert_path))
            conn = http.client.HTTPSConnection("127.0.0.1", srv.port, context=ctx, timeout=5.0)
            conn.request("GET", "/api/v1/namespaces/default/configmaps?watch=true&labelSelector=watch=yes")
            resp = conn.getresponse()
            assert resp.status == 200
            watch_ready.set()
            while True:
                line = resp.readline()
                if not line:
                    break
                txt = line.decode("utf-8").strip()
                if txt:
                    watch_events.append(json.loads(txt))
            conn.close()

        t_w = threading.Thread(target=_watch_worker, daemon=True)
        t_w.start()
        assert watch_ready.wait(timeout=3.0)
        time.sleep(0.05)
        srv.emit_watch_event(
            ("", "v1", "configmaps"),
            "ADDED",
            {"metadata": {"name": "w1", "namespace": "default", "labels": {"watch": "yes"}}},
        )
        srv.emit_watch_event(
            "configmaps",
            "MODIFIED",
            {"metadata": {"name": "w1", "namespace": "default", "labels": {"watch": "yes"}}},
        )
        srv.emit_watch_event(
            "v1/configmaps",
            "DELETED",
            {"metadata": {"name": "w1", "namespace": "default", "labels": {"watch": "yes"}}},
        )
        srv.emit_watch_event("configmaps", "BOOKMARK", {"metadata": {"resourceVersion": "9999"}})
        time.sleep(0.1)
        srv.close_watches("configmaps")
        t_w.join(timeout=3.0)
        types_seen = [e["type"] for e in watch_events]
        assert types_seen == ["ADDED", "MODIFIED", "DELETED", "BOOKMARK"], f"Unexpected watch events: {types_seen}"

        # Watch errors: 410 in-stream, 410 direct HTTP, 401, 404, 500
        srv.set_watch_error("pods", 410, once=True)
        code, _, raw = _http_req(f"{srv.url}/api/v1/pods?watch=1&resourceVersion=1", ca_cert_path=srv.ca_cert_path)
        assert code == 200 and json.loads(raw.decode().strip())["object"]["code"] == 410
        srv.set_watch_error("pods", 410, once=True, as_http_status=True)
        code, _, _ = _http_req(f"{srv.url}/api/v1/pods?watch=true", ca_cert_path=srv.ca_cert_path)
        assert code == 410
        for err_code in (401, 404, 500):
            srv.set_watch_error("pods", err_code, once=True)
            c, _, _ = _http_req(f"{srv.url}/api/v1/pods?watch=true", ca_cert_path=srv.ca_cert_path)
            assert c == err_code, f"Expected watch error {err_code}, got {c}"

        # Mock Prometheus Service Proxy: GET query, POST urlencoded, POST multipart/form-data + all 6 modes
        prom_base = f"{srv.url}/api/v1/namespaces/lens-metrics/services/prometheus:80/proxy/api/v1"
        code, _, raw = _http_req(
            f"{prom_base}/query_range?query=sum(kube_pod_container_resource_limits%7Bresource%3D%22cpu%22%7D)&start=1766656800&end=1766657400&step=60",
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and json.loads(raw)["data"]["resultType"] == "matrix"

        # POST urlencoded
        code, _, raw = _http_req(
            f"{prom_base}/query",
            method="POST",
            body=urllib.parse.urlencode({"query": 'kubelet_volume_stats_used_bytes{persistentvolumeclaim="data-pvc"}'}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        vec = json.loads(raw)["data"]["result"]
        assert vec and vec[0]["metric"]["persistentvolumeclaim"] == "data-pvc"

        # POST multipart/form-data (exact OpenLens FormData format)
        boundary = "----KubeHorizonTestBoundary"
        mp_body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="query"\r\n\r\n'
            'sum(kube_pod_container_resource_limits{resource="cpu"})\r\n'
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="start"\r\n\r\n1766656800\r\n'
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="end"\r\n\r\n1766657400\r\n'
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="step"\r\n\r\n60\r\n'
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        srv.set_prometheus_mode("over_limit")
        code, _, raw = _http_req(
            f"{prom_base}/query_range",
            method="POST",
            body=mp_body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        over_val = float(json.loads(raw)["data"]["result"][0]["values"][0][1])
        assert over_val > 8.0, f"Expected over_limit CPU > 8.0, got {over_val}"

        for mode, exp_code in (("http_400", 400), ("http_403", 403), ("http_500", 500)):
            srv.set_prometheus_mode(mode)
            c, _, _ = _http_req(f"{prom_base}/query?query=up", ca_cert_path=srv.ca_cert_path)
            assert c == exp_code, f"Prometheus mode {mode} returned {c}, expected {exp_code}"

        srv.set_prometheus_mode("flaky_500", fail_count=2)
        c1, _, _ = _http_req(f"{prom_base}/query?query=up", ca_cert_path=srv.ca_cert_path)
        c2, _, _ = _http_req(f"{prom_base}/query?query=up", ca_cert_path=srv.ca_cert_path)
        c3, _, _ = _http_req(f"{prom_base}/query?query=up", ca_cert_path=srv.ca_cert_path)
        assert (c1, c2, c3) == (500, 500, 200), f"flaky_500 sequence was {(c1, c2, c3)}"

        # OpenAPI v3 & v2 discovery endpoints (for real helm & kubectl --validate=strict)
        code, _, raw = _http_req(f"{srv.url}/openapi/v3", ca_cert_path=srv.ca_cert_path)
        assert code == 200, f"/openapi/v3 returned {code}"
        oa3_idx = json.loads(raw)
        assert oa3_idx["paths"]["api/v1"]["serverRelativeURL"] == "/openapi/v3/api/v1"
        assert oa3_idx["paths"]["apis/apps/v1"]["serverRelativeURL"] == "/openapi/v3/apis/apps/v1"

        code, _, raw = _http_req(f"{srv.url}/openapi/v3/api/v1", ca_cert_path=srv.ca_cert_path)
        assert code == 200, f"/openapi/v3/api/v1 returned {code}"
        oa3_core = json.loads(raw)
        assert oa3_core["openapi"] == "3.0.0"
        assert "io.k8s.api.core.v1.Secret" in oa3_core["components"]["schemas"]
        secret_schema = oa3_core["components"]["schemas"]["io.k8s.api.core.v1.Secret"]
        assert secret_schema["x-kubernetes-preserve-unknown-fields"] is True
        assert secret_schema["x-kubernetes-group-version-kind"] == [{"group": "", "version": "v1", "kind": "Secret"}]

        code, _, raw = _http_req(f"{srv.url}/openapi/v3/apis/apps/v1", ca_cert_path=srv.ca_cert_path)
        assert code == 200, f"/openapi/v3/apis/apps/v1 returned {code}"
        oa3_apps = json.loads(raw)
        assert "io.k8s.api.apps.v1.Deployment" in oa3_apps["components"]["schemas"]

        code, _, _ = _http_req(f"{srv.url}/openapi/v3/apis/nonexistent.io/v1", ca_cert_path=srv.ca_cert_path)
        assert code == 404, f"Unknown OpenAPI v3 group expected 404, got {code}"

        code, hdrs, raw = _http_req(
            f"{srv.url}/openapi/v2",
            headers={"Accept": "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200 and raw == b"\x0a\x032.0", f"/openapi/v2 protobuf returned {code}, {raw!r}"
        ctype_v2 = {k.lower(): v for k, v in hdrs.items()}.get("content-type", "")
        assert ctype_v2.startswith("application/octet-stream"), f"Unexpected /openapi/v2 Content-Type: {ctype_v2!r}"

        code, _, raw = _http_req(
            f"{srv.url}/openapi/v2",
            headers={"Accept": "application/json"},
            ca_cert_path=srv.ca_cert_path,
        )
        assert code == 200
        oa2_json = json.loads(raw)
        assert oa2_json["swagger"] == "2.0" and oa2_json["info"]["version"] == srv.git_version

        # Malformed application/vnd.kubernetes.protobuf POST payloads must return 400 cleanly
        def _pb_enc_varint(val: int) -> bytes:
            out = bytearray()
            while True:
                b = val & 0x7F
                val >>= 7
                if val:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        def _pb_enc_ld(fnum: int, payload: bytes) -> bytes:
            return _pb_enc_varint((fnum << 3) | 2) + _pb_enc_varint(len(payload)) + payload

        def _pb_enc_vfield(fnum: int, val: int) -> bytes:
            return _pb_enc_varint((fnum << 3) | 0) + _pb_enc_varint(val)

        def _pb_enc_kv(k: str, v: bytes) -> bytes:
            return _pb_enc_ld(1, k.encode("utf-8")) + _pb_enc_ld(2, v)

        def _pb_wrap_unknown(api_ver: str, kind: str, inner: bytes, content_type: str = "") -> bytes:
            tm = _pb_enc_ld(1, api_ver.encode("utf-8")) + _pb_enc_ld(2, kind.encode("utf-8"))
            unk = _pb_enc_ld(1, tm) + _pb_enc_ld(2, inner)
            if content_type:
                unk += _pb_enc_ld(4, content_type.encode("utf-8"))
            return b"k8s\x00" + unk

        bad_proto_payloads = [
            b"",
            b"not-k8s-magic",
            b"k8s\x00\xff",
            b"k8s\x00\x0a\x20abc",
            b"k8s\x00\x0b",
            b"k8s\x00\x00\x00",
            b"k8s\x00" + (b"\x80" * 10) + b"\x01",
            _pb_wrap_unknown("v1", "Pod", b""),
        ]
        for bad_pb in bad_proto_payloads:
            code, _, err_raw = _http_req(
                f"{srv.url}/api/v1/namespaces/default/secrets",
                method="POST",
                body=bad_pb,
                headers={"Content-Type": "application/vnd.kubernetes.protobuf"},
                ca_cert_path=srv.ca_cert_path,
            )
            assert code == 400, f"Malformed protobuf {bad_pb!r} returned {code}, expected 400"
            assert "Invalid protobuf" in json.loads(err_raw).get("message", "")

        # Full-field synthetic protobuf decode tests: Secret (with stringData write-only merge),
        # ConfigMap, Namespace, and runtime.Unknown application/json passthrough
        owner_pb = (
            _pb_enc_ld(1, b"Deployment")
            + _pb_enc_ld(2, b"web-deploy")
            + _pb_enc_ld(3, b"uid-owner-1")
            + _pb_enc_ld(5, b"apps/v1")
            + _pb_enc_vfield(6, 1)
            + _pb_enc_vfield(7, 0)
        )
        time_pb = _pb_enc_vfield(1, 1735117200) + _pb_enc_vfield(2, 0)
        meta_pb = (
            _pb_enc_ld(1, b"synth-secret")
            + _pb_enc_ld(2, b"synth-")
            + _pb_enc_ld(3, b"default")
            + _pb_enc_ld(5, b"uid-sec-1")
            + _pb_enc_ld(6, b"42")
            + _pb_enc_vfield(7, 3)
            + _pb_enc_ld(8, time_pb)
            + _pb_enc_vfield(10, 30)
            + _pb_enc_ld(11, _pb_enc_kv("owner", b"helm"))
            + _pb_enc_ld(12, _pb_enc_kv("note", b"annotated"))
            + _pb_enc_ld(13, owner_pb)
            + _pb_enc_ld(14, b"example.io/finalizer")
        )
        secret_pb = _pb_wrap_unknown(
            "v1",
            "Secret",
            _pb_enc_ld(1, meta_pb)
            + _pb_enc_ld(2, _pb_enc_kv("bin", b"\x00\x01\x02"))
            + _pb_enc_ld(2, _pb_enc_kv("override", b"old-bytes"))
            + _pb_enc_ld(3, b"helm.sh/release.v1")
            + _pb_enc_ld(4, _pb_enc_kv("plain", b"hello-utf8"))
            + _pb_enc_ld(4, _pb_enc_kv("override", b"new-string-val"))
            + _pb_enc_vfield(5, 1),
        )
        dec_secret = decode_k8s_protobuf(secret_pb, expected_kind="Secret")
        assert dec_secret["kind"] == "Secret" and dec_secret["type"] == "helm.sh/release.v1"
        assert dec_secret["immutable"] is True
        assert "stringData" not in dec_secret, "Write-only stringData must be merged into data and omitted"
        assert dec_secret["data"]["bin"] == base64.b64encode(b"\x00\x01\x02").decode("ascii")
        assert dec_secret["data"]["plain"] == base64.b64encode(b"hello-utf8").decode("ascii")
        assert dec_secret["data"]["override"] == base64.b64encode(b"new-string-val").decode("ascii")
        assert dec_secret["metadata"]["name"] == "synth-secret"
        assert dec_secret["metadata"]["generation"] == 3
        assert dec_secret["metadata"]["creationTimestamp"] == "2024-12-25T09:00:00Z"
        assert dec_secret["metadata"]["deletionGracePeriodSeconds"] == 30
        assert dec_secret["metadata"]["labels"] == {"owner": "helm"}
        assert dec_secret["metadata"]["annotations"] == {"note": "annotated"}
        assert dec_secret["metadata"]["finalizers"] == ["example.io/finalizer"]
        assert dec_secret["metadata"]["ownerReferences"] == [
            {
                "kind": "Deployment",
                "name": "web-deploy",
                "uid": "uid-owner-1",
                "apiVersion": "apps/v1",
                "controller": True,
                "blockOwnerDeletion": False,
            }
        ]

        cm_pb = _pb_wrap_unknown(
            "v1",
            "ConfigMap",
            _pb_enc_ld(1, _pb_enc_ld(1, b"synth-cm") + _pb_enc_ld(3, b"default"))
            + _pb_enc_ld(2, _pb_enc_kv("cfg", b"v1"))
            + _pb_enc_ld(3, _pb_enc_kv("blob", b"\xff\x00"))
            + _pb_enc_vfield(4, 1),
        )
        dec_cm = decode_k8s_protobuf(cm_pb, expected_kind="ConfigMap")
        assert dec_cm["kind"] == "ConfigMap" and dec_cm["metadata"]["name"] == "synth-cm"
        assert dec_cm["data"] == {"cfg": "v1"}
        assert dec_cm["binaryData"] == {"blob": base64.b64encode(b"\xff\x00").decode("ascii")}
        assert dec_cm["immutable"] is True

        ns_pb = _pb_wrap_unknown(
            "v1",
            "Namespace",
            _pb_enc_ld(1, _pb_enc_ld(1, b"synth-ns")),
        )
        dec_ns = decode_k8s_protobuf(ns_pb, expected_kind="Namespace")
        assert dec_ns["kind"] == "Namespace" and dec_ns["metadata"]["name"] == "synth-ns"
        assert dec_ns["status"] == {"phase": "Active"}

        json_unk_pb = _pb_wrap_unknown(
            "v1",
            "ConfigMap",
            json.dumps({"metadata": {"name": "json-wrapped"}, "data": {"k": "v"}}).encode("utf-8"),
            content_type="application/json",
        )
        dec_json_unk = decode_k8s_protobuf(json_unk_pb, expected_kind="ConfigMap")
        assert dec_json_unk["kind"] == "ConfigMap" and dec_json_unk["metadata"]["name"] == "json-wrapped"
        assert dec_json_unk["data"] == {"k": "v"}

    # 2c. All 5 Prometheus provider service discovery checks
    provider_checks = {
        "lens": "/api/v1/namespaces/lens-metrics/services/prometheus",
        "helm": "/api/v1/services?labelSelector=app=prometheus,component=server,heritage=Helm",
        "helm14": "/api/v1/services?labelSelector=app=prometheus,component=server,heritage=Helm",
        "operator": "/api/v1/services?labelSelector=operated-prometheus=true",
        "stacklight": "/api/v1/services?labelSelector=prometheus-server",
    }
    assert set(provider_checks.keys()) == set(PROMETHEUS_PROVIDER_SERVICES.keys())
    for prov, check_path in provider_checks.items():
        with MockK8sServer(use_tls=False, prometheus_provider=prov) as psrv:
            psrv.seed_default_cluster()
            code, _, raw = _http_req(f"{psrv.url}{check_path}")
            assert code == 200, f"Provider {prov} lookup failed ({code})"
            parsed = json.loads(raw)
            if "items" in parsed:
                assert len(parsed["items"]) == 1, f"Provider {prov} expected 1 service, got {len(parsed['items'])}"
            else:
                assert parsed["metadata"]["name"] == "prometheus"

    # 2d. High-load >= 5,000 objects + managedFields & last-applied-configuration
    with MockK8sServer(use_tls=False) as hi_srv:
        total = hi_srv.seed_high_load(total_objects=5200, include_managed_fields=True)
        assert total == 5200 and hi_srv.total_object_count() == 5200
        pods = hi_srv.list_resources("", "v1", "pods")
        assert len(pods) >= 2000
        sample_pod = pods[0]
        assert "managedFields" in sample_pod["metadata"] and len(sample_pod["metadata"]["managedFields"]) >= 2
        assert "kubectl.kubernetes.io/last-applied-configuration" in sample_pod["metadata"]["annotations"]


# ---------------------------------------------------------------------------
# 3. Fixtures, Stores, Helm Repo & Extension Archive Verification
# ---------------------------------------------------------------------------


def _check_fixtures_and_helm() -> None:
    assert len(BUILTIN_TEMPLATE_NAMES) == 21
    assert "DeamonSet.yaml" in BUILTIN_TEMPLATE_NAMES and "Deployment.yaml" in BUILTIN_TEMPLATE_NAMES

    # Verify dump_yaml handles tricky scalar types, multiline blocks, special tokens & tuples
    y = dump_yaml({"version": "1.0.0", "flag": True, "empty": "", "multi": "line1\nline2", "items": [{"a": 1, "b": "true"}]})
    assert 'version: "1.0.0"' in y and "flag: true" in y and 'b: "true"' in y and "multi: |-" in y

    yaml_edge_cases: list[Any] = [
        {"text": "line1\nline2\n"},
        {"text": "line1\nline2\n\n"},
        {"text": "  indented first\nnot indented second"},
        {"text": "\n"},
        {"dash3": "---", "dot3": "...", "dot_inf": ".inf", "pinf": "+.inf", "ninf": "-.inf", "dot_nan": ".nan"},
        {"key\nwith\nnewline": "val"},
        "top\nmultiline",
        {"tup": (1, "two", ("nested",)), "nested_list": [{"text": "  ind\nnext", "other": 2}]},
    ]
    assert "|2-" in dump_yaml({"text": "  indented first\nnot indented second"})
    assert '".inf"' in dump_yaml({"x": ".inf"}) and '"..."' in dump_yaml({"x": "..."})
    if shutil.which("ruby"):
        for case_obj in yaml_edge_cases:
            emitted = dump_yaml(case_obj)
            rb = subprocess.run(
                ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(STDIN.read))"],
                input=emitted,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(rb.stdout)
            expected = json.loads(json.dumps(case_obj))
            assert parsed == expected, f"dump_yaml round-trip mismatch: expected={expected!r}, parsed={parsed!r}, yaml={emitted!r}"

    with IsolatedTestEnv() as env:
        assert env.config_dir.is_dir() and env.local_storage_dir.is_dir() and env.templates_dir.is_dir()
        app_e = env.app_env({"EXTRA_VAR": "1"})
        assert app_e["KUBE_HORIZON_CONFIG_DIR"] == str(env.config_dir)
        assert app_e["HELM_REPOSITORY_CONFIG"].startswith(str(env.helm_dir))
        assert app_e["EXTRA_VAR"] == "1"

        # Multi-context kubeconfig + deterministic cluster_id_for
        kc = env.write_kubeconfig(
            "multi.yaml",
            contexts=[
                {"name": "ctx-a", "server": "https://127.0.0.1:6443", "ca_cert_path": "./ca.crt", "token": "tok-a"},
                {"name": "ctx-b", "server": "https://127.0.0.1:6444", "insecure_skip_tls_verify": True, "username": "u", "password": "p"},
            ],
        )
        assert (stat.S_IMODE(kc.stat().st_mode) & 0o777) == 0o600
        cid = cluster_id_for(kc, "ctx-a")
        assert len(cid) == 32 and cid == hashlib.md5(f"{os.path.realpath(kc)}:ctx-a".encode()).hexdigest()

        # Exec plugin kubeconfig: ACTUALLY execute generated helper script (including quote-containing token)!
        exec_kc = env.write_exec_plugin_kubeconfig(
            "exec.yaml",
            server_url="https://127.0.0.1:6443",
            ca_b64="Y2E=",
            token="live-exec'token",
            relative_command=True,
        )
        helper = exec_kc.parent / "exec_exec_helper.sh"
        assert helper.exists() and os.access(helper, os.X_OK)
        res = subprocess.run([str(helper)], capture_output=True, text=True, check=True)
        cred = json.loads(res.stdout)
        assert cred["kind"] == "ExecCredential" and cred["status"]["token"] == "live-exec'token"

        fail_exec_kc = env.write_exec_plugin_kubeconfig(
            "exec_fail.yaml",
            server_url="https://127.0.0.1:6443",
            ca_b64="Y2E=",
            exit_code=7,
        )
        fail_res = subprocess.run([str(fail_exec_kc.parent / "exec_fail_exec_helper.sh")], capture_output=True, text=True)
        assert fail_res.returncode == 7

        # Edge kubeconfig fixtures
        inv = env.write_invalid_yaml("bad.yaml")
        assert "unclosed" in inv.read_text(encoding="utf-8")
        bin_f = env.write_binary_file("binary.dat")
        try:
            bin_f.read_bytes().decode("utf-8")
            raise AssertionError("Expected binary fixture to fail UTF-8 decode")
        except UnicodeDecodeError:
            pass
        big_size = 2 * 1024 * 1024 + 512
        big_f = env.write_oversized_file("huge.yaml", big_size)
        assert big_f.stat().st_size == big_size
        ign_f = env.write_ignored_file("config.lock")
        assert "ignored-ctx" in ign_f.read_text(encoding="utf-8")

        # Tier 1 & Tier 2 JSON stores + corrupt JSON
        env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": "lens-light"}})
        assert env.read_tier1_store("lens-user-store.json")["preferences"]["colorTheme"] == "lens-light"
        assert env.read_tier1_store("does-not-exist.json") is None
        env.seed_tier2_store(cid, {"sidebar": {"width": 240, "expanded": {"workloads": True}}})
        assert env.read_tier2_store(cid)["sidebar"]["width"] == 240
        corrupt = env.seed_corrupt_store("lens-hotbar-store.json", "{truncated")
        assert corrupt.read_text(encoding="utf-8") == "{truncated"

        # User template
        tpl = env.write_user_template("team-a/custom-cm.yaml", "apiVersion: v1\nkind: ConfigMap\n")
        assert tpl.exists()

        # Extension .tgz (compatible, incompatible, corrupt)
        ext_ok = build_extension_tgz(env.extensions_dir / "ok-ext.tgz", "demo-ext", "1.0.0", compatible=True)
        with tarfile.open(ext_ok, "r:gz") as tf:
            pkg = json.loads(tf.extractfile("package/package.json").read().decode())  # type: ignore[union-attr]
            man = json.loads(tf.extractfile("package/kube-horizon-extension.json").read().decode())  # type: ignore[union-attr]
            assert pkg["engines"]["lens"] == "^6.5.0" and "weblinks" in man["hooks"]

        ext_bad = build_extension_tgz(env.extensions_dir / "bad-ext.tgz", "future-ext", "9.0.0", compatible=False)
        with tarfile.open(ext_bad, "r:gz") as tf:
            pkg2 = json.loads(tf.extractfile("package/package.json").read().decode())  # type: ignore[union-attr]
            assert pkg2["engines"]["lens"] == "^99.0.0"

        ext_corrupt = build_extension_tgz(env.extensions_dir / "corrupt.tgz", "broken", "0.1.0", corrupt=True)
        try:
            with tarfile.open(ext_corrupt, "r:gz"):
                pass
            raise AssertionError("Expected corrupt .tgz to raise tarfile.ReadError")
        except tarfile.ReadError:
            pass

        # MockHelmRepoServer: HTTP + TLS with Basic Auth + SHA-256 + real helm CLI check
        with MockHelmRepoServer(use_tls=False) as http_repo:
            code, _, idx_raw = _http_req(f"{http_repo.url}/index.yaml")
            assert code == 200
            idx_txt = idx_raw.decode("utf-8")
            assert "sample-app" in idx_txt and "1.1.0" in idx_txt and "0.9.0-deprecated" in idx_txt

        with MockHelmRepoServer(use_tls=True, username="helmuser", password="helmpass") as tls_repo:
            assert tls_repo.ca_cert_path is not None and tls_repo.ca_cert_path.exists()
            code401, _, _ = _http_req(f"{tls_repo.url}/index.yaml", ca_cert_path=tls_repo.ca_cert_path)
            assert code401 == 401
            bad_auth = "Basic " + base64.b64encode(b"helmuser:wrong").decode("ascii")
            code401_b, _, _ = _http_req(
                f"{tls_repo.url}/index.yaml",
                headers={"Authorization": bad_auth},
                ca_cert_path=tls_repo.ca_cert_path,
            )
            assert code401_b == 401

            good_auth = "Basic " + base64.b64encode(b"helmuser:helmpass").decode("ascii")
            code200, _, idx_raw = _http_req(
                f"{tls_repo.url}/index.yaml",
                headers={"Authorization": good_auth},
                ca_cert_path=tls_repo.ca_cert_path,
            )
            assert code200 == 200
            idx_text = idx_raw.decode("utf-8")
            code_tgz, _, tgz_bytes = _http_req(
                f"{tls_repo.url}/charts/sample-app-1.1.0.tgz",
                headers={"Authorization": good_auth},
                ca_cert_path=tls_repo.ca_cert_path,
            )
            assert code_tgz == 200
            sha = hashlib.sha256(tgz_bytes).hexdigest()
            assert sha in idx_text, "index.yaml digest did not match downloaded .tgz SHA-256"

            tgz_file = env.root / "sample-app-1.1.0.tgz"
            tgz_file.write_bytes(tgz_bytes)
            with tarfile.open(tgz_file, "r:gz") as tf:
                names = set(tf.getnames())
                for req_member in (
                    "sample-app/Chart.yaml",
                    "sample-app/values.yaml",
                    "sample-app/README.md",
                    "sample-app/templates/NOTES.txt",
                ):
                    assert req_member in names, f"Missing {req_member} in chart .tgz"

            # Empirically validate real helm CLI parses our generated .tgz & executes full
            # lifecycle against TLS+Auth MockK8sServer + MockHelmRepoServer (protobuf + OpenAPI)
            helm_bin = shutil.which("helm")
            assert helm_bin is not None, "helm CLI not found on PATH for live Helm lifecycle verification"
            helm_show = subprocess.run(
                [helm_bin, "show", "chart", str(tgz_file)],
                capture_output=True,
                text=True,
                env={**os.environ, **env.helm_env()},
                check=True,
            )
            assert "name: sample-app" in helm_show.stdout and "version: 1.1.0" in helm_show.stdout

            with MockK8sServer(use_tls=True, require_auth=True) as helm_k8s:
                helm_k8s.seed_default_cluster()
                helm_kc = env.write_kubeconfig(
                    "helm-lifecycle.yaml",
                    contexts=[
                        {
                            "name": "helm-ctx",
                            "server": helm_k8s.url,
                            "ca_cert_b64": helm_k8s.ca_cert_b64,
                            "token": helm_k8s.token,
                        }
                    ],
                )
                helm_env = {**os.environ, **env.helm_env(), "KUBECONFIG": str(helm_kc)}

                def _run_helm(*cmd_args: str) -> subprocess.CompletedProcess[str]:
                    res = subprocess.run(
                        [helm_bin, *cmd_args],
                        capture_output=True,
                        text=True,
                        env=helm_env,
                        timeout=30,
                    )
                    assert res.returncode == 0, (
                        f"helm {' '.join(cmd_args)} failed (rc={res.returncode})\n"
                        f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
                    )
                    return res

                _run_helm(
                    "repo",
                    "add",
                    "e2e-self",
                    tls_repo.url,
                    "--ca-file",
                    str(tls_repo.ca_cert_path),
                    "--username",
                    "helmuser",
                    "--password",
                    "helmpass",
                )
                _run_helm("repo", "update")
                _run_helm("install", "self-rel", "e2e-self/sample-app", "--version", "1.0.0", "-n", "default")

                sec_v1 = helm_k8s.get_resource("", "v1", "secrets", "sh.helm.release.v1.self-rel.v1", namespace="default")
                assert sec_v1 is not None and sec_v1.get("type") == "helm.sh/release.v1"
                assert sec_v1["metadata"]["labels"]["status"] == "deployed"
                cm_obj = helm_k8s.get_resource("", "v1", "configmaps", "self-rel-config", namespace="default")
                svc_obj = helm_k8s.get_resource("", "v1", "services", "self-rel-sample-app", namespace="default")
                dep_obj = helm_k8s.get_resource("apps", "v1", "deployments", "self-rel-sample-app", namespace="default")
                assert cm_obj is not None and cm_obj["data"]["greeting"] == "hello-from-sample-app-1.0.0"
                assert svc_obj is not None
                assert dep_obj is not None and dep_obj["spec"]["replicas"] == 1

                pb_posts = [
                    r
                    for r in helm_k8s.get_requests(method="POST", path_contains="/secrets")
                    if r.status_code == 201 and r.body.startswith(b"k8s\x00")
                ]
                pb_puts = [
                    r
                    for r in helm_k8s.get_requests(method="PUT", path_contains="/secrets/sh.helm.release.v1.self-rel.v1")
                    if r.status_code == 200 and r.body.startswith(b"k8s\x00")
                ]
                assert pb_posts and pb_puts, "Expected recorded raw k8s\\x00 protobuf POST and PUT secret requests"

                listed = json.loads(_run_helm("list", "-n", "default", "-o", "json").stdout)
                assert len(listed) == 1
                assert listed[0]["name"] == "self-rel" and str(listed[0]["revision"]) == "1"
                assert listed[0]["status"] == "deployed"

                _run_helm(
                    "upgrade",
                    "self-rel",
                    "e2e-self/sample-app",
                    "--version",
                    "1.1.0",
                    "--set",
                    "replicaCount=3",
                    "-n",
                    "default",
                )
                cm_v2 = helm_k8s.get_resource("", "v1", "configmaps", "self-rel-config", namespace="default")
                dep_v2 = helm_k8s.get_resource("apps", "v1", "deployments", "self-rel-sample-app", namespace="default")
                sec_v1_after = helm_k8s.get_resource("", "v1", "secrets", "sh.helm.release.v1.self-rel.v1", namespace="default")
                sec_v2 = helm_k8s.get_resource("", "v1", "secrets", "sh.helm.release.v1.self-rel.v2", namespace="default")
                assert cm_v2 is not None and cm_v2["data"]["greeting"] == "hello-from-sample-app-1.1.0"
                assert dep_v2 is not None and dep_v2["spec"]["replicas"] == 3
                assert sec_v1_after is not None and sec_v1_after["metadata"]["labels"]["status"] == "superseded"
                assert sec_v2 is not None and sec_v2["metadata"]["labels"]["status"] == "deployed"

                hist = json.loads(_run_helm("history", "self-rel", "-n", "default", "-o", "json").stdout)
                assert [int(h["revision"]) for h in hist] == [1, 2]
                assert [h["status"] for h in hist] == ["superseded", "deployed"]

                _run_helm("rollback", "self-rel", "1", "-n", "default")
                cm_rb = helm_k8s.get_resource("", "v1", "configmaps", "self-rel-config", namespace="default")
                dep_rb = helm_k8s.get_resource("apps", "v1", "deployments", "self-rel-sample-app", namespace="default")
                sec_v3 = helm_k8s.get_resource("", "v1", "secrets", "sh.helm.release.v1.self-rel.v3", namespace="default")
                assert cm_rb is not None and cm_rb["data"]["greeting"] == "hello-from-sample-app-1.0.0"
                assert dep_rb is not None and dep_rb["spec"]["replicas"] == 1
                assert sec_v3 is not None and sec_v3["metadata"]["labels"]["status"] == "deployed"

                _run_helm("uninstall", "self-rel", "-n", "default")
                assert helm_k8s.get_resource("", "v1", "configmaps", "self-rel-config", namespace="default") is None
                assert helm_k8s.get_resource("", "v1", "services", "self-rel-sample-app", namespace="default") is None
                assert helm_k8s.get_resource("apps", "v1", "deployments", "self-rel-sample-app", namespace="default") is None
                for rev in (1, 2, 3):
                    assert (
                        helm_k8s.get_resource("", "v1", "secrets", f"sh.helm.release.v1.self-rel.v{rev}", namespace="default")
                        is None
                    )


# ---------------------------------------------------------------------------
# 4. KubeHorizonDriver Protocol Verification (Temp Echo Double ONLY inside self_test)
# ---------------------------------------------------------------------------


_ECHO_DOUBLE_SCRIPT = textwrap.dedent(
    r'''#!/usr/bin/env python3
import json
import os
import shlex
import sys
import time

assert os.environ.get("GPUI_KIT_DRIVER") == "stdin", "GPUI_KIT_DRIVER must be stdin"
find_calls = 0
transient_calls = 0
clicked_selectors = []

# Emit a diagnostic non-JSON line on stdout to verify driver skips non-JSON noise
print("INFO kube-horizon-echo-double booted", flush=True)

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), flush=True)
        continue
    cmd = tokens[0]
    if cmd == "windows":
        print(json.dumps({"ok": True, "windows": [{"id": 1, "title": "Kube Horizon", "width": 1280.0, "height": 800.0, "visible": True, "denied": False, "target": True}]}), flush=True)
    elif cmd == "target":
        print(json.dumps({"ok": True, "id": 1}), flush=True)
    elif cmd == "find":
        find_calls += 1
        selector = " ".join(tokens[1:])
        if "disabled-btn" in selector:
            els = [{"role": "button", "label": "Disabled", "bounds": {"x": 10.0, "y": 10.0, "width": 80.0, "height": 28.0}, "visible": True, "focused": False, "disabled": True, "path": ["root", "disabled-btn"]}]
            print(json.dumps({"ok": True, "count": 1, "elements": els}), flush=True)
        elif "transient-disabled" in selector:
            transient_calls += 1
            els = [{"role": "button", "label": "Submit", "bounds": {"x": 10.0, "y": 10.0, "width": 80.0, "height": 28.0}, "visible": True, "focused": False, "disabled": transient_calls < 2, "path": ["root", "transient-disabled"]}]
            print(json.dumps({"ok": True, "count": 1, "elements": els}), flush=True)
        elif "mixed-first-disabled" in selector:
            els = [
                {"role": "button", "label": "Action", "bounds": {"x": 10.0, "y": 10.0, "width": 80.0, "height": 28.0}, "visible": True, "focused": False, "disabled": True, "path": ["root", "a"]},
                {"role": "button", "label": "Action", "bounds": {"x": 100.0, "y": 10.0, "width": 80.0, "height": 28.0}, "visible": True, "focused": False, "disabled": False, "path": ["root", "b"]},
            ]
            print(json.dumps({"ok": True, "count": 2, "elements": els}), flush=True)
        elif "hang-find" in selector:
            time.sleep(3.0)
            print(json.dumps({"ok": True, "count": 0, "elements": []}), flush=True)
        elif "delayed" in selector and find_calls < 2:
            print(json.dumps({"ok": True, "count": 0, "elements": []}), flush=True)
        else:
            els = [{"role": "button", "label": "Browse Clusters in Catalog", "bounds": {"x": 500.0, "y": 400.0, "width": 160.0, "height": 32.0}, "visible": True, "focused": False, "disabled": False, "path": ["root", "welcome", "browse-btn"]}]
            print(json.dumps({"ok": True, "count": 1, "elements": els}), flush=True)
    elif cmd == "click":
        clicked_selectors.append(" ".join(tokens[1:]))
        print(json.dumps({"ok": True, "x": 580.0, "y": 416.0, "clicks": 1, "clicked": clicked_selectors[-1]}), flush=True)
    elif cmd == "type":
        # Mirror gpui-kit 1.1.0 quote unescaping (only \n and \t; \X -> literal X)
        raw_arg = line[line.find('"') + 1 : line.rfind('"')] if '"' in line else (tokens[-1] if len(tokens) > 1 else "")
        out = []
        it = iter(raw_arg)
        for ch in it:
            if ch == "\\":
                nxt = next(it, None)
                if nxt == "n":
                    out.append("\n")
                elif nxt == "t":
                    out.append("\t")
                elif nxt is not None:
                    out.append(nxt)
            else:
                out.append(ch)
        text = "".join(out)
        print(json.dumps({"ok": True, "characters": len(text), "echo": text}), flush=True)
    elif cmd == "key":
        print(json.dumps({"ok": True, "keys": tokens[1:]}), flush=True)
    elif cmd in ("wait", "frame"):
        print(json.dumps({"ok": True}), flush=True)
    elif cmd == "resize":
        print(json.dumps({"ok": True, "width": float(tokens[1]), "height": float(tokens[2])}), flush=True)
    elif cmd == "appearance":
        print(json.dumps({"ok": True, "appearance": tokens[1]}), flush=True)
    elif cmd == "crash-stderr":
        print("DIAGNOSTIC_STDERR_MARKER", file=sys.stderr, flush=True)
        sys.exit(42)
    elif cmd == "crash-eof-late-stderr":
        os.close(1)
        time.sleep(0.04)
        print("LATE_STDERR_MARKER", file=sys.stderr, flush=True)
        os._exit(17)
    elif cmd == "quit":
        print(json.dumps({"ok": True, "clicked": clicked_selectors}), flush=True)
        sys.exit(0)
    else:
        print(json.dumps({"ok": False, "error": f"unknown command: {cmd}"}), flush=True)
'''
)


def _check_driver_protocol() -> None:
    with tempfile.TemporaryDirectory(prefix="kh_driver_selftest_") as td:
        tmp = Path(td)
        double_path = tmp / "echo_driver.py"
        double_path.write_text(_ECHO_DOUBLE_SCRIPT, encoding="utf-8")
        os.chmod(double_path, 0o755)

        cfg = tmp / "config"
        cfg.mkdir()

        with KubeHorizonDriver(config_dir=cfg, binary_path=double_path) as drv:
            wins = drv.windows()
            assert wins["ok"] is True and wins["windows"][0]["title"] == "Kube Horizon"

            # wait_for polls find (count 0 -> 1) without failing
            found = drv.wait_for('label:"delayed"', timeout=5.0, poll_interval=0.05)
            assert found["ok"] is True and found["count"] == 1

            # click verifies visible & enabled before clicking
            clk = drv.click('label:"Browse Clusters in Catalog"', timeout=5.0)
            assert clk["ok"] is True and clk["clicks"] == 1

            # click polls through transient disabled -> enabled transitions
            t_clk = drv.click('id:transient-disabled', timeout=2.0, poll_interval=0.05)
            assert t_clk["ok"] is True and t_clk["clicks"] == 1

            # click refuses permanently disabled element cleanly without tripping driver failed state
            try:
                drv.click('id:disabled-btn', timeout=0.3, poll_interval=0.05)
                raise AssertionError("Expected RuntimeError when clicking disabled element")
            except RuntimeError as exc:
                assert "disabled" in str(exc).lower()

            # click refuses multi-match where elements[0] is disabled without sending click
            try:
                drv.click('id:mixed-first-disabled', timeout=0.3, poll_interval=0.05)
                raise AssertionError("Expected RuntimeError when clicking mixed-first-disabled")
            except RuntimeError as exc:
                assert "disabled" in str(exc).lower() or "ambiguous" in str(exc).lower()

            # type_text properly escapes quotes/backslashes/newlines/tabs AND strips \r so gpui-kit never injects 'r'
            typed = drv.type_text('hello "world" \\ path\r\nline2\tcol\rend')
            assert typed["ok"] is True and typed["echo"] == 'hello "world" \\ path\nline2\tcolend'

            # key, resize, appearance, frame
            assert drv.key("ctrl-shift-p")["ok"] is True
            assert drv.resize(1440, 900)["width"] == 1440.0
            assert drv.appearance("light")["appearance"] == "light"
            assert drv.frame(2)["ok"] is True
            q_reply = drv.quit()
            assert q_reply["ok"] is True
            assert "id:mixed-first-disabled" not in q_reply.get("clicked", [])
            assert "id:disabled-btn" not in q_reply.get("clicked", [])

        # Verify wait_for forwards remaining deadline to find() so a hung find does not block 10s
        with KubeHorizonDriver(config_dir=cfg, binary_path=double_path) as drv_hang:
            t0 = time.monotonic()
            try:
                drv_hang.wait_for('id:hang-find', timeout=0.4, poll_interval=0.05)
                raise AssertionError("Expected TimeoutError on hung find")
            except TimeoutError:
                elapsed = time.monotonic() - t0
                assert elapsed < 2.0, f"wait_for blocked too long on hung find: {elapsed:.2f}s"

        # Verify diagnostic stderr capture on abrupt exit AND stdout-EOF-before-stderr-flush race
        with KubeHorizonDriver(config_dir=cfg, binary_path=double_path) as drv2:
            try:
                drv2.send("crash-stderr", timeout=3.0)
                raise AssertionError("Expected RuntimeError on EOF crash")
            except RuntimeError as exc:
                assert "DIAGNOSTIC_STDERR_MARKER" in str(exc), f"Missing captured stderr in error: {exc}"

        with KubeHorizonDriver(config_dir=cfg, binary_path=double_path) as drv3:
            try:
                drv3.send("crash-eof-late-stderr", timeout=3.0)
                raise AssertionError("Expected RuntimeError on late-stderr EOF crash")
            except RuntimeError as exc:
                assert "LATE_STDERR_MARKER" in str(exc) and "rc=17" in str(exc), (
                    f"Missing late stderr or exit code in EOF error: {exc}"
                )


# ---------------------------------------------------------------------------
# 5. Live X11 Capture & Lens Dark/Light Palette Verification
# ---------------------------------------------------------------------------


def _make_sample_ui_image(theme: str) -> Image.Image:
    w, h = 640, 480
    if theme == "dark":
        bg = (30, 33, 36)       # #1e2124 mainBackground
        hotbar = (37, 39, 41)   # #252729 clusterMenuBackground
        sidebar = (54, 57, 62)  # #36393e sidebarBackground
        card = (38, 43, 47)     # #262b2f contentColor
        text = (255, 255, 255)  # #ffffff textColorAccent
    else:
        bg = (241, 241, 241)    # #f1f1f1 mainBackground
        hotbar = (226, 226, 226)# #e2e2e2 clusterMenuBackground
        sidebar = (232, 232, 232)# #e8e8e8 sidebarBackground
        card = (255, 255, 255)  # #ffffff contentColor
        text = (34, 34, 34)     # #222222 textColorAccent
    accent = (61, 144, 206)     # #3d90ce primary/statusBar

    img = Image.new("RGB", (w, h), bg)
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 40], fill=hotbar)
    draw.rectangle([0, 40, 75, h - 21], fill=hotbar)
    draw.rectangle([75, 40, 220, h - 21], fill=sidebar)
    draw.rectangle([235, 60, w - 20, h - 40], fill=card)
    draw.rectangle([0, h - 21, w, h], fill=accent)
    for row in range(6):
        y = 80 + row * 36
        draw.rectangle([250, y, 420, y + 12], fill=text)
        draw.rectangle([440, y, 520, y + 12], fill=accent)
    return img


def _check_x11_and_visuals() -> None:
    live_img = capture_x11_image(":99")
    assert live_img.mode == "RGB"
    assert live_img.size == (1280, 1024), f"Expected Xvfb :99 1280x1024, got {live_img.size}"

    # Blank solid black frame MUST fail both assert_non_blank_render and assert_theme_palette("dark")
    blank_black = Image.new("RGB", (640, 480), (0, 0, 0))
    for fn in (lambda: assert_non_blank_render(blank_black), lambda: assert_theme_palette(blank_black, "dark")):
        try:
            fn()
            raise AssertionError("Blank black frame must fail visual check")
        except AssertionError as exc:
            assert "must fail" not in str(exc)

    # Live idle Xvfb frame (solid black) should fail assert_non_blank_render when no app is open
    extrema = live_img.getextrema()
    if extrema == ((0, 0), (0, 0), (0, 0)):
        try:
            assert_non_blank_render(live_img)
            raise AssertionError("Idle solid-black Xvfb frame must fail assert_non_blank_render")
        except AssertionError as exc:
            assert "must fail" not in str(exc)

    dark_img = _make_sample_ui_image("dark")
    light_img = _make_sample_ui_image("light")
    assert_non_blank_render(dark_img)
    assert_non_blank_render(light_img)
    assert_theme_palette(dark_img, "dark")
    assert_theme_palette(light_img, "light")

    # Swapped themes MUST fail
    try:
        assert_theme_palette(dark_img, "light")
        raise AssertionError("Dark image must fail light palette check")
    except AssertionError as exc:
        assert "must fail" not in str(exc)

    try:
        assert_theme_palette(light_img, "dark")
        raise AssertionError("Light image must fail dark palette check")
    except AssertionError as exc:
        assert "must fail" not in str(exc)

    # Adversarial near-black (85% (13,13,13), dark_chrome_frac=0) and 60% pure-black frames MUST fail dark check
    near_black = Image.new("RGB", (640, 480), (13, 13, 13))
    nb_draw = ImageDraw.Draw(near_black)
    nb_draw.rectangle([10, 50, 210, 230], fill=(255, 255, 255))
    nb_draw.rectangle([20, 60, 120, 140], fill=(61, 144, 206))
    nb_draw.rectangle([120, 60, 200, 140], fill=(140, 140, 140))
    try:
        assert_theme_palette(near_black, "dark")
        raise AssertionError("85% near-black frame must fail dark palette check")
    except AssertionError as exc:
        assert "must fail" not in str(exc)

    mostly_black = Image.new("RGB", (640, 480), (0, 0, 0))
    mb_draw = ImageDraw.Draw(mostly_black)
    mb_draw.rectangle([0, 40, 192, 459], fill=(30, 33, 36))
    mb_draw.rectangle([192, 40, 256, 459], fill=(61, 144, 206))
    mb_draw.rectangle([200, 80, 248, 120], fill=(255, 255, 255))
    try:
        assert_theme_palette(mostly_black, "dark")
        raise AssertionError("60% pure-black frame must fail dark palette check")
    except AssertionError as exc:
        assert "must fail" not in str(exc)


# ---------------------------------------------------------------------------
# 6. RSS Gate & Clean Release Verification
# ---------------------------------------------------------------------------


def _check_rss_gate() -> None:
    # Live /proc read on self
    me = read_proc_memory(os.getpid())
    assert me.vm_rss_kb > 0 and me.vm_hwm_kb >= me.vm_rss_kb and me.threads >= 1 and me.pss_kb > 0

    # OLS leak slope math checks
    assert compute_leak_slope_kb_per_sec([]) == 0.0
    assert compute_leak_slope_kb_per_sec([me]) == 0.0
    flat = [ProcMemorySample(1000, 1000, 500, 500, 0, 800, 1, float(t)) for t in range(5)]
    rising = [ProcMemorySample(1000 + 100 * t, 1400, 500, 500, 0, 800, 1, float(t)) for t in range(5)]
    falling = [ProcMemorySample(2000 - 50 * t, 2000, 500, 500, 0, 800, 1, float(t)) for t in range(5)]
    assert abs(compute_leak_slope_kb_per_sec(flat)) < 1e-6
    assert abs(compute_leak_slope_kb_per_sec(rising) - 100.0) < 1e-6
    assert abs(compute_leak_slope_kb_per_sec(falling) - (-50.0)) < 1e-6

    # Real short-lived Python child subprocess sampling (pass + forced violation with smaps dump)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; print('READY', flush=True); time.sleep(10)"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None and child.stdout.readline().strip() == "READY"
        pass_rep = sample_process_memory(
            proc=child,
            binary_path_str=sys.executable,
            duration_secs=1.0,
            sample_interval=0.25,
            max_rss_kb=512000,
            max_hwm_kb=512000,
            max_leak_slope_kb_per_s=512.0,
        )
        assert pass_rep.passed is True, f"Expected child RSS gate pass, got: {pass_rep}"
        assert len(pass_rep.samples) >= 3 and pass_rep.max_rss_kb > 0

        fail_rep = sample_process_memory(
            proc=child,
            binary_path_str=sys.executable,
            duration_secs=0.4,
            sample_interval=0.2,
            max_rss_kb=1,
            max_hwm_kb=1,
            max_leak_slope_kb_per_s=512.0,
        )
        assert fail_rep.passed is False and len(fail_rep.failure_reasons) >= 2
        assert "smaps" in fail_rep.smaps_diagnostics and "Rss(kB)" in fail_rep.smaps_diagnostics
    finally:
        child.terminate()
        child.wait(timeout=3.0)
        if child.stdout:
            child.stdout.close()

    # verify_clean_release_binary negative & positive checks
    with tempfile.TemporaryDirectory(prefix="kh_rss_bincheck_") as td:
        tmp = Path(td)
        # Missing
        try:
            verify_clean_release_binary(tmp / "missing")
            raise AssertionError("Missing binary must fail")
        except AssertionError as exc:
            assert "does not exist" in str(exc)

        # Non-ELF text script
        non_elf = tmp / "script_bin"
        non_elf.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        os.chmod(non_elf, 0o755)
        try:
            verify_clean_release_binary(non_elf)
            raise AssertionError("Non-ELF binary must fail")
        except AssertionError as exc:
            assert "ELF" in str(exc)

        # Debug path
        dbg_dir = tmp / "debug"
        dbg_dir.mkdir()
        dbg_elf = dbg_dir / "kube-horizon"
        dbg_elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
        os.chmod(dbg_elf, 0o755)
        try:
            verify_clean_release_binary(dbg_elf)
            raise AssertionError("Debug path must fail")
        except AssertionError as exc:
            assert "debug" in str(exc).lower()

        # ELF containing forbidden driver markers
        for marker in (b"gpui-kit-driver", b"gpui-kit driver:", b"GPUI_KIT_DRIVER_SIZE"):
            bad_elf = tmp / f"bad_{len(marker)}"
            bad_elf.write_bytes(b"\x7fELF" + b"AAAA" + marker + b"BBBB")
            os.chmod(bad_elf, 0o755)
            try:
                verify_clean_release_binary(bad_elf)
                raise AssertionError(f"Marker {marker!r} must fail")
            except AssertionError as exc:
                assert "driver" in str(exc).lower()

            # run_release_rss_gate must also reject driver-marked binary loudly
            try:
                run_release_rss_gate(bad_elf, tmp, tmp / "kc.yaml", duration_secs=0.5)
                raise AssertionError("run_release_rss_gate must reject driver-marked binary")
            except AssertionError as exc:
                assert "driver" in str(exc).lower()

        # Clean ELF outside debug/ passes verify_clean_release_binary
        rel_dir = tmp / "release"
        rel_dir.mkdir()
        clean_elf = rel_dir / "kube-horizon"
        clean_elf.write_bytes(b"\x7fELF" + b"\x00" * 128 + b"kube-horizon-clean-release")
        os.chmod(clean_elf, 0o755)
        verify_clean_release_binary(clean_elf)


# ---------------------------------------------------------------------------
# 7. Fail-Loud Missing Binary Check
# ---------------------------------------------------------------------------


def _check_fail_loud_missing_binary(registry: dict[str, Any]) -> bool:
    """Verify resolve_*_binary fails loudly, skip-guard & filter parity, and Tier 1 missing-binary fail."""
    prev_bin = os.environ.get("KUBE_HORIZON_BIN")
    prev_rel = os.environ.get("KUBE_HORIZON_RELEASE_BIN")
    fake = "/nonexistent/kube-horizon-missing-binary"
    try:
        os.environ["KUBE_HORIZON_BIN"] = fake
        os.environ["KUBE_HORIZON_RELEASE_BIN"] = fake
        for fn, name in ((resolve_driver_binary, "resolve_driver_binary"), (resolve_release_binary, "resolve_release_binary")):
            try:
                fn()
                raise AssertionError(f"{name}() did not raise AssertionError for missing binary")
            except AssertionError as exc:
                assert "not found" in str(exc)
    finally:
        if prev_bin is None:
            os.environ.pop("KUBE_HORIZON_BIN", None)
        else:
            os.environ["KUBE_HORIZON_BIN"] = prev_bin
        if prev_rel is None:
            os.environ.pop("KUBE_HORIZON_RELEASE_BIN", None)
        else:
            os.environ["KUBE_HORIZON_RELEASE_BIN"] = prev_rel

    # Verify Tier 4 skip-guard accepts ONLY test_s18_optional_live_k3d_cluster_smoke
    # and rejects any non-S18 skip (including S17) as well as any skip in Tiers 1-3.
    class _SkipGuardProbe(unittest.TestCase):
        def test_s17_release_rss_stress_and_leak_gate(self) -> None:
            pass

        def test_s18_optional_live_k3d_cluster_smoke(self) -> None:
            pass

    s17_case = _SkipGuardProbe("test_s17_release_rss_stress_and_leak_gate")
    s18_case = _SkipGuardProbe("test_s18_optional_live_k3d_cluster_smoke")
    assert _find_unauthorized_skips(4, [(s18_case, "k3d unavailable")]) == []
    assert len(_find_unauthorized_skips(4, [(s17_case, "disallowed skip")])) == 1
    assert len(_find_unauthorized_skips(4, [(s18_case, "ok"), (s17_case, "bad")])) == 1
    for t_num in (1, 2, 3):
        assert len(_find_unauthorized_skips(t_num, [(s18_case, "wrong tier")])) == 1

    # Verify case-insensitive shared filter parity across test_id, summary, and features
    probe_entry = {
        "test_id": "tests.e2e.tier3.test_sample.TestSample.test_t3_01_demo",
        "summary": "Prometheus Auto-Detect Check",
        "features": ("F15", "F25"),
    }
    assert _matches_filter(probe_entry, None)
    assert _matches_filter(probe_entry, "T3_01")
    assert _matches_filter(probe_entry, "f15")
    assert _matches_filter(probe_entry, "F15")
    assert _matches_filter(probe_entry, "auto-detect")
    assert not _matches_filter(probe_entry, "F99")

    tier1_tests = registry["by_tier"][1]
    if not tier1_tests:
        return False

    first_test_id = tier1_tests[0]["test_id"]
    env = os.environ.copy()
    env["KUBE_HORIZON_BIN"] = fake
    env["KUBE_HORIZON_RELEASE_BIN"] = fake
    env["PYTHONPATH"] = str(REPO_ROOT) + (f":{env['PYTHONPATH']}" if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", first_test_id],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode == 0:
        raise AssertionError(
            f"ANTI-TAUTOLOGY FAILURE: Tier 1 test {first_test_id} passed/skipped with missing binary!\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return True


# ---------------------------------------------------------------------------
# Coverage Reporting, Filtering, Skip Policy & Tier Runner
# ---------------------------------------------------------------------------

_PERMITTED_TIER4_SKIP_METHOD = "test_s18_optional_live_k3d_cluster_smoke"


def _matches_filter(entry: dict[str, Any], pattern: str | None) -> bool:
    """Case-insensitive substring matcher shared by ``--list`` and ``--run-tier``."""
    if not pattern:
        return True
    pat_l = pattern.lower()
    return (
        pat_l in str(entry.get("test_id", "")).lower()
        or pat_l in str(entry.get("summary", "")).lower()
        or any(pat_l in str(f).lower() for f in entry.get("features", ()))
    )


def _iter_test_cases(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    cases: list[unittest.TestCase] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            cases.extend(_iter_test_cases(item))
        else:
            cases.append(item)
    return cases


def _case_filter_entry(case: unittest.TestCase) -> dict[str, Any]:
    method = getattr(case, case._testMethodName, None)
    return {
        "test_id": case.id(),
        "summary": str(getattr(method, "_e2e_summary", "")),
        "features": tuple(getattr(method, "_e2e_features", ())),
    }


def _find_unauthorized_skips(
    tier_num: int,
    skipped: list[tuple[unittest.TestCase, str]],
) -> list[str]:
    """Return descriptions of any skipped test violating the strict E2E skip policy.

    Tiers 1–3 forbid all skips. Tier 4 permits ONLY Scenario 18
    (``test_s18_optional_live_k3d_cluster_smoke``) to skip.
    """
    unauthorized: list[str] = []
    for test_case, reason in skipped:
        method_name = getattr(test_case, "_testMethodName", "")
        if tier_num == 4 and method_name == _PERMITTED_TIER4_SKIP_METHOD:
            continue
        unauthorized.append(f"{test_case} ({reason})")
    return unauthorized


def _find_duplicate_test_methods(registry: dict[str, Any]) -> dict[str, list[str]]:
    seen: dict[str, list[str]] = {}
    for rec in registry["tests"]:
        seen.setdefault(rec["method_name"], []).append(rec["test_id"])
    return {m: ids for m, ids in seen.items() if len(ids) > 1}


def _print_coverage_table(registry: dict[str, Any]) -> None:
    fc = registry["feature_counts"]
    dup_methods = _find_duplicate_test_methods(registry)
    print("\n=== F01–F34 E2E Coverage Matrix ===")
    print(f"{'Feat':<6} {'Tier1':>6} {'Tier2':>6} {'Tier3':>6} {'Tier4':>6} {'Total':>6}")
    print("-" * 40)
    for fid in ALL_FEATURE_IDS:
        c1, c2, c3, c4 = fc[fid][1], fc[fid][2], fc[fid][3], fc[fid][4]
        print(f"{fid:<6} {c1:>6} {c2:>6} {c3:>6} {c4:>6} {c1 + c2 + c3 + c4:>6}")
    print("-" * 40)
    t1 = len(registry["by_tier"][1])
    t2 = len(registry["by_tier"][2])
    t3 = len(registry["by_tier"][3])
    t4 = len(registry["by_tier"][4])
    print(f"{'TESTS':<6} {t1:>6} {t2:>6} {t3:>6} {t4:>6} {t1 + t2 + t3 + t4:>6}")
    print(f"Untagged test_* methods : {len(registry['untagged'])}")
    print(f"Mismatched tier tags    : {len(registry['mismatched_tiers'])}")
    print(f"Module import errors    : {len(registry['import_errors'])}")
    print(f"Duplicate method names  : {len(dup_methods)}")


def _cmd_list(tier_arg: str, pattern: str | None) -> int:
    registry = collect_test_registry()
    tiers = [1, 2, 3, 4] if tier_arg == "all" else [int(tier_arg)]

    total_shown = 0
    for t in tiers:
        entries = [e for e in registry["by_tier"][t] if _matches_filter(e, pattern)]
        print(f"=== Tier {t} ({len(entries)} test(s)) ===")
        for e in entries:
            feats = ",".join(e["features"])
            summ = f" — {e['summary']}" if e["summary"] else ""
            print(f"  [{feats}] {e['test_id']}{summ}")
        total_shown += len(entries)

    _print_coverage_table(registry)
    print(f"\nListed {total_shown} test(s) across tier={tier_arg}.")
    return 0


def _run_single_tier(
    tier_num: int,
    pattern: str | None,
    allow_empty_filtered: bool = False,
) -> tuple[str, int]:
    """Execute one tier and return ``(status, tests_run)`` where status is passed|failed|skipped_empty."""
    tier_dir = REPO_ROOT / "tests" / "e2e" / f"tier{tier_num}"
    if not tier_dir.is_dir():
        print(
            f"ERROR: Tier {tier_num} directory does not exist: {tier_dir} "
            f"(anti-tautology guard: refusing to exit 0 with 0 tests).",
            file=sys.stderr,
        )
        return "failed", 0
    test_files = sorted(tier_dir.glob("test_*.py"))
    if not test_files:
        print(
            f"ERROR: Tier {tier_num} directory contains no test_*.py modules: {tier_dir}",
            file=sys.stderr,
        )
        return "failed", 0

    loader = unittest.TestLoader()
    discovered = loader.discover(
        start_dir=str(tier_dir),
        pattern="test_*.py",
        top_level_dir=str(REPO_ROOT),
    )
    all_cases = _iter_test_cases(discovered)
    import_failures = [c for c in all_cases if type(c).__name__ == "_FailedTest"]
    if import_failures:
        print(
            f"ERROR: Tier {tier_num} encountered module import failure(s): {[c.id() for c in import_failures[:5]]}",
            file=sys.stderr,
        )
        return "failed", 0

    matched_cases = [c for c in all_cases if _matches_filter(_case_filter_entry(c), pattern)]
    test_count = len(matched_cases)
    if test_count == 0:
        if allow_empty_filtered and pattern:
            print(
                f"[E2E] Tier {tier_num}: 0 tests matched filter {pattern!r} "
                f"(skipped because --tier all -k)",
                flush=True,
            )
            return "skipped_empty", 0
        print(
            f"ERROR: Tier {tier_num} matched 0 tests (filter={pattern!r}); "
            f"refusing to return green on empty run.",
            file=sys.stderr,
        )
        return "failed", 0

    suite = unittest.TestSuite(matched_cases)
    print(f"\n=== Running Tier {tier_num} ({test_count} test(s), filter={pattern or 'none'}) ===", flush=True)
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    result = runner.run(suite)
    if result.testsRun == 0:
        print(f"ERROR: Tier {tier_num} executed 0 tests.", file=sys.stderr)
        return "failed", 0

    unauthorized_skips = _find_unauthorized_skips(tier_num, result.skipped)
    if unauthorized_skips:
        print(
            f"ERROR: Tier {tier_num} had {len(unauthorized_skips)} unauthorized skipped test(s); "
            f"only Tier 4 Scenario 18 ({_PERMITTED_TIER4_SKIP_METHOD}) is permitted to skip: "
            f"{unauthorized_skips[:5]}",
            file=sys.stderr,
        )
        return "failed", result.testsRun

    return ("passed" if result.wasSuccessful() else "failed"), result.testsRun


def _cmd_run_tier(tier_arg: int | str, pattern: str | None) -> int:
    tier_str = str(tier_arg)
    if tier_str == "all":
        tiers = [1, 2, 3, 4]
        allow_empty = bool(pattern)
    else:
        tiers = [int(tier_str)]
        allow_empty = False

    passed_tiers: list[str] = []
    failed_tiers: list[str] = []
    skipped_empty_tiers: list[str] = []
    total_executed = 0

    for t in tiers:
        status, ran = _run_single_tier(t, pattern, allow_empty_filtered=allow_empty)
        total_executed += ran
        if status == "passed":
            passed_tiers.append(str(t))
        elif status == "skipped_empty":
            skipped_empty_tiers.append(str(t))
        else:
            failed_tiers.append(str(t))

    print("\n=== Kube Horizon E2E Run Summary ===")
    print(f"  Passed tiers        : {' '.join(passed_tiers) if passed_tiers else 'none'}")
    print(f"  Failed tiers        : {' '.join(failed_tiers) if failed_tiers else 'none'}")
    if skipped_empty_tiers:
        print(f"  Skipped empty tiers : {' '.join(skipped_empty_tiers)}")
    print(f"  Total tests run     : {total_executed}")

    if total_executed == 0:
        print(
            f"ERROR: 0 tests matched across selected tier(s) (tier={tier_str}, filter={pattern!r}); "
            f"refusing to return green on empty run.",
            file=sys.stderr,
        )
        return 1
    if failed_tiers or not passed_tiers:
        return 1
    return 0


def _cmd_self_test(strict_coverage: bool) -> int:
    steps = [
        ("1. Syntax, imports & @e2e_test validation", _check_syntax_and_imports),
        ("2. MockK8sServer (43 kinds, TLS, OpenAPI v2/v3, Protobuf, Watch, Patch, RBAC, Logs, WS, Prom, 5200-obj)", _check_mock_k8s),
        ("3. IsolatedTestEnv, Kubeconfigs, Stores, MockHelmRepoServer, Live Helm Lifecycle & Extensions", _check_fixtures_and_helm),
        ("4. KubeHorizonDriver gpui-kit 1.1.0 stdin/stdout protocol", _check_driver_protocol),
        ("5. Live X11 capture (:99) & Lens Dark/Light visual assertions", _check_x11_and_visuals),
        ("6. RSS gate (/proc parser, OLS slope, smaps diagnostics, clean ELF checks)", _check_rss_gate),
    ]
    for label, fn in steps:
        t0 = time.monotonic()
        print(f"[SELF-TEST] {label} ...", flush=True)
        fn()
        print(f"[SELF-TEST] PASS ({time.monotonic() - t0:.2f}s): {label}", flush=True)

    registry = collect_test_registry()
    t0 = time.monotonic()
    print("[SELF-TEST] 7. Fail-loud missing binary, skip-guard & filter-parity check ...", flush=True)
    ran_live_tier1_neg = _check_fail_loud_missing_binary(registry)
    neg_note = "including live Tier 1 missing-binary fail verification" if ran_live_tier1_neg else "binary resolvers verified (no tier1 tests yet)"
    print(f"[SELF-TEST] PASS ({time.monotonic() - t0:.2f}s): Fail-loud check ({neg_note})", flush=True)

    _print_coverage_table(registry)

    if registry["import_errors"]:
        print("\nERROR: Test module import errors detected:", file=sys.stderr)
        for err in registry["import_errors"]:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if strict_coverage:
        deficits: list[str] = []
        fc = registry["feature_counts"]
        for fid in ALL_FEATURE_IDS:
            if fc[fid][1] < 5:
                deficits.append(f"{fid} Tier 1 has {fc[fid][1]} test(s) (need >= 5)")
            if fc[fid][2] < 5:
                deficits.append(f"{fid} Tier 2 has {fc[fid][2]} test(s) (need >= 5)")
            if fc[fid][3] < 1:
                deficits.append(f"{fid} Tier 3 has {fc[fid][3]} test(s) (need >= 1)")
            if fc[fid][4] < 1:
                deficits.append(f"{fid} Tier 4 has {fc[fid][4]} test(s) (need >= 1)")
        if len(registry["by_tier"][3]) < 24:
            deficits.append(f"Tier 3 has {len(registry['by_tier'][3])} test(s) (need >= 24)")
        if len(registry["by_tier"][4]) < 18:
            deficits.append(f"Tier 4 has {len(registry['by_tier'][4])} test(s) (need >= 18)")
        if registry["untagged"]:
            deficits.append(f"{len(registry['untagged'])} untagged test_* method(s): {registry['untagged'][:5]}")
        if registry["mismatched_tiers"]:
            deficits.append(f"{len(registry['mismatched_tiers'])} mismatched tier tag(s): {registry['mismatched_tiers'][:5]}")
        dup_methods = _find_duplicate_test_methods(registry)
        if dup_methods:
            deficits.append(f"{len(dup_methods)} duplicate test method name(s): {list(dup_methods.items())[:5]}")
        if not ran_live_tier1_neg:
            deficits.append("Live Tier 1 missing-binary negative test did not execute")

        if deficits:
            print("\nSTRICT COVERAGE CHECK FAILED:", file=sys.stderr)
            for d in deficits:
                print(f"  - {d}", file=sys.stderr)
            return 1
        print("\n[SELF-TEST] STRICT COVERAGE CHECK PASSED (all 34 features & tiers meet thresholds).")

    print("\n[SELF-TEST] ALL HARNESS CHECKS PASSED.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Kube Horizon E2E harness self-test & test registry CLI")
    parser.add_argument("--list", action="store_true", help="List discovered E2E tests and F01–F34 coverage table")
    parser.add_argument("--self-test", action="store_true", help="Run harness self-test suite (default)")
    parser.add_argument("--strict-coverage", action="store_true", help="Enforce hard F01–F34 & Tier 1–4 thresholds")
    parser.add_argument("--tier", default="all", choices=["1", "2", "3", "4", "all"], help="Tier selector for --list")
    parser.add_argument(
        "--run-tier",
        choices=["1", "2", "3", "4", "all"],
        default=None,
        help="Execute unittest suite for a single tier or all tiers",
    )
    parser.add_argument("-k", "--filter", dest="pattern", default=None, help="Filter tests by case-insensitive substring pattern")
    args = parser.parse_args(argv)

    if args.run_tier is not None:
        return _cmd_run_tier(args.run_tier, args.pattern)
    if args.list:
        return _cmd_list(args.tier, args.pattern)
    return _cmd_self_test(strict_coverage=args.strict_coverage)


if __name__ == "__main__":
    sys.exit(main())
