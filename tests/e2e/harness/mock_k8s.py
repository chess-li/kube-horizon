"""Thread-safe HTTP/HTTPS+TLS Mock Kubernetes API Server & Prometheus Service Proxy.

Implements an opaque-box test double faithful to Kubernetes API conventions and
OpenLens v6.5.0 / Kube Horizon external contracts:
  - All 43 built-in Kubernetes API resource kinds (+ NodeMetrics, HNC, dynamic CRDs)
  - 2-cert CA + SAN leaf TLS certificates generated via OpenSSL 3.x CLI
  - Discovery endpoints (/, /version for all 19 distros, /api, /api/v1, /apis,
    /apis/{group}, /apis/{group}/{version}, OpenShift /apis/project.openshift.io,
    API version fallback negotiation)
  - RBAC (SelfSubjectAccessReview, SelfSubjectRulesReview, 403 namespace listing)
  - Watch NDJSON streaming (?watch=true|1, resourceVersion, timeoutSeconds,
    allowWatchBookmarks, labelSelector, fieldSelector, ADDED/MODIFIED/DELETED/
    BOOKMARK/ERROR, 410/401/404/500 injection, instant unblock on stop())
  - Full CRUD + all 4 patch strategies (atomic RFC 6902 JSON Patch with RFC 6901
    ~1/~0 unescaping & 422 rollback, RFC 7396 Merge Patch, Strategic Merge Patch,
    Server-Side Apply)
  - Operational subresources (/scale, /eviction + PDB 429, Node cordon/uncordon,
    Pod /log with ANSI & query filters, Pod /exec & /attach & /portforward with
    pure-stdlib RFC 6455 WebSocket upgrade, HNC SubnamespaceAnchor delete, SA
    token Secret toggle, dynamic CRDs)
  - Mock Prometheus Service Proxy supporting all 5 providers (lens, helm, helm14,
    operator, stacklight), GET & POST (multipart/form-data, urlencoded, query),
    Cluster Overview & all 12 resource metric types, and error/over_limit modes
  - High-load deterministic seeding (>= 5,000 objects with realistic managedFields
    and kubectl.kubernetes.io/last-applied-configuration annotations)
"""

from __future__ import annotations

import base64
import copy
import datetime as _dt
import hashlib
import http.server
import ipaddress
import json
import os
import queue
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# OpenSSL 3.x 2-Cert CA + SAN Leaf Generator
# ---------------------------------------------------------------------------


def generate_tls_ca_and_leaf(
    cert_dir: Path,
    extra_san_hosts: list[str] | None = None,
    common_name: str = "localhost",
    ca_cn: str = "kube-horizon-test-ca",
) -> tuple[Path, Path, Path, str]:
    """Generate a proper 2-cert CA + SAN leaf chain using the openssl CLI.

    Returns ``(ca_cert_path, server_cert_path, server_key_path, ca_cert_b64)``.
    """
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)

    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_crt = cert_dir / "server.crt"

    san_entries: list[str] = ["IP:127.0.0.1", "DNS:localhost"]
    for host in extra_san_hosts or []:
        h = host.strip()
        if not h:
            continue
        try:
            ipaddress.ip_address(h)
            entry = f"IP:{h}"
        except ValueError:
            entry = f"DNS:{h}"
        if entry not in san_entries:
            san_entries.append(entry)
    san_ext = "subjectAltName=" + ",".join(san_entries)

    # 1. Self-signed Root CA
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "365",
            "-subj",
            f"/CN={ca_cn}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    # 2. Leaf CSR with IP + DNS SAN and serverAuth EKU
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            f"/CN={common_name}",
            "-addext",
            san_ext,
            "-addext",
            "basicConstraints=CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    # 3. Sign leaf cert with CA copying CSR extensions
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "365",
            "-copy_extensions",
            "copy",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    ca_b64 = base64.b64encode(ca_crt.read_bytes()).decode("ascii")
    return ca_crt, srv_crt, srv_key, ca_b64


# ---------------------------------------------------------------------------
# Data Types & Constants
# ---------------------------------------------------------------------------


@dataclass
class RecordedRequest:
    """HTTP request recorded by MockK8sServer."""

    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: bytes
    status_code: int
    timestamp: float

    def body_text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")

    def body_json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def query_params(self) -> dict[str, list[str]]:
        return urllib.parse.parse_qs(self.query, keep_blank_values=True)


@dataclass(frozen=True)
class ResourceSpec:
    """Descriptor for a Kubernetes API resource kind."""

    group: str
    version: str
    kind: str
    plural: str
    namespaced: bool
    singular: str = ""
    verbs: tuple[str, ...] = (
        "create",
        "delete",
        "deletecollection",
        "get",
        "list",
        "patch",
        "update",
        "watch",
    )
    list_kind: str = ""

    @property
    def api_version(self) -> str:
        return self.version if not self.group else f"{self.group}/{self.version}"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.group, self.version, self.plural)

    @property
    def resolved_list_kind(self) -> str:
        return self.list_kind or f"{self.kind}List"

    @property
    def resolved_singular(self) -> str:
        return self.singular or self.kind.lower()


# All 43 built-in Kubernetes API resource kinds (38 K8s sidebar kinds + 5 core/auth/metrics kinds)
BUILTIN_RESOURCE_KINDS: tuple[ResourceSpec, ...] = (
    ResourceSpec("", "v1", "Node", "nodes", False),
    ResourceSpec("", "v1", "Pod", "pods", True),
    ResourceSpec("apps", "v1", "Deployment", "deployments", True),
    ResourceSpec("apps", "v1", "DaemonSet", "daemonsets", True),
    ResourceSpec("apps", "v1", "StatefulSet", "statefulsets", True),
    ResourceSpec("apps", "v1", "ReplicaSet", "replicasets", True),
    ResourceSpec("", "v1", "ReplicationController", "replicationcontrollers", True),
    ResourceSpec("batch", "v1", "Job", "jobs", True),
    ResourceSpec("batch", "v1", "CronJob", "cronjobs", True),
    ResourceSpec("", "v1", "ConfigMap", "configmaps", True),
    ResourceSpec("", "v1", "Secret", "secrets", True),
    ResourceSpec("", "v1", "ResourceQuota", "resourcequotas", True),
    ResourceSpec("", "v1", "LimitRange", "limitranges", True),
    ResourceSpec("autoscaling", "v2", "HorizontalPodAutoscaler", "horizontalpodautoscalers", True),
    ResourceSpec("autoscaling.k8s.io", "v1", "VerticalPodAutoscaler", "verticalpodautoscalers", True),
    ResourceSpec("policy", "v1", "PodDisruptionBudget", "poddisruptionbudgets", True),
    ResourceSpec("scheduling.k8s.io", "v1", "PriorityClass", "priorityclasses", False),
    ResourceSpec("node.k8s.io", "v1", "RuntimeClass", "runtimeclasses", False),
    ResourceSpec("coordination.k8s.io", "v1", "Lease", "leases", True),
    ResourceSpec(
        "admissionregistration.k8s.io",
        "v1",
        "MutatingWebhookConfiguration",
        "mutatingwebhookconfigurations",
        False,
    ),
    ResourceSpec(
        "admissionregistration.k8s.io",
        "v1",
        "ValidatingWebhookConfiguration",
        "validatingwebhookconfigurations",
        False,
    ),
    ResourceSpec("", "v1", "Service", "services", True),
    ResourceSpec("", "v1", "Endpoints", "endpoints", True),
    ResourceSpec("networking.k8s.io", "v1", "Ingress", "ingresses", True),
    ResourceSpec("networking.k8s.io", "v1", "IngressClass", "ingressclasses", False),
    ResourceSpec("networking.k8s.io", "v1", "NetworkPolicy", "networkpolicies", True),
    ResourceSpec("", "v1", "PersistentVolumeClaim", "persistentvolumeclaims", True),
    ResourceSpec("", "v1", "PersistentVolume", "persistentvolumes", False),
    ResourceSpec("storage.k8s.io", "v1", "StorageClass", "storageclasses", False),
    ResourceSpec("", "v1", "Namespace", "namespaces", False),
    ResourceSpec("", "v1", "Event", "events", True),
    ResourceSpec("", "v1", "ServiceAccount", "serviceaccounts", True),
    ResourceSpec("rbac.authorization.k8s.io", "v1", "ClusterRole", "clusterroles", False),
    ResourceSpec("rbac.authorization.k8s.io", "v1", "Role", "roles", True),
    ResourceSpec(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRoleBinding",
        "clusterrolebindings",
        False,
    ),
    ResourceSpec("rbac.authorization.k8s.io", "v1", "RoleBinding", "rolebindings", True),
    ResourceSpec("policy", "v1beta1", "PodSecurityPolicy", "podsecuritypolicies", False),
    ResourceSpec(
        "apiextensions.k8s.io",
        "v1",
        "CustomResourceDefinition",
        "customresourcedefinitions",
        False,
    ),
    # 5 additional built-in K8s API kinds completing the exact 43 built-in KubeApi models
    ResourceSpec("", "v1", "ComponentStatus", "componentstatuses", False),
    ResourceSpec("metrics.k8s.io", "v1beta1", "PodMetrics", "pods", True),
    ResourceSpec(
        "authorization.k8s.io",
        "v1",
        "SelfSubjectRulesReview",
        "selfsubjectrulesreviews",
        False,
        verbs=("create",),
    ),
    ResourceSpec(
        "authorization.k8s.io",
        "v1",
        "SelfSubjectAccessReview",
        "selfsubjectaccessreviews",
        False,
        verbs=("create",),
    ),
    ResourceSpec("cluster.k8s.io", "v1alpha1", "Cluster", "clusters", True),
)

BONUS_NODE_METRICS_SPEC = ResourceSpec(
    "metrics.k8s.io", "v1beta1", "NodeMetrics", "nodes", False
)

# Subresources advertised in APIResourceList discovery
SUBRESOURCE_DISCOVERY: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("", "v1"): [
        {"name": "pods/log", "singularName": "", "namespaced": True, "kind": "Pod", "verbs": ["get"]},
        {"name": "pods/exec", "singularName": "", "namespaced": True, "kind": "PodExecOptions", "verbs": ["create", "get"]},
        {"name": "pods/attach", "singularName": "", "namespaced": True, "kind": "PodAttachOptions", "verbs": ["create", "get"]},
        {"name": "pods/portforward", "singularName": "", "namespaced": True, "kind": "PodPortForwardOptions", "verbs": ["create", "get"]},
        {
            "name": "pods/eviction",
            "singularName": "",
            "namespaced": True,
            "group": "policy",
            "version": "v1",
            "kind": "Eviction",
            "verbs": ["create"],
        },
        {
            "name": "services/proxy",
            "singularName": "",
            "namespaced": True,
            "kind": "ServiceProxyOptions",
            "verbs": ["create", "delete", "get", "patch", "update"],
        },
        {
            "name": "replicationcontrollers/scale",
            "singularName": "",
            "namespaced": True,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
            "verbs": ["get", "patch", "update"],
        },
    ],
    ("apps", "v1"): [
        {
            "name": "deployments/scale",
            "singularName": "",
            "namespaced": True,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
            "verbs": ["get", "patch", "update"],
        },
        {
            "name": "statefulsets/scale",
            "singularName": "",
            "namespaced": True,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
            "verbs": ["get", "patch", "update"],
        },
        {
            "name": "replicasets/scale",
            "singularName": "",
            "namespaced": True,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
            "verbs": ["get", "patch", "update"],
        },
    ],
}

PROMETHEUS_PROVIDER_SERVICES: dict[str, dict[str, Any]] = {
    "lens": {
        "namespace": "lens-metrics",
        "name": "prometheus",
        "port": 80,
        "labels": {"app": "prometheus", "component": "lens-metrics"},
    },
    "helm": {
        "namespace": "monitoring",
        "name": "prometheus-server",
        "port": 80,
        "labels": {"app": "prometheus", "component": "server", "heritage": "Helm"},
    },
    "helm14": {
        "namespace": "monitoring",
        "name": "prometheus-server",
        "port": 80,
        "labels": {"app": "prometheus", "component": "server", "heritage": "Helm"},
    },
    "operator": {
        "namespace": "monitoring",
        "name": "prometheus-operated",
        "port": 9090,
        "labels": {"operated-prometheus": "true"},
    },
    "stacklight": {
        "namespace": "stacklight",
        "name": "prometheus-server",
        "port": 9090,
        "labels": {"prometheus-server": "true", "stacklight": "true"},
    },
}

_WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ---------------------------------------------------------------------------
# Patch Engines (RFC 6902, RFC 7396, Strategic Merge Patch)
# ---------------------------------------------------------------------------


class PatchError(Exception):
    """Raised when a patch document is invalid or fails a test assertion."""

    def __init__(self, message: str, status_code: int = 422, reason: str = "Invalid") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.reason = reason


def json_equal(a: Any, b: Any) -> bool:
    """Strict JSON value equality (bool != int unlike Python's ==)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    return a == b


def decode_json_pointer(path: str) -> list[str]:
    """Decode an RFC 6901 JSON Pointer into unescaped path tokens.

    Validates RFC 6901 § 3 tilde escapes (every ``~`` must be followed by ``0`` or ``1``),
    then unescapes ``~1`` -> ``/`` FIRST and ``~0`` -> ``~`` SECOND per RFC 6901 § 4.
    """
    if path == "":
        return []
    if not path.startswith("/"):
        raise PatchError(f"Invalid JSON Pointer (must start with '/'): {path!r}")
    tokens: list[str] = []
    for tok in path[1:].split("/"):
        if re.search(r"~(?![01])", tok):
            raise PatchError(
                f"Invalid RFC 6901 escape sequence in JSON Pointer token {tok!r} (path={path!r})",
                status_code=422,
            )
        tokens.append(tok.replace("~1", "/").replace("~0", "~"))
    return tokens


def _parse_array_index(token: str, length: int, allow_append: bool = False) -> int:
    if token == "-":
        if allow_append:
            return length
        raise PatchError("Array append token '-' is not valid for this operation")
    if not re.fullmatch(r"0|[1-9][0-9]*", token):
        raise PatchError(f"Invalid array index token: {token!r}")
    idx = int(token)
    upper = length if allow_append else length - 1
    if idx < 0 or idx > upper:
        raise PatchError(f"Array index {idx} out of bounds for length {length}")
    return idx


def _resolve_parent(doc: Any, tokens: list[str]) -> tuple[Any, str]:
    cur = doc
    for tok in tokens[:-1]:
        if isinstance(cur, dict):
            if tok not in cur:
                raise PatchError(f"Parent path segment {tok!r} does not exist")
            cur = cur[tok]
        elif isinstance(cur, list):
            idx = _parse_array_index(tok, len(cur), allow_append=False)
            cur = cur[idx]
        else:
            raise PatchError(f"Cannot traverse into non-container at token {tok!r}")
    return cur, tokens[-1]


def _get_at_pointer(doc: Any, tokens: list[str]) -> Any:
    cur = doc
    for tok in tokens:
        if isinstance(cur, dict):
            if tok not in cur:
                raise PatchError(f"Path segment {tok!r} does not exist")
            cur = cur[tok]
        elif isinstance(cur, list):
            idx = _parse_array_index(tok, len(cur), allow_append=False)
            cur = cur[idx]
        else:
            raise PatchError(f"Cannot traverse non-container at {tok!r}")
    return cur


def _add_at_pointer(doc: Any, tokens: list[str], value: Any) -> Any:
    val = copy.deepcopy(value)
    if not tokens:
        return val
    parent, leaf = _resolve_parent(doc, tokens)
    if isinstance(parent, dict):
        parent[leaf] = val
    elif isinstance(parent, list):
        idx = _parse_array_index(leaf, len(parent), allow_append=True)
        parent.insert(idx, val)
    else:
        raise PatchError(f"Cannot add to non-container parent for leaf {leaf!r}")
    return doc


def _remove_at_pointer(doc: Any, tokens: list[str]) -> tuple[Any, Any]:
    if not tokens:
        raise PatchError("Cannot remove root document")
    parent, leaf = _resolve_parent(doc, tokens)
    if isinstance(parent, dict):
        if leaf not in parent:
            raise PatchError(f"Cannot remove non-existent key {leaf!r}")
        removed = parent.pop(leaf)
    elif isinstance(parent, list):
        idx = _parse_array_index(leaf, len(parent), allow_append=False)
        removed = parent.pop(idx)
    else:
        raise PatchError(f"Cannot remove from non-container parent for leaf {leaf!r}")
    return doc, removed


def apply_json_patch(doc: Any, ops: Any) -> Any:
    """Apply an RFC 6902 JSON Patch atomically to a deep copy of ``doc``.

    Supports all 6 operations: ``add``, ``remove``, ``replace``, ``move``,
    ``copy``, ``test``. Raises ``PatchError`` (HTTP 422) on any invalid op,
    invalid path/index, or failed ``test`` without mutating ``doc``.
    """
    if not isinstance(ops, list):
        raise PatchError("RFC 6902 JSON Patch body must be a JSON array")

    working = copy.deepcopy(doc)
    for i, op_obj in enumerate(ops):
        if not isinstance(op_obj, dict):
            raise PatchError(f"Patch operation #{i} must be an object")
        op = op_obj.get("op")
        path = op_obj.get("path")
        if not isinstance(op, str) or not isinstance(path, str):
            raise PatchError(f"Patch operation #{i} requires string 'op' and 'path'")
        tokens = decode_json_pointer(path)

        if op == "add":
            if "value" not in op_obj:
                raise PatchError(f"Patch op #{i} ('add') missing 'value'")
            working = _add_at_pointer(working, tokens, op_obj["value"])

        elif op == "remove":
            working, _ = _remove_at_pointer(working, tokens)

        elif op == "replace":
            if "value" not in op_obj:
                raise PatchError(f"Patch op #{i} ('replace') missing 'value'")
            if not tokens:
                working = copy.deepcopy(op_obj["value"])
            else:
                parent, leaf = _resolve_parent(working, tokens)
                if isinstance(parent, dict):
                    if leaf not in parent:
                        raise PatchError(f"Cannot replace non-existent key {leaf!r} at {path}")
                    parent[leaf] = copy.deepcopy(op_obj["value"])
                elif isinstance(parent, list):
                    idx = _parse_array_index(leaf, len(parent), allow_append=False)
                    parent[idx] = copy.deepcopy(op_obj["value"])
                else:
                    raise PatchError(f"Cannot replace in non-container at {path}")

        elif op == "move":
            from_path = op_obj.get("from")
            if not isinstance(from_path, str):
                raise PatchError(f"Patch op #{i} ('move') missing string 'from'")
            from_tokens = decode_json_pointer(from_path)
            if from_tokens == tokens:
                # RFC 6902 § 4.4: moving a location to itself (including root "") is a no-op if it exists
                _get_at_pointer(working, from_tokens)
                continue
            if len(from_tokens) < len(tokens) and tokens[: len(from_tokens)] == from_tokens:
                raise PatchError(f"Cannot move {from_path!r} into its own child {path!r}")
            working, moved_val = _remove_at_pointer(working, from_tokens)
            working = _add_at_pointer(working, tokens, moved_val)

        elif op == "copy":
            from_path = op_obj.get("from")
            if not isinstance(from_path, str):
                raise PatchError(f"Patch op #{i} ('copy') missing string 'from'")
            from_tokens = decode_json_pointer(from_path)
            copied_val = _get_at_pointer(working, from_tokens)
            working = _add_at_pointer(working, tokens, copied_val)

        elif op == "test":
            if "value" not in op_obj:
                raise PatchError(f"Patch op #{i} ('test') missing 'value'")
            actual = _get_at_pointer(working, tokens)
            if not json_equal(actual, op_obj["value"]):
                raise PatchError(
                    f"the server rejected our request due to an error in our request: "
                    f"test operation failed at path {path!r}",
                    status_code=422,
                    reason="Invalid",
                )

        else:
            raise PatchError(f"Unsupported RFC 6902 patch op: {op!r}")

    return working


def apply_merge_patch(target: Any, patch: Any) -> Any:
    """Apply an RFC 7396 JSON Merge Patch to a copy of ``target``."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    result = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            result.pop(k, None)
        else:
            result[k] = apply_merge_patch(result.get(k), v)
    return result


_STRATEGIC_LIST_KEYS: dict[str, tuple[str, ...]] = {
    "containers": ("name",),
    "initContainers": ("name",),
    "ephemeralContainers": ("name",),
    "env": ("name",),
    "volumes": ("name",),
    "volumeMounts": ("mountPath",),
    "ports": ("containerPort", "port"),
    "taints": ("key", "effect"),
    "conditions": ("type",),
}


def _extract_merge_key(item: Any, key_fields: tuple[str, ...]) -> tuple[Any, ...] | None:
    if not isinstance(item, dict):
        return None
    if key_fields == ("containerPort", "port"):
        if "containerPort" in item:
            return ("containerPort", item["containerPort"], item.get("protocol", "TCP"))
        if "port" in item:
            return ("port", item["port"], item.get("protocol", "TCP"))
        return None
    vals = tuple(item.get(f) for f in key_fields)
    if all(v is None for v in vals):
        return None
    return vals


def apply_strategic_merge_patch(target: Any, patch: Any, parent_key: str = "") -> Any:
    """Apply a Kubernetes Strategic Merge Patch to a copy of ``target``."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if patch.get("$patch") == "delete":
        return None

    result = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if k == "$patch":
            continue
        if v is None or (isinstance(v, dict) and v.get("$patch") == "delete"):
            result.pop(k, None)
            continue
        if isinstance(v, list) and k in _STRATEGIC_LIST_KEYS and (result.get(k) is None or isinstance(result.get(k), list)):
            if any(isinstance(el, dict) and el.get("$patch") == "replace" for el in v):
                result[k] = [
                    copy.deepcopy({pk: pv for pk, pv in el.items() if pk != "$patch"} if isinstance(el, dict) else el)
                    for el in v
                    if not (isinstance(el, dict) and el.get("$patch") in ("replace", "delete"))
                ]
                continue
            key_fields = _STRATEGIC_LIST_KEYS[k]
            merged_list = copy.deepcopy(result.get(k) or [])
            for patch_item in v:
                if not isinstance(patch_item, dict):
                    merged_list.append(copy.deepcopy(patch_item))
                    continue
                if patch_item.get("$patch") == "delete":
                    item_key = _extract_merge_key(patch_item, key_fields)
                    if item_key is not None:
                        for idx, existing in enumerate(merged_list):
                            if _extract_merge_key(existing, key_fields) == item_key:
                                merged_list.pop(idx)
                                break
                    else:
                        merged_list.clear()
                    continue
                item_key = _extract_merge_key(patch_item, key_fields)
                if item_key is None:
                    cleaned = {pk: pv for pk, pv in patch_item.items() if pk != "$patch"}
                    if cleaned:
                        merged_list.append(copy.deepcopy(cleaned))
                    continue
                match_idx = None
                for idx, existing in enumerate(merged_list):
                    if _extract_merge_key(existing, key_fields) == item_key:
                        match_idx = idx
                        break
                if match_idx is not None:
                    merged_list[match_idx] = apply_strategic_merge_patch(
                        merged_list[match_idx], patch_item, parent_key=k
                    )
                else:
                    cleaned = {pk: pv for pk, pv in patch_item.items() if pk != "$patch"}
                    merged_list.append(copy.deepcopy(cleaned))
            result[k] = merged_list
        elif isinstance(v, dict):
            result[k] = apply_strategic_merge_patch(result.get(k), v, parent_key=k)
        else:
            result[k] = copy.deepcopy(v)
    return result


# ---------------------------------------------------------------------------
# Selector & Timestamp Helpers
# ---------------------------------------------------------------------------


def _split_selector_clauses(expr: str) -> list[str]:
    """Split a comma-separated selector expression ignoring commas inside parentheses."""
    clauses: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in expr:
        if ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                clauses.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        clauses.append(tail)
    return clauses


def matches_label_selector(obj: dict[str, Any], selector: str | None) -> bool:
    """Evaluate a Kubernetes labelSelector expression against ``obj``."""
    if not selector:
        return True
    labels: dict[str, str] = (obj.get("metadata") or {}).get("labels") or {}
    for clause in _split_selector_clauses(selector):
        m_set = re.match(r"^([^\s]+)\s+(in|notin)\s+\(([^)]*)\)$", clause)
        if m_set:
            key, op, raw_vals = m_set.groups()
            vals = {v.strip() for v in raw_vals.split(",") if v.strip()}
            in_set = key in labels and str(labels[key]) in vals
            if op == "in" and not in_set:
                return False
            if op == "notin" and in_set:
                return False
            continue
        if "!=" in clause:
            key, val = clause.split("!=", 1)
            if str(labels.get(key.strip())) == val.strip():
                return False
        elif "==" in clause:
            key, val = clause.split("==", 1)
            if key.strip() not in labels or str(labels[key.strip()]) != val.strip():
                return False
        elif "=" in clause:
            key, val = clause.split("=", 1)
            if key.strip() not in labels or str(labels[key.strip()]) != val.strip():
                return False
        elif clause.startswith("!"):
            if clause[1:].strip() in labels:
                return False
        else:
            if clause.strip() not in labels:
                return False
    return True


def _lookup_dotted_field(obj: dict[str, Any], dotted_path: str) -> Any:
    cur: Any = obj
    for seg in dotted_path.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return None
    return cur


def matches_field_selector(obj: dict[str, Any], selector: str | None) -> bool:
    """Evaluate a Kubernetes fieldSelector expression against ``obj``."""
    if not selector:
        return True
    for clause in _split_selector_clauses(selector):
        if "!=" in clause:
            field_path, expected = clause.split("!=", 1)
            val = _lookup_dotted_field(obj, field_path.strip())
            if val is not None and str(val) == expected.strip():
                return False
        elif "==" in clause:
            field_path, expected = clause.split("==", 1)
            val = _lookup_dotted_field(obj, field_path.strip())
            if val is None or str(val) != expected.strip():
                return False
        elif "=" in clause:
            field_path, expected = clause.split("=", 1)
            val = _lookup_dotted_field(obj, field_path.strip())
            if val is None or str(val) != expected.strip():
                return False
    return True


def _parse_rfc3339_epoch(ts: str) -> float:
    """Parse RFC3339 / RFC3339Nano timestamp into POSIX epoch seconds."""
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Truncate sub-microsecond precision (nanoseconds -> microseconds) for Python 3.12 fromisoformat
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})?$", s)
    if m:
        base, frac, tz = m.groups()
        frac6 = (frac + "000000")[:6]
        s = f"{base}.{frac6}{tz or '+00:00'}"
    dt = _dt.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.timestamp()


def _format_rfc3339_nano(epoch: float) -> str:
    dt = _dt.datetime.fromtimestamp(epoch, tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}000Z"


def _parse_multipart_form_data(content_type: str, body: bytes) -> dict[str, list[str]]:
    """Pure-stdlib multipart/form-data parser (Python 3.12+ safe, zero cgi dep)."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, flags=re.IGNORECASE)
    if not m:
        return {}
    boundary = (m.group(1) or m.group(2)).encode("latin1")
    delimiter = b"--" + boundary
    params: dict[str, list[str]] = {}
    for part in body.split(delimiter)[1:]:
        if part.startswith(b"--"):
            break
        part = part.lstrip(b"\r\n")
        if b"\r\n\r\n" in part:
            header_blob, payload = part.split(b"\r\n\r\n", 1)
            if payload.endswith(b"\r\n"):
                payload = payload[:-2]
        elif b"\n\n" in part:
            header_blob, payload = part.split(b"\n\n", 1)
            if payload.endswith(b"\n"):
                payload = payload[:-1]
        else:
            continue
        header_text = header_blob.decode("utf-8", errors="replace")
        m_name = re.search(r'name="([^"]+)"', header_text)
        if m_name:
            name = m_name.group(1)
            params.setdefault(name, []).append(payload.decode("utf-8", errors="replace"))
    return params


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 6455 WebSocket Framing Helpers
# ---------------------------------------------------------------------------


def _ws_read_exact(sock: socket.socket, n: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        try:
            data = sock.recv(remaining)
        except OSError:
            return None
        if not data:
            return None
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes] | None:
    """Read a single RFC 6455 frame; returns ``(opcode, unmasked_payload)`` or None."""
    hdr = _ws_read_exact(sock, 2)
    if hdr is None:
        return None
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        ext = _ws_read_exact(sock, 2)
        if ext is None:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _ws_read_exact(sock, 8)
        if ext is None:
            return None
        length = struct.unpack("!Q", ext)[0]
    mask_key = b""
    if masked:
        mk = _ws_read_exact(sock, 4)
        if mk is None:
            return None
        mask_key = mk
    payload = _ws_read_exact(sock, length) if length > 0 else b""
    if payload is None:
        return None
    if masked and payload:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return opcode, payload


def _ws_build_frame(opcode: int, payload: bytes) -> bytes:
    """Build an unmasked server-to-client RFC 6455 frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


# ---------------------------------------------------------------------------
# Pure-Stdlib Kubernetes Protobuf Wire Decoder (Secret / ConfigMap / Namespace)
# ---------------------------------------------------------------------------

_K8S_PROTO_MAGIC = b"k8s\x00"


def _pb_to_signed64(val: int) -> int:
    return val - (1 << 64) if val >= (1 << 63) else val


def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Read an unsigned 64-bit protobuf base-128 varint starting at ``pos``."""
    result = 0
    shift = 0
    n = len(buf)
    while True:
        if pos >= n:
            raise ValueError("truncated protobuf varint")
        b = buf[pos]
        pos += 1
        if shift > 63 or (shift == 63 and b > 1):
            raise ValueError("protobuf varint overflow (>64-bit)")
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _pb_iter_fields(buf: bytes) -> Iterator[tuple[int, int, Any]]:
    """Yield ``(field_num, wire_type, value)`` tuples from a protobuf message buffer."""
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("invalid protobuf field number 0")
        if wire_type == 0:
            val, pos = _pb_read_varint(buf, pos)
            yield field_num, 0, val
        elif wire_type == 1:
            if n - pos < 8:
                raise ValueError("truncated protobuf 64-bit field")
            val = buf[pos : pos + 8]
            pos += 8
            yield field_num, 1, val
        elif wire_type == 2:
            length, pos = _pb_read_varint(buf, pos)
            if length > n - pos:
                raise ValueError("truncated protobuf length-delimited field")
            val = buf[pos : pos + length]
            pos += length
            yield field_num, 2, val
        elif wire_type == 5:
            if n - pos < 4:
                raise ValueError("truncated protobuf 32-bit field")
            val = buf[pos : pos + 4]
            pos += 4
            yield field_num, 5, val
        else:
            raise ValueError(f"unsupported protobuf wire type {wire_type}")


def _pb_decode_kv_bytes(buf: bytes) -> tuple[str, bytes]:
    """Decode a protobuf map<string, bytes|string> entry message."""
    key = ""
    value = b""
    for fnum, wt, val in _pb_iter_fields(buf):
        if fnum == 1:
            if wt != 2:
                raise ValueError(f"map entry key expected wire type 2, got {wt}")
            key = val.decode("utf-8")
        elif fnum == 2:
            if wt != 2:
                raise ValueError(f"map entry value expected wire type 2, got {wt}")
            value = val
    return key, value


def _pb_decode_time(buf: bytes) -> str | None:
    """Decode ``meta/v1.Time`` to an ISO-8601 UTC string (or None when zero/empty)."""
    if not buf:
        return None
    seconds = 0
    nanos = 0
    saw_field = False
    for fnum, wt, val in _pb_iter_fields(buf):
        if fnum == 1:
            if wt != 0:
                raise ValueError(f"Time.seconds expected wire type 0, got {wt}")
            seconds = _pb_to_signed64(val)
            saw_field = True
        elif fnum == 2:
            if wt != 0:
                raise ValueError(f"Time.nanos expected wire type 0, got {wt}")
            nanos = _pb_to_signed64(val)
            saw_field = True
    if not saw_field or (seconds == 0 and nanos == 0):
        return None
    try:
        dt = _dt.datetime.fromtimestamp(seconds, tz=_dt.timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"invalid protobuf Time seconds={seconds}: {exc}") from exc
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _pb_decode_owner_ref(buf: bytes) -> dict[str, Any]:
    """Decode ``meta/v1.OwnerReference``."""
    ref: dict[str, Any] = {}
    for fnum, wt, val in _pb_iter_fields(buf):
        if fnum == 1:
            if wt != 2:
                raise ValueError(f"OwnerReference.kind expected wire type 2, got {wt}")
            s = val.decode("utf-8")
            if s:
                ref["kind"] = s
        elif fnum == 2:
            if wt != 2:
                raise ValueError(f"OwnerReference.name expected wire type 2, got {wt}")
            s = val.decode("utf-8")
            if s:
                ref["name"] = s
        elif fnum == 3:
            if wt != 2:
                raise ValueError(f"OwnerReference.uid expected wire type 2, got {wt}")
            s = val.decode("utf-8")
            if s:
                ref["uid"] = s
        elif fnum == 5:
            if wt != 2:
                raise ValueError(f"OwnerReference.apiVersion expected wire type 2, got {wt}")
            s = val.decode("utf-8")
            if s:
                ref["apiVersion"] = s
        elif fnum == 6:
            if wt != 0:
                raise ValueError(f"OwnerReference.controller expected wire type 0, got {wt}")
            ref["controller"] = bool(val)
        elif fnum == 7:
            if wt != 0:
                raise ValueError(f"OwnerReference.blockOwnerDeletion expected wire type 0, got {wt}")
            ref["blockOwnerDeletion"] = bool(val)
    return ref


def _pb_decode_object_meta(buf: bytes) -> dict[str, Any]:
    """Decode ``meta/v1.ObjectMeta`` (fields 1–14)."""
    meta: dict[str, Any] = {}
    labels: dict[str, str] = {}
    annotations: dict[str, str] = {}
    owner_refs: list[dict[str, Any]] = []
    finalizers: list[str] = []

    str_fields = {
        1: "name",
        2: "generateName",
        3: "namespace",
        4: "selfLink",
        5: "uid",
        6: "resourceVersion",
    }

    for fnum, wt, val in _pb_iter_fields(buf):
        if fnum in str_fields:
            if wt != 2:
                raise ValueError(f"ObjectMeta.{str_fields[fnum]} expected wire type 2, got {wt}")
            s = val.decode("utf-8")
            if s:
                meta[str_fields[fnum]] = s
        elif fnum == 7:
            if wt != 0:
                raise ValueError(f"ObjectMeta.generation expected wire type 0, got {wt}")
            gen = _pb_to_signed64(val)
            if gen:
                meta["generation"] = gen
        elif fnum == 8:
            if wt != 2:
                raise ValueError(f"ObjectMeta.creationTimestamp expected wire type 2, got {wt}")
            ts = _pb_decode_time(val)
            if ts is not None:
                meta["creationTimestamp"] = ts
        elif fnum == 9:
            if wt != 2:
                raise ValueError(f"ObjectMeta.deletionTimestamp expected wire type 2, got {wt}")
            ts = _pb_decode_time(val)
            if ts is not None:
                meta["deletionTimestamp"] = ts
        elif fnum == 10:
            if wt != 0:
                raise ValueError(f"ObjectMeta.deletionGracePeriodSeconds expected wire type 0, got {wt}")
            meta["deletionGracePeriodSeconds"] = _pb_to_signed64(val)
        elif fnum == 11:
            if wt != 2:
                raise ValueError(f"ObjectMeta.labels entry expected wire type 2, got {wt}")
            k, v_bytes = _pb_decode_kv_bytes(val)
            labels[k] = v_bytes.decode("utf-8")
        elif fnum == 12:
            if wt != 2:
                raise ValueError(f"ObjectMeta.annotations entry expected wire type 2, got {wt}")
            k, v_bytes = _pb_decode_kv_bytes(val)
            annotations[k] = v_bytes.decode("utf-8")
        elif fnum == 13:
            if wt != 2:
                raise ValueError(f"ObjectMeta.ownerReferences entry expected wire type 2, got {wt}")
            owner_refs.append(_pb_decode_owner_ref(val))
        elif fnum == 14:
            if wt != 2:
                raise ValueError(f"ObjectMeta.finalizers entry expected wire type 2, got {wt}")
            finalizers.append(val.decode("utf-8"))

    if labels:
        meta["labels"] = labels
    if annotations:
        meta["annotations"] = annotations
    if owner_refs:
        meta["ownerReferences"] = owner_refs
    if finalizers:
        meta["finalizers"] = finalizers
    return meta


def decode_k8s_protobuf(raw_body: bytes, expected_kind: str = "") -> dict[str, Any]:
    """Decode a Kubernetes ``application/vnd.kubernetes.protobuf`` request body to a K8s dict.

    Supports the standard ``b"k8s\\x00"`` + ``runtime.Unknown`` envelope with
    ``application/json`` passthrough as well as native protobuf decoding for
    ``Secret``, ``ConfigMap``, and ``Namespace``.
    """
    if not isinstance(raw_body, (bytes, bytearray)) or not bytes(raw_body).startswith(_K8S_PROTO_MAGIC):
        raise ValueError("missing Kubernetes protobuf magic prefix b'k8s\\x00'")

    api_version = ""
    kind = ""
    inner_raw = b""
    content_type = ""

    for fnum, wt, val in _pb_iter_fields(bytes(raw_body[4:])):
        if fnum == 1:
            if wt != 2:
                raise ValueError(f"Unknown.typeMeta expected wire type 2, got {wt}")
            for tfnum, twt, tval in _pb_iter_fields(val):
                if tfnum == 1:
                    if twt != 2:
                        raise ValueError(f"TypeMeta.apiVersion expected wire type 2, got {twt}")
                    api_version = tval.decode("utf-8")
                elif tfnum == 2:
                    if twt != 2:
                        raise ValueError(f"TypeMeta.kind expected wire type 2, got {twt}")
                    kind = tval.decode("utf-8")
        elif fnum == 2:
            if wt != 2:
                raise ValueError(f"Unknown.raw expected wire type 2, got {wt}")
            inner_raw = val
        elif fnum == 3:
            if wt != 2:
                raise ValueError(f"Unknown.contentEncoding expected wire type 2, got {wt}")
        elif fnum == 4:
            if wt != 2:
                raise ValueError(f"Unknown.contentType expected wire type 2, got {wt}")
            content_type = val.decode("utf-8")

    ct_base = content_type.split(";", 1)[0].strip().lower()
    if ct_base == "application/json":
        obj = json.loads(inner_raw.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"protobuf JSON payload must be a JSON object, got {type(obj).__name__}")
        if api_version and not obj.get("apiVersion"):
            obj["apiVersion"] = api_version
        if (kind or expected_kind) and not obj.get("kind"):
            obj["kind"] = kind or expected_kind
        return obj

    if expected_kind and kind and kind != expected_kind:
        raise ValueError(f"protobuf kind mismatch: got {kind!r}, expected {expected_kind!r}")
    resolved_kind = kind or expected_kind

    if resolved_kind == "Secret":
        meta: dict[str, Any] = {}
        data: dict[str, str] = {}
        string_data: dict[str, str] = {}
        secret_type = ""
        immutable: bool | None = None
        for fnum, wt, val in _pb_iter_fields(inner_raw):
            if fnum == 1:
                if wt != 2:
                    raise ValueError(f"Secret.metadata expected wire type 2, got {wt}")
                meta = _pb_decode_object_meta(val)
            elif fnum == 2:
                if wt != 2:
                    raise ValueError(f"Secret.data entry expected wire type 2, got {wt}")
                k, v_bytes = _pb_decode_kv_bytes(val)
                data[k] = base64.b64encode(v_bytes).decode("ascii")
            elif fnum == 3:
                if wt != 2:
                    raise ValueError(f"Secret.type expected wire type 2, got {wt}")
                secret_type = val.decode("utf-8")
            elif fnum == 4:
                if wt != 2:
                    raise ValueError(f"Secret.stringData entry expected wire type 2, got {wt}")
                k, v_bytes = _pb_decode_kv_bytes(val)
                string_data[k] = v_bytes.decode("utf-8")
            elif fnum == 5:
                if wt != 0:
                    raise ValueError(f"Secret.immutable expected wire type 0, got {wt}")
                immutable = bool(val)
        for k, s_val in string_data.items():
            data[k] = base64.b64encode(s_val.encode("utf-8")).decode("ascii")
        out_secret: dict[str, Any] = {
            "apiVersion": api_version or "v1",
            "kind": "Secret",
            "metadata": meta,
            "type": secret_type or "Opaque",
        }
        if data:
            out_secret["data"] = data
        if immutable is not None:
            out_secret["immutable"] = immutable
        return out_secret

    if resolved_kind == "ConfigMap":
        meta = {}
        cm_data: dict[str, str] = {}
        binary_data: dict[str, str] = {}
        immutable = None
        for fnum, wt, val in _pb_iter_fields(inner_raw):
            if fnum == 1:
                if wt != 2:
                    raise ValueError(f"ConfigMap.metadata expected wire type 2, got {wt}")
                meta = _pb_decode_object_meta(val)
            elif fnum == 2:
                if wt != 2:
                    raise ValueError(f"ConfigMap.data entry expected wire type 2, got {wt}")
                k, v_bytes = _pb_decode_kv_bytes(val)
                cm_data[k] = v_bytes.decode("utf-8")
            elif fnum == 3:
                if wt != 2:
                    raise ValueError(f"ConfigMap.binaryData entry expected wire type 2, got {wt}")
                k, v_bytes = _pb_decode_kv_bytes(val)
                binary_data[k] = base64.b64encode(v_bytes).decode("ascii")
            elif fnum == 4:
                if wt != 0:
                    raise ValueError(f"ConfigMap.immutable expected wire type 0, got {wt}")
                immutable = bool(val)
        out_cm: dict[str, Any] = {
            "apiVersion": api_version or "v1",
            "kind": "ConfigMap",
            "metadata": meta,
        }
        if cm_data:
            out_cm["data"] = cm_data
        if binary_data:
            out_cm["binaryData"] = binary_data
        if immutable is not None:
            out_cm["immutable"] = immutable
        return out_cm

    if resolved_kind == "Namespace":
        meta = {}
        spec_finalizers: list[str] = []
        phase = ""
        for fnum, wt, val in _pb_iter_fields(inner_raw):
            if fnum == 1:
                if wt != 2:
                    raise ValueError(f"Namespace.metadata expected wire type 2, got {wt}")
                meta = _pb_decode_object_meta(val)
            elif fnum == 2:
                if wt != 2:
                    raise ValueError(f"Namespace.spec expected wire type 2, got {wt}")
                for sfnum, swt, sval in _pb_iter_fields(val):
                    if sfnum == 1:
                        if swt != 2:
                            raise ValueError(f"NamespaceSpec.finalizers expected wire type 2, got {swt}")
                        spec_finalizers.append(sval.decode("utf-8"))
            elif fnum == 3:
                if wt != 2:
                    raise ValueError(f"Namespace.status expected wire type 2, got {wt}")
                for stfnum, stwt, stval in _pb_iter_fields(val):
                    if stfnum == 1:
                        if stwt != 2:
                            raise ValueError(f"NamespaceStatus.phase expected wire type 2, got {stwt}")
                        phase = stval.decode("utf-8")
        out_ns: dict[str, Any] = {
            "apiVersion": api_version or "v1",
            "kind": "Namespace",
            "metadata": meta,
            "status": {"phase": phase or "Active"},
        }
        if spec_finalizers:
            out_ns["spec"] = {"finalizers": spec_finalizers}
        return out_ns

    raise ValueError(f"unsupported Kubernetes protobuf kind: {resolved_kind!r}")


# ---------------------------------------------------------------------------
# Watch Subscription & Custom ThreadingHTTPServer
# ---------------------------------------------------------------------------


@dataclass
class _WatchSubscription:
    key: tuple[str, str, str]
    namespace: str | None
    label_selector: str | None
    field_selector: str | None
    event_queue: queue.Queue[dict[str, Any] | None] = field(default_factory=queue.Queue)


class _TlsThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        mock_server: MockK8sServer,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.mock_server = mock_server
        self.ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """Wrap accepted TCP socket with TLS inside worker thread so bad handshakes never block accept()."""
        conn = request
        try:
            if self.ssl_context is not None:
                try:
                    conn = self.ssl_context.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)


# ---------------------------------------------------------------------------
# MockK8sServer
# ---------------------------------------------------------------------------


class MockK8sServer:
    """Thread-safe HTTP/HTTPS+TLS Mock Kubernetes API Server + Prometheus Proxy."""

    def __init__(
        self,
        use_tls: bool = True,
        git_version: str = "v1.31.2+k3s1",
        distribution_hints: dict[str, Any] | None = None,
        prometheus_provider: str = "lens",
        token: str = "mock-k8s-bearer-token",
        require_auth: bool = False,
        basic_auth: tuple[str, str] | None = None,
    ) -> None:
        self.use_tls = use_tls
        self.git_version = git_version
        self.distribution_hints: dict[str, Any] = dict(distribution_hints or {})
        self.prometheus_provider = prometheus_provider
        self.token = token
        self.require_auth = require_auth
        self.basic_auth = basic_auth

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._rv_counter = 100

        # Active resource specifications indexed by (group, version, plural)
        self._specs: dict[tuple[str, str, str], ResourceSpec] = {}
        self._disabled_keys: set[tuple[str, str, str]] = set()
        for spec in BUILTIN_RESOURCE_KINDS:
            self._specs[spec.key] = spec
        self._specs[BONUS_NODE_METRICS_SPEC.key] = BONUS_NODE_METRICS_SPEC
        if self.distribution_hints.get("openshift") or "openshift" in self.git_version.lower():
            os_proj_spec = ResourceSpec("project.openshift.io", "v1", "Project", "projects", False)
            self._specs[os_proj_spec.key] = os_proj_spec

        # Resource store: (group, version, plural) -> {(namespace, name): obj}
        self._store: dict[tuple[str, str, str], dict[tuple[str, str], dict[str, Any]]] = {}

        # Watch subscriptions & error injections
        self._watches: list[_WatchSubscription] = []
        # plural -> list of {"status_code": int, "once": bool, "as_http_status": bool | None}
        self._watch_errors: dict[str, list[dict[str, Any]]] = {}

        # RBAC state
        self._rbac_is_admin: bool = True
        self._rbac_global_watch: bool = True
        self._rbac_forbid_list_namespaces: bool = False
        self._rbac_allowed_rules: list[dict[str, Any]] | None = None
        self._rbac_incomplete: bool = False

        # Pod logs: (namespace, pod, container) -> {"current": [(ts, line)], "previous": [(ts, line)] | None}
        self._pod_logs: dict[tuple[str, str, str], dict[str, Any]] = {}

        # Prometheus proxy state
        self._prometheus_mode: str = "ok"
        self._prometheus_fail_count: int = 2
        self._prometheus_flaky_seen: int = 0

        # Request history
        self.recorded_requests: list[RecordedRequest] = []

        # Server/TLS runtime handles
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._httpd: _TlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.url: str = ""
        self.ca_cert_path: Path | None = None
        self.ca_cert_b64: str = ""
        self._server_cert_path: Path | None = None
        self._server_key_path: Path | None = None

    # ---- Lifecycle ----

    def start(self) -> MockK8sServer:
        if self._httpd is not None:
            return self
        self._stop_event.clear()

        ssl_ctx: ssl.SSLContext | None = None
        if self.use_tls:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="kh_mock_k8s_tls_")
            extra_sans = list(self.distribution_hints.get("extra_san_hosts") or [])
            ca_crt, srv_crt, srv_key, ca_b64 = generate_tls_ca_and_leaf(
                Path(self._tmpdir.name),
                extra_san_hosts=extra_sans,
            )
            self.ca_cert_path = ca_crt
            self.ca_cert_b64 = ca_b64
            self._server_cert_path = srv_crt
            self._server_key_path = srv_key

            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

        self._httpd = _TlsThreadingHTTPServer(
            ("127.0.0.1", 0),
            _MockK8sRequestHandler,
            mock_server=self,
            ssl_context=ssl_ctx,
        )
        self.port = int(self._httpd.server_address[1])
        scheme = "https" if self.use_tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.port}"

        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name=f"mock-k8s-{self.port}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        self.close_watches()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    def __enter__(self) -> MockK8sServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # ---- Request Recording ----

    def _record_request(
        self,
        method: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
        status_code: int,
    ) -> None:
        with self._lock:
            self.recorded_requests.append(
                RecordedRequest(
                    method=method.upper(),
                    path=path,
                    query=query,
                    headers=dict(headers),
                    body=body,
                    status_code=status_code,
                    timestamp=time.time(),
                )
            )

    def clear_requests(self) -> None:
        with self._lock:
            self.recorded_requests.clear()

    def get_requests(
        self,
        method: str | None = None,
        path_contains: str | None = None,
    ) -> list[RecordedRequest]:
        with self._lock:
            out: list[RecordedRequest] = []
            want_method = method.upper() if method else None
            for req in self.recorded_requests:
                if want_method and req.method != want_method:
                    continue
                if path_contains and path_contains not in req.path:
                    continue
                out.append(req)
            return out

    # ---- Resource Helpers & CRUD ----

    def _next_rv(self) -> str:
        with self._lock:
            self._rv_counter += 1
            return str(self._rv_counter)

    def current_rv(self) -> str:
        with self._lock:
            return str(self._rv_counter)

    def total_object_count(self) -> int:
        with self._lock:
            return sum(len(bucket) for bucket in self._store.values())

    def _resolve_key(self, key: tuple[str, str, str] | str) -> tuple[str, str, str]:
        if isinstance(key, tuple) and len(key) == 3:
            return (str(key[0]), str(key[1]), str(key[2]))
        if not isinstance(key, str):
            raise ValueError(f"Unsupported resource key: {key!r}")
        parts = [p for p in key.strip("/").split("/") if p]
        if len(parts) == 3:
            return (parts[0], parts[1], parts[2])
        if len(parts) == 2:
            return ("", parts[0], parts[1])
        plural_or_kind = parts[0]
        with self._lock:
            # Prefer active core v1 match first, then any active match by plural or kind
            for spec in self._specs.values():
                if spec.key in self._disabled_keys:
                    continue
                if spec.group == "" and (spec.plural == plural_or_kind or spec.kind == plural_or_kind):
                    return spec.key
            for spec in self._specs.values():
                if spec.key in self._disabled_keys:
                    continue
                if spec.plural == plural_or_kind or spec.kind == plural_or_kind:
                    return spec.key
            # Fallback to any known spec even if disabled
            for spec in self._specs.values():
                if spec.plural == plural_or_kind or spec.kind == plural_or_kind:
                    return spec.key
        return ("", "v1", plural_or_kind)

    def put_resource(
        self,
        group: str,
        version: str,
        plural: str,
        obj: dict[str, Any],
        namespace: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(obj, dict):
            raise TypeError(f"Resource object must be a dict, got {type(obj).__name__}")
        with self._lock:
            key = (group, version, plural)
            spec = self._specs.get(key)
            item = copy.deepcopy(obj)
            meta = item.get("metadata")
            if meta is None:
                meta = {}
                item["metadata"] = meta
            elif not isinstance(meta, dict):
                raise TypeError(f"Resource metadata must be a dict, got {type(meta).__name__}")
            ns = namespace if namespace is not None else meta.get("namespace")
            if spec and not spec.namespaced:
                ns = ""
                meta.pop("namespace", None)
            else:
                ns = ns or ""
                if ns:
                    meta["namespace"] = ns
            name = meta.get("name")
            if not name:
                name = f"{plural}-{uuid.uuid4().hex[:8]}"
                meta["name"] = name

            api_ver = version if not group else f"{group}/{version}"
            item["apiVersion"] = api_ver
            if "kind" not in item:
                item["kind"] = spec.kind if spec else plural.capitalize()

            bucket = self._store.setdefault(key, {})
            existing = bucket.get((ns, name))
            is_new = existing is None
            if not meta.get("uid"):
                if existing and existing.get("metadata", {}).get("uid"):
                    meta["uid"] = existing["metadata"]["uid"]
                else:
                    meta["uid"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{api_ver}/{plural}/{ns}/{name}"))
            if not meta.get("creationTimestamp"):
                if existing and existing.get("metadata", {}).get("creationTimestamp"):
                    meta["creationTimestamp"] = existing["metadata"]["creationTimestamp"]
                else:
                    meta["creationTimestamp"] = "2026-12-25T09:00:00Z"

            if "spec" in item:
                if existing is None:
                    meta.setdefault("generation", 1)
                else:
                    prev_gen = int((existing.get("metadata") or {}).get("generation", 1))
                    if existing.get("spec") != item.get("spec"):
                        meta["generation"] = prev_gen + 1
                    else:
                        meta["generation"] = prev_gen

            meta["resourceVersion"] = self._next_rv()
            bucket[(ns, name)] = item
            stored_copy = copy.deepcopy(item)
            self._broadcast_watch_event(key, "ADDED" if is_new else "MODIFIED", stored_copy)
            return stored_copy

    def patch_resource(
        self,
        group: str,
        version: str,
        plural: str,
        name: str,
        patch_data: Any,
        content_type: str,
        namespace: str | None = None,
    ) -> dict[str, Any] | None:
        """Atomically read, patch, validate, store, and broadcast a resource under ``self._lock``."""
        with self._lock:
            existing = self.get_resource(group, version, plural, name, namespace=namespace)
            if existing is None:
                if content_type in ("application/apply-patch+json", "application/apply-patch+yaml"):
                    if not isinstance(patch_data, dict):
                        raise PatchError(
                            f"Server-Side Apply patch body must be a JSON object, got {type(patch_data).__name__}",
                            status_code=422,
                            reason="Invalid",
                        )
                    ssa_obj = copy.deepcopy(patch_data)
                    meta = ssa_obj.get("metadata")
                    if meta is None:
                        ssa_obj["metadata"] = {"name": name}
                    elif isinstance(meta, dict):
                        meta["name"] = name
                    else:
                        raise PatchError("metadata must be a JSON object", status_code=422, reason="Invalid")
                    return self.put_resource(group, version, plural, ssa_obj, namespace=namespace)
                return None

            if content_type == "application/json-patch+json":
                patched = apply_json_patch(existing, patch_data)
            elif content_type == "application/merge-patch+json":
                patched = apply_merge_patch(existing, patch_data)
            elif content_type in (
                "application/strategic-merge-patch+json",
                "application/apply-patch+json",
                "application/apply-patch+yaml",
            ):
                patched = apply_strategic_merge_patch(existing, patch_data)
            else:
                patched = apply_strategic_merge_patch(existing, patch_data)

            if not isinstance(patched, dict):
                raise PatchError(
                    f"Patched resource must be a JSON object, got {type(patched).__name__}",
                    status_code=422,
                    reason="Invalid",
                )
            meta = patched.get("metadata")
            if meta is not None and not isinstance(meta, dict):
                raise PatchError(
                    f"Patched resource metadata must be a JSON object, got {type(meta).__name__}",
                    status_code=422,
                    reason="Invalid",
                )
            if meta is None:
                patched["metadata"] = {}
            patched["metadata"].setdefault("name", name)

            return self.put_resource(group, version, plural, patched, namespace=namespace)

    def get_resource(
        self,
        group: str,
        version: str,
        plural: str,
        name: str,
        namespace: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            key = (group, version, plural)
            spec = self._specs.get(key)
            ns = "" if (spec and not spec.namespaced) else (namespace or "")
            item = self._store.get(key, {}).get((ns, name))
            return copy.deepcopy(item) if item is not None else None

    def delete_resource(
        self,
        group: str,
        version: str,
        plural: str,
        name: str,
        namespace: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            key = (group, version, plural)
            spec = self._specs.get(key)
            ns = "" if (spec and not spec.namespaced) else (namespace or "")
            bucket = self._store.get(key, {})
            removed = bucket.pop((ns, name), None)
            if removed is None and namespace is None and (not spec or spec.namespaced):
                # Allow cluster-path deletion fallback (e.g., HNC anchor quirk)
                for k_ns, k_name in list(bucket.keys()):
                    if k_name == name:
                        removed = bucket.pop((k_ns, k_name))
                        break
            if removed is None:
                return None
            removed.setdefault("metadata", {})["resourceVersion"] = self._next_rv()
            deleted_copy = copy.deepcopy(removed)
            self._broadcast_watch_event(key, "DELETED", deleted_copy)
            return deleted_copy

    def list_resources(
        self,
        group: str,
        version: str,
        plural: str,
        namespace: str | None = None,
        label_selector: str | None = None,
        field_selector: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            key = (group, version, plural)
            bucket = self._store.get(key, {})
            items: list[dict[str, Any]] = []
            for (item_ns, _name), obj in bucket.items():
                if namespace is not None and item_ns != namespace:
                    continue
                if label_selector and not matches_label_selector(obj, label_selector):
                    continue
                if field_selector and not matches_field_selector(obj, field_selector):
                    continue
                items.append(copy.deepcopy(obj))
            items.sort(
                key=lambda o: (
                    (o.get("metadata") or {}).get("namespace", ""),
                    (o.get("metadata") or {}).get("name", ""),
                )
            )
            return items

    # ---- Watch Control ----

    def emit_watch_event(
        self,
        key: tuple[str, str, str] | str,
        event_type: str,
        obj: dict[str, Any],
        preserve_raw: bool = False,
    ) -> None:
        """Push a watch event (ADDED/MODIFIED/DELETED/BOOKMARK/ERROR) to matching watchers."""
        with self._lock:
            resolved = self._resolve_key(key)
            event_obj = copy.deepcopy(obj)
            et = event_type.upper()
            if not preserve_raw and et in ("ADDED", "MODIFIED", "DELETED"):
                meta = event_obj.setdefault("metadata", {})
                if not meta.get("resourceVersion"):
                    meta["resourceVersion"] = self._next_rv()
                if not meta.get("uid"):
                    meta["uid"] = str(uuid.uuid4())
            elif et == "BOOKMARK":
                meta = event_obj.setdefault("metadata", {})
                if not meta.get("resourceVersion"):
                    meta["resourceVersion"] = self._next_rv()
            self._broadcast_watch_event(resolved, et, event_obj)

    def _broadcast_watch_event(
        self,
        key: tuple[str, str, str],
        event_type: str,
        obj: dict[str, Any],
    ) -> None:
        envelope = {"type": event_type, "object": obj}
        obj_ns = (obj.get("metadata") or {}).get("namespace", "")
        with self._lock:
            for sub in list(self._watches):
                if sub.key != key:
                    continue
                if event_type not in ("BOOKMARK", "ERROR"):
                    if sub.namespace is not None and obj_ns != sub.namespace:
                        continue
                    if sub.label_selector and not matches_label_selector(obj, sub.label_selector):
                        continue
                    if sub.field_selector and not matches_field_selector(obj, sub.field_selector):
                        continue
                sub.event_queue.put(envelope)

    def set_watch_error(
        self,
        plural: str,
        status_code: int,
        once: bool = True,
        as_http_status: bool | None = None,
    ) -> None:
        """Inject a watch error (410, 401, 404, 500) for the given resource plural."""
        with self._lock:
            self._watch_errors.setdefault(plural, []).append(
                {
                    "status_code": int(status_code),
                    "once": bool(once),
                    "as_http_status": as_http_status,
                }
            )

    def _pop_watch_error(self, plural: str) -> dict[str, Any] | None:
        with self._lock:
            errs = self._watch_errors.get(plural)
            if not errs:
                return None
            entry = errs[0]
            if entry["once"]:
                errs.pop(0)
            return dict(entry)

    def close_watches(self, plural: str | None = None) -> None:
        """Cleanly close active watch streams matching ``plural`` (or all if None)."""
        with self._lock:
            subs = list(self._watches)
        for sub in subs:
            if plural is None or sub.key[2] == plural:
                sub.event_queue.put(None)

    # ---- Behavior Injection Helpers ----

    def set_rbac(
        self,
        is_admin: bool = True,
        global_watch: bool = True,
        forbid_list_namespaces: bool = False,
        allowed_rules: list[dict[str, Any]] | None = None,
        incomplete: bool = False,
    ) -> None:
        with self._lock:
            self._rbac_is_admin = bool(is_admin)
            self._rbac_global_watch = bool(global_watch)
            self._rbac_forbid_list_namespaces = bool(forbid_list_namespaces)
            self._rbac_allowed_rules = copy.deepcopy(allowed_rules) if allowed_rules is not None else None
            self._rbac_incomplete = bool(incomplete)

    def set_prometheus_mode(self, mode: str = "ok", fail_count: int = 2) -> None:
        valid = {"ok", "http_400", "http_403", "http_500", "flaky_500", "over_limit"}
        if mode not in valid:
            raise ValueError(f"Unknown prometheus mode {mode!r}; expected one of {sorted(valid)}")
        with self._lock:
            self._prometheus_mode = mode
            self._prometheus_fail_count = max(0, int(fail_count))
            self._prometheus_flaky_seen = 0

    def set_pod_logs(
        self,
        namespace: str,
        pod: str,
        container: str,
        lines: list[str],
        previous_lines: list[str] | None = None,
    ) -> None:
        now = float(int(time.time()))

        def _timestampize(raw_lines: list[str], offset_base: float) -> list[tuple[float, str]]:
            out: list[tuple[float, str]] = []
            start = offset_base - max(len(raw_lines), 1)
            for idx, line in enumerate(raw_lines):
                m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(.*)$", line)
                if m:
                    ts = _parse_rfc3339_epoch(m.group(1))
                    out.append((ts, m.group(2)))
                else:
                    out.append((start + idx, line))
            return out

        with self._lock:
            self._pod_logs[(namespace, pod, container)] = {
                "current": _timestampize(lines, now),
                "previous": _timestampize(previous_lines, now - 600) if previous_lines is not None else None,
            }

    def set_sa_token_present(self, namespace: str, sa_name: str, present: bool) -> None:
        secret_name = f"{sa_name}-token-xyz"
        if present:
            ca_b64 = self.ca_cert_b64 or base64.b64encode(b"MOCK-CA-CERT").decode("ascii")
            self.put_resource(
                "",
                "v1",
                "secrets",
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": secret_name,
                        "namespace": namespace,
                        "annotations": {
                            "kubernetes.io/service-account.name": sa_name,
                            "kubernetes.io/service-account.uid": str(
                                uuid.uuid5(uuid.NAMESPACE_URL, f"sa/{namespace}/{sa_name}")
                            ),
                        },
                    },
                    "type": "kubernetes.io/service-account-token",
                    "data": {
                        "token": base64.b64encode(self.token.encode("utf-8")).decode("ascii"),
                        "ca.crt": ca_b64,
                        "namespace": base64.b64encode(namespace.encode("utf-8")).decode("ascii"),
                    },
                },
                namespace=namespace,
            )
        else:
            with self._lock:
                bucket = self._store.get(("", "v1", "secrets"), {})
                to_delete = [
                    name
                    for (ns, name), obj in bucket.items()
                    if ns == namespace
                    and (obj.get("metadata") or {})
                    .get("annotations", {})
                    .get("kubernetes.io/service-account.name")
                    == sa_name
                ]
            for name in to_delete:
                self.delete_resource("", "v1", "secrets", name, namespace=namespace)

    def register_crd(self, crd_obj: dict[str, Any], served: bool = True) -> dict[str, Any]:
        """Register a CRD and dynamically expose served versions in discovery & CRUD."""
        crd = copy.deepcopy(crd_obj)
        spec_body = crd.setdefault("spec", {})
        group = spec_body["group"]
        names = spec_body["names"]
        plural = names["plural"]
        kind = names["kind"]
        list_kind = names.get("listKind") or f"{kind}List"
        singular = names.get("singular") or kind.lower()
        namespaced = spec_body.get("scope", "Namespaced") == "Namespaced"
        versions = spec_body.get("versions") or [{"name": "v1", "served": served, "storage": True}]

        if not crd.get("metadata", {}).get("name"):
            crd.setdefault("metadata", {})["name"] = f"{plural}.{group}"
        crd.setdefault("status", {})
        crd["status"].setdefault("acceptedNames", {"kind": kind, "listKind": list_kind, "plural": plural, "singular": singular})
        crd["status"].setdefault(
            "conditions",
            [
                {"type": "NamesAccepted", "status": "True", "reason": "NoConflicts"},
                {"type": "Established", "status": "True", "reason": "InitialNamesAccepted"},
            ],
        )

        with self._lock:
            stored_versions: list[str] = []
            for ver_entry in versions:
                v_name = ver_entry["name"]
                if served is False:
                    ver_entry["served"] = False
                elif "served" not in ver_entry:
                    ver_entry["served"] = True
                if ver_entry.get("storage"):
                    stored_versions.append(v_name)

                res_spec = ResourceSpec(
                    group=group,
                    version=v_name,
                    kind=kind,
                    plural=plural,
                    namespaced=namespaced,
                    singular=singular,
                    list_kind=list_kind,
                )
                if ver_entry.get("served", True):
                    self._specs[res_spec.key] = res_spec
                    self._disabled_keys.discard(res_spec.key)
                else:
                    self._specs[res_spec.key] = res_spec
                    self._disabled_keys.add(res_spec.key)

            crd["status"]["storedVersions"] = stored_versions or [versions[0]["name"]]

        return self.put_resource("apiextensions.k8s.io", "v1", "customresourcedefinitions", crd)

    def remove_resource_from_discovery(self, group: str, version: str, plural: str) -> None:
        """Hide a resource from API discovery (e.g., PSP on K8s >= 1.25)."""
        with self._lock:
            self._disabled_keys.add((group, version, plural))

    def set_fallback_api_version(
        self,
        kind_key: tuple[str, str, str] | str,
        preferred_version: str,
        fallback_version: str,
    ) -> None:
        """Disable ``preferred_version`` and serve ``kind_key`` under ``fallback_version``."""

        def _split_gv(gv: str, default_group: str) -> tuple[str, str]:
            if "/" in gv:
                g, v = gv.split("/", 1)
                return g, v
            return default_group, gv

        with self._lock:
            orig_key = self._resolve_key(kind_key)
            orig_spec = self._specs.get(orig_key)
            default_group = orig_spec.group if orig_spec else orig_key[0]
            plural = orig_spec.plural if orig_spec else orig_key[2]
            kind = orig_spec.kind if orig_spec else plural.capitalize()
            namespaced = orig_spec.namespaced if orig_spec else True

            pref_g, pref_v = _split_gv(preferred_version, default_group)
            fb_g, fb_v = _split_gv(fallback_version, default_group)

            pref_key = (pref_g, pref_v, plural)
            fb_key = (fb_g, fb_v, plural)

            self._disabled_keys.add(pref_key)
            self._disabled_keys.discard(fb_key)
            self._specs[fb_key] = ResourceSpec(
                group=fb_g,
                version=fb_v,
                kind=kind,
                plural=plural,
                namespaced=namespaced,
            )

            # Migrate existing stored objects with apiVersion rewritten
            fb_api_version = fb_v if not fb_g else f"{fb_g}/{fb_v}"
            existing_bucket = self._store.get(pref_key, {})
            fb_bucket = self._store.setdefault(fb_key, {})
            for obj_key, obj in existing_bucket.items():
                migrated = copy.deepcopy(obj)
                migrated["apiVersion"] = fb_api_version
                fb_bucket[obj_key] = migrated

    # ---- Seeding: Default Cluster (All 43 Built-in Kinds + HNC + CRD + SA + Prometheus) ----

    def seed_default_cluster(self) -> None:
        """Seed realistic instances of all 43 built-in K8s kinds + HNC + CRD + SA token + Prometheus."""
        # 1. Namespaces (deterministic UID on 'default' for cluster-id-detector sha256(uid))
        namespaces = [
            ("default", "00000000-0000-4000-8000-000000000001", {"env": "default"}, {}),
            ("kube-system", "00000000-0000-4000-8000-000000000002", {"kubernetes.io/metadata.name": "kube-system"}, {}),
            ("lens-metrics", "00000000-0000-4000-8000-000000000003", {"app": "lens-metrics"}, {}),
            ("monitoring", "00000000-0000-4000-8000-000000000004", {"app": "monitoring"}, {}),
            ("stacklight", "00000000-0000-4000-8000-000000000005", {"app": "stacklight"}, {}),
            ("production", "00000000-0000-4000-8000-000000000006", {"env": "prod"}, {}),
            (
                "team-parent",
                "00000000-0000-4000-8000-000000000007",
                {
                    "hnc.x-k8s.io/included-namespace": "true",
                    "team-parent.tree.hnc.x-k8s.io/depth": "0",
                },
                {},
            ),
            (
                "team-child",
                "00000000-0000-4000-8000-000000000008",
                {
                    "hnc.x-k8s.io/included-namespace": "true",
                    "team-parent.tree.hnc.x-k8s.io/depth": "1",
                    "team-child.tree.hnc.x-k8s.io/depth": "0",
                },
                {"hnc.x-k8s.io/subnamespace-of": "team-parent"},
            ),
        ]
        for ns_name, ns_uid, labels, annotations in namespaces:
            self.put_resource(
                "",
                "v1",
                "namespaces",
                {
                    "kind": "Namespace",
                    "metadata": {
                        "name": ns_name,
                        "uid": ns_uid,
                        "labels": labels,
                        "annotations": annotations,
                    },
                    "spec": {"finalizers": ["kubernetes"]},
                    "status": {"phase": "Active"},
                },
            )

        # 2. Nodes (control-plane + worker + distribution_hints)
        extra_node_labels = dict(self.distribution_hints.get("node_labels") or {})
        hint_provider_id = self.distribution_hints.get("provider_id")
        node_defs = [
            (
                "master-0",
                {
                    "kubernetes.io/hostname": "master-0",
                    "node-role.kubernetes.io/control-plane": "",
                    "node-role.kubernetes.io/master": "",
                    **extra_node_labels,
                },
                [{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}],
                "10.0.0.10",
                False,
            ),
            (
                "worker-0",
                {
                    "kubernetes.io/hostname": "worker-0",
                    "node-role.kubernetes.io/worker": "",
                    **extra_node_labels,
                },
                [],
                "10.0.0.11",
                True,
            ),
        ]
        for node_name, labels, taints, ip_addr, has_warn in node_defs:
            conditions = [
                {"type": "Ready", "status": "True", "reason": "KubeletReady", "message": "kubelet is posting ready status"},
                {
                    "type": "MemoryPressure",
                    "status": "True" if has_warn else "False",
                    "reason": "KubeletHasMemoryPressure" if has_warn else "KubeletHasSufficientMemory",
                    "message": "memory pressure detected on worker-0" if has_warn else "kubelet has sufficient memory available",
                },
                {"type": "DiskPressure", "status": "False", "reason": "KubeletHasNoDiskPressure", "message": "ok"},
                {"type": "PIDPressure", "status": "False", "reason": "KubeletHasSufficientPID", "message": "ok"},
            ]
            self.put_resource(
                "",
                "v1",
                "nodes",
                {
                    "kind": "Node",
                    "metadata": {"name": node_name, "labels": labels},
                    "spec": {
                        "podCIDR": "10.244.0.0/24",
                        "providerID": hint_provider_id or f"k3s://{node_name}",
                        "unschedulable": False,
                        "taints": taints,
                    },
                    "status": {
                        "addresses": [
                            {"type": "InternalIP", "address": ip_addr},
                            {"type": "Hostname", "address": node_name},
                        ],
                        "capacity": {"cpu": "4", "memory": "8192Mi", "ephemeral-storage": "50Gi", "pods": "110"},
                        "allocatable": {"cpu": "3800m", "memory": "7680Mi", "ephemeral-storage": "48Gi", "pods": "110"},
                        "conditions": conditions,
                        "nodeInfo": {
                            "architecture": "amd64",
                            "containerRuntimeVersion": "containerd://1.7.13",
                            "kernelVersion": "6.18.65",
                            "kubeletVersion": self.git_version,
                            "operatingSystem": "linux",
                            "osImage": "Ubuntu 24.04.5 LTS",
                        },
                    },
                },
            )

        # 3. Deployment, ReplicaSet, DaemonSet, StatefulSet, ReplicationController, Job, CronJob
        deploy = self.put_resource(
            "apps",
            "v1",
            "deployments",
            {
                "kind": "Deployment",
                "metadata": {"name": "web-app", "namespace": "default", "labels": {"app": "web-app"}},
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "web-app"}},
                    "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}},
                    "template": {
                        "metadata": {"labels": {"app": "web-app"}, "annotations": {}},
                        "spec": {
                            "containers": [
                                {
                                    "name": "app",
                                    "image": "nginx:1.27-alpine",
                                    "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}],
                                    "resources": {
                                        "requests": {"cpu": "100m", "memory": "128Mi"},
                                        "limits": {"cpu": "500m", "memory": "512Mi"},
                                    },
                                }
                            ]
                        },
                    },
                },
                "status": {
                    "observedGeneration": 1,
                    "replicas": 2,
                    "updatedReplicas": 2,
                    "readyReplicas": 2,
                    "availableReplicas": 2,
                    "conditions": [
                        {"type": "Available", "status": "True", "reason": "MinimumReplicasAvailable"},
                        {"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"},
                    ],
                },
            },
            namespace="default",
        )

        rs = self.put_resource(
            "apps",
            "v1",
            "replicasets",
            {
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "web-app-6f7c8d",
                    "namespace": "default",
                    "labels": {"app": "web-app"},
                    "ownerReferences": [
                        {
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "name": "web-app",
                            "uid": deploy["metadata"]["uid"],
                            "controller": True,
                        }
                    ],
                },
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "web-app"}},
                    "template": deploy["spec"]["template"],
                },
                "status": {
                    "replicas": 2,
                    "fullyLabeledReplicas": 2,
                    "readyReplicas": 2,
                    "availableReplicas": 2,
                },
            },
            namespace="default",
        )

        self.put_resource(
            "apps",
            "v1",
            "daemonsets",
            {
                "kind": "DaemonSet",
                "metadata": {"name": "node-agent", "namespace": "kube-system", "labels": {"app": "node-agent"}},
                "spec": {
                    "selector": {"matchLabels": {"app": "node-agent"}},
                    "updateStrategy": {"type": "RollingUpdate"},
                    "template": {
                        "metadata": {"labels": {"app": "node-agent"}, "annotations": {}},
                        "spec": {"containers": [{"name": "agent", "image": "busybox:1.36"}]},
                    },
                },
                "status": {
                    "currentNumberScheduled": 2,
                    "desiredNumberScheduled": 2,
                    "numberReady": 2,
                    "numberAvailable": 2,
                    "updatedNumberScheduled": 2,
                },
            },
            namespace="kube-system",
        )

        self.put_resource(
            "apps",
            "v1",
            "statefulsets",
            {
                "kind": "StatefulSet",
                "metadata": {"name": "db-store", "namespace": "production", "labels": {"app": "db-store"}},
                "spec": {
                    "serviceName": "db-headless",
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "db-store"}},
                    "template": {
                        "metadata": {"labels": {"app": "db-store"}, "annotations": {}},
                        "spec": {"containers": [{"name": "postgres", "image": "postgres:16-alpine"}]},
                    },
                    "volumeClaimTemplates": [
                        {
                            "metadata": {"name": "data"},
                            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "10Gi"}}},
                        }
                    ],
                },
                "status": {
                    "observedGeneration": 1,
                    "replicas": 2,
                    "readyReplicas": 2,
                    "currentReplicas": 2,
                    "updatedReplicas": 2,
                },
            },
            namespace="production",
        )

        self.put_resource(
            "",
            "v1",
            "replicationcontrollers",
            {
                "kind": "ReplicationController",
                "metadata": {"name": "legacy-rc", "namespace": "default", "labels": {"app": "legacy-rc"}},
                "spec": {
                    "replicas": 1,
                    "minReadySeconds": 0,
                    "selector": {"app": "legacy-rc"},
                    "template": {
                        "metadata": {"labels": {"app": "legacy-rc"}},
                        "spec": {"containers": [{"name": "legacy", "image": "busybox:1.36"}]},
                    },
                },
                "status": {
                    "replicas": 1,
                    "fullyLabeledReplicas": 1,
                    "readyReplicas": 1,
                    "availableReplicas": 1,
                    "observedGeneration": 1,
                },
            },
            namespace="default",
        )

        cronjob = self.put_resource(
            "batch",
            "v1",
            "cronjobs",
            {
                "kind": "CronJob",
                "metadata": {"name": "nightly-backup", "namespace": "default", "labels": {"app": "backup"}},
                "spec": {
                    "schedule": "*/5 * * * *",
                    "suspend": False,
                    "concurrencyPolicy": "Allow",
                    "successfulJobsHistoryLimit": 3,
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [{"name": "backup", "image": "busybox:1.36", "command": ["echo", "ok"]}],
                                    "restartPolicy": "OnFailure",
                                }
                            }
                        }
                    },
                },
                "status": {
                    "active": [],
                    "lastScheduleTime": "2026-12-25T09:55:00Z",
                    "lastSuccessfulTime": "2026-12-25T09:55:10Z",
                },
            },
            namespace="default",
        )

        self.put_resource(
            "batch",
            "v1",
            "jobs",
            {
                "kind": "Job",
                "metadata": {
                    "name": "nightly-backup-289100",
                    "namespace": "default",
                    "labels": {"job-name": "nightly-backup-289100"},
                    "ownerReferences": [
                        {
                            "apiVersion": "batch/v1",
                            "kind": "CronJob",
                            "name": "nightly-backup",
                            "uid": cronjob["metadata"]["uid"],
                        }
                    ],
                },
                "spec": {
                    "completions": 1,
                    "parallelism": 1,
                    "backoffLimit": 3,
                    "template": {"spec": {"containers": [{"name": "backup", "image": "busybox:1.36"}], "restartPolicy": "Never"}},
                },
                "status": {
                    "startTime": "2026-12-25T09:55:00Z",
                    "completionTime": "2026-12-25T09:55:10Z",
                    "succeeded": 1,
                    "active": 0,
                    "failed": 0,
                    "conditions": [{"type": "Complete", "status": "True"}],
                },
            },
            namespace="default",
        )

        # 4. Pods (multi-container Running pod with initContainers/volumes + Pending/CrashLoop pod + kube-system pod)
        pod_web = self.put_resource(
            "",
            "v1",
            "pods",
            {
                "kind": "Pod",
                "metadata": {
                    "name": "web-app-0",
                    "namespace": "default",
                    "labels": {"app": "web-app", "tier": "frontend"},
                    "ownerReferences": [
                        {
                            "apiVersion": "apps/v1",
                            "kind": "ReplicaSet",
                            "name": rs["metadata"]["name"],
                            "uid": rs["metadata"]["uid"],
                            "controller": True,
                        }
                    ],
                },
                "spec": {
                    "nodeName": "worker-0",
                    "serviceAccountName": "default",
                    "priorityClassName": "high-priority",
                    "runtimeClassName": "runc",
                    "initContainers": [{"name": "init-cfg", "image": "busybox:1.36", "command": ["sh", "-c", "echo init"]}],
                    "containers": [
                        {
                            "name": "app",
                            "image": "nginx:1.27-alpine",
                            "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}],
                            "env": [
                                {"name": "APP_ENV", "value": "prod"},
                                {
                                    "name": "DB_PASS",
                                    "valueFrom": {"secretKeyRef": {"name": "app-secret", "key": "password"}},
                                },
                            ],
                            "volumeMounts": [{"name": "cfg", "mountPath": "/etc/app"}, {"name": "data", "mountPath": "/data"}],
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi"},
                            },
                        },
                        {
                            "name": "sidecar",
                            "image": "envoyproxy/envoy:v1.31",
                            "ports": [{"name": "metrics", "containerPort": 9091, "protocol": "TCP"}],
                        },
                    ],
                    "volumes": [
                        {"name": "cfg", "configMap": {"name": "app-config"}},
                        {"name": "data", "persistentVolumeClaim": {"claimName": "data-pvc"}},
                        {"name": "scratch", "emptyDir": {}},
                    ],
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.0.12",
                    "podIPs": [{"ip": "10.244.0.12"}],
                    "hostIP": "10.0.0.11",
                    "qosClass": "Burstable",
                    "conditions": [
                        {"type": "Initialized", "status": "True"},
                        {"type": "Ready", "status": "True"},
                        {"type": "ContainersReady", "status": "True"},
                        {"type": "PodScheduled", "status": "True"},
                    ],
                    "initContainerStatuses": [
                        {"name": "init-cfg", "ready": True, "restartCount": 0, "image": "busybox:1.36", "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}
                    ],
                    "containerStatuses": [
                        {
                            "name": "app",
                            "ready": True,
                            "restartCount": 0,
                            "image": "nginx:1.27-alpine",
                            "state": {"running": {"startedAt": "2026-12-25T09:01:00Z"}},
                        },
                        {
                            "name": "sidecar",
                            "ready": True,
                            "restartCount": 0,
                            "image": "envoyproxy/envoy:v1.31",
                            "state": {"running": {"startedAt": "2026-12-25T09:01:05Z"}},
                        },
                    ],
                },
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "pods",
            {
                "kind": "Pod",
                "metadata": {"name": "crashloop-pod", "namespace": "default", "labels": {"app": "broken"}},
                "spec": {
                    "nodeName": "worker-0",
                    "containers": [{"name": "worker", "image": "busybox:1.36", "command": ["false"]}],
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.0.19",
                    "hostIP": "10.0.0.11",
                    "qosClass": "BestEffort",
                    "containerStatuses": [
                        {
                            "name": "worker",
                            "ready": False,
                            "restartCount": 5,
                            "image": "busybox:1.36",
                            "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 5m0s restarting failed container"}},
                            "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}},
                        }
                    ],
                },
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "pods",
            {
                "kind": "Pod",
                "metadata": {"name": "coredns-0", "namespace": "kube-system", "labels": {"k8s-app": "kube-dns"}},
                "spec": {
                    "nodeName": "master-0",
                    "containers": [{"name": "coredns", "image": "coredns/coredns:1.11.3"}],
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.0.2",
                    "hostIP": "10.0.0.10",
                    "qosClass": "Burstable",
                    "containerStatuses": [
                        {"name": "coredns", "ready": True, "restartCount": 0, "image": "coredns/coredns:1.11.3", "state": {"running": {"startedAt": "2026-12-25T09:00:00Z"}}}
                    ],
                },
            },
            namespace="kube-system",
        )

        # Seed realistic Pod logs with ANSI SGR sequences + previous logs
        self.set_pod_logs(
            "default",
            "web-app-0",
            "app",
            lines=[
                "\x1b[32m[INFO]\x1b[0m Starting kube-horizon sample web-app on :8080",
                "\x1b[36m[DEBUG]\x1b[0m Loaded configmap app-config",
                "\x1b[33m[WARN]\x1b[0m Slow upstream response (142ms)",
                "\x1b[31m[ERROR]\x1b[0m Retrying transient backend timeout",
                "\x1b[32m[INFO]\x1b[0m Server ready and healthy",
            ],
            previous_lines=[
                "\x1b[31m[FATAL]\x1b[0m Previous container instance crashed with exit code 137",
            ],
        )
        self.set_pod_logs(
            "default",
            "web-app-0",
            "sidecar",
            lines=["[sidecar] envoy listener active on :9091"],
        )

        # 5. Config resources (12 kinds)
        self.put_resource(
            "",
            "v1",
            "configmaps",
            {
                "kind": "ConfigMap",
                "metadata": {"name": "app-config", "namespace": "default"},
                "data": {"app.yaml": "port: 8080\nmode: prod\n", "LOG_LEVEL": "info"},
                "immutable": False,
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "secrets",
            {
                "kind": "Secret",
                "metadata": {"name": "app-secret", "namespace": "default"},
                "type": "Opaque",
                "data": {
                    "username": base64.b64encode(b"admin").decode("ascii"),
                    "password": base64.b64encode(b"s3cr3t-pass").decode("ascii"),
                },
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "secrets",
            {
                "kind": "Secret",
                "metadata": {
                    "name": "sh.helm.release.v1.sample-release.v1",
                    "namespace": "default",
                    "labels": {"owner": "helm", "status": "deployed", "name": "sample-release", "version": "1"},
                },
                "type": "helm.sh/release.v1",
                "data": {"release": base64.b64encode(b"mock-helm-release-payload").decode("ascii")},
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "resourcequotas",
            {
                "kind": "ResourceQuota",
                "metadata": {"name": "default-quota", "namespace": "default"},
                "spec": {
                    "hard": {
                        "requests.cpu": "4",
                        "requests.memory": "8Gi",
                        "limits.cpu": "8",
                        "limits.memory": "16Gi",
                        "pods": "50",
                    }
                },
                "status": {
                    "hard": {
                        "requests.cpu": "4",
                        "requests.memory": "8Gi",
                        "limits.cpu": "8",
                        "limits.memory": "16Gi",
                        "pods": "50",
                    },
                    "used": {
                        "requests.cpu": "1500m",
                        "requests.memory": "2Gi",
                        "limits.cpu": "3",
                        "limits.memory": "4Gi",
                        "pods": "6",
                    },
                },
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "limitranges",
            {
                "kind": "LimitRange",
                "metadata": {"name": "default-limits", "namespace": "default"},
                "spec": {
                    "limits": [
                        {
                            "type": "Container",
                            "default": {"cpu": "500m", "memory": "512Mi"},
                            "defaultRequest": {"cpu": "100m", "memory": "128Mi"},
                            "min": {"cpu": "50m", "memory": "64Mi"},
                            "max": {"cpu": "2", "memory": "2Gi"},
                        }
                    ]
                },
            },
            namespace="default",
        )

        self.put_resource(
            "autoscaling",
            "v2",
            "horizontalpodautoscalers",
            {
                "kind": "HorizontalPodAutoscaler",
                "metadata": {"name": "web-app-hpa", "namespace": "default"},
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-app"},
                    "minReplicas": 2,
                    "maxReplicas": 10,
                    "metrics": [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 75}}}],
                },
                "status": {
                    "currentReplicas": 2,
                    "desiredReplicas": 2,
                    "currentMetrics": [{"type": "Resource", "resource": {"name": "cpu", "current": {"averageUtilization": 42}}}],
                    "conditions": [{"type": "ScalingActive", "status": "True"}],
                },
            },
            namespace="default",
        )

        self.put_resource(
            "autoscaling.k8s.io",
            "v1",
            "verticalpodautoscalers",
            {
                "kind": "VerticalPodAutoscaler",
                "metadata": {"name": "web-app-vpa", "namespace": "default"},
                "spec": {
                    "targetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-app"},
                    "updatePolicy": {"updateMode": "Auto", "minReplicas": 1},
                    "resourcePolicy": {
                        "containerPolicies": [
                            {
                                "containerName": "*",
                                "mode": "Auto",
                                "minAllowed": {"cpu": "50m", "memory": "64Mi"},
                                "maxAllowed": {"cpu": "2", "memory": "2Gi"},
                                "controlledResources": ["cpu", "memory"],
                                "controlledValues": "RequestsAndLimits",
                            }
                        ]
                    },
                },
                "status": {
                    "recommendation": {
                        "containerRecommendations": [
                            {
                                "containerName": "app",
                                "target": {"cpu": "250m", "memory": "256Mi"},
                                "lowerBound": {"cpu": "100m", "memory": "128Mi"},
                                "upperBound": {"cpu": "500m", "memory": "512Mi"},
                                "uncappedTarget": {"cpu": "250m", "memory": "256Mi"},
                            }
                        ]
                    },
                    "conditions": [{"type": "RecommendationProvided", "status": "True"}],
                },
            },
            namespace="default",
        )

        self.put_resource(
            "policy",
            "v1",
            "poddisruptionbudgets",
            {
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "web-app-pdb", "namespace": "default"},
                "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web-app"}}},
                "status": {
                    "currentHealthy": 2,
                    "desiredHealthy": 1,
                    "disruptionsAllowed": 1,
                    "expectedPods": 2,
                    "observedGeneration": 1,
                },
            },
            namespace="default",
        )

        self.put_resource(
            "scheduling.k8s.io",
            "v1",
            "priorityclasses",
            {
                "kind": "PriorityClass",
                "metadata": {"name": "high-priority"},
                "value": 1000000,
                "globalDefault": False,
                "preemptionPolicy": "PreemptLowerPriority",
                "description": "High priority workload class",
            },
        )
        self.put_resource(
            "scheduling.k8s.io",
            "v1",
            "priorityclasses",
            {
                "kind": "PriorityClass",
                "metadata": {"name": "system-node-critical"},
                "value": 2000001000,
                "globalDefault": False,
                "description": "Critical node pods",
            },
        )

        self.put_resource(
            "node.k8s.io",
            "v1",
            "runtimeclasses",
            {
                "kind": "RuntimeClass",
                "metadata": {"name": "runc"},
                "handler": "runc",
                "overhead": {"podFixed": {"cpu": "100m", "memory": "64Mi"}},
            },
        )

        self.put_resource(
            "coordination.k8s.io",
            "v1",
            "leases",
            {
                "kind": "Lease",
                "metadata": {"name": "kube-controller-manager", "namespace": "kube-system"},
                "spec": {
                    "holderIdentity": "kube-controller-manager-master-0",
                    "leaseDurationSeconds": 15,
                    "leaseTransitions": 1,
                    "acquireTime": "2026-12-25T09:00:00.000000Z",
                    "renewTime": "2026-12-25T10:00:00.000000Z",
                },
            },
            namespace="kube-system",
        )

        self.put_resource(
            "admissionregistration.k8s.io",
            "v1",
            "mutatingwebhookconfigurations",
            {
                "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "sidecar-injector"},
                "webhooks": [
                    {
                        "name": "sidecar-injector.example.io",
                        "admissionReviewVersions": ["v1"],
                        "sideEffects": "None",
                        "failurePolicy": "Ignore",
                        "matchPolicy": "Equivalent",
                        "reinvocationPolicy": "Never",
                        "timeoutSeconds": 10,
                        "clientConfig": {"service": {"namespace": "kube-system", "name": "webhook-svc", "path": "/mutate", "port": 443}},
                        "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}],
                    }
                ],
            },
        )

        self.put_resource(
            "admissionregistration.k8s.io",
            "v1",
            "validatingwebhookconfigurations",
            {
                "kind": "ValidatingWebhookConfiguration",
                "metadata": {"name": "policy-validator"},
                "webhooks": [
                    {
                        "name": "policy-validator.example.io",
                        "admissionReviewVersions": ["v1"],
                        "sideEffects": "None",
                        "failurePolicy": "Fail",
                        "matchPolicy": "Equivalent",
                        "timeoutSeconds": 10,
                        "clientConfig": {"service": {"namespace": "kube-system", "name": "webhook-svc", "path": "/validate", "port": 443}},
                        "rules": [{"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["deployments"]}],
                    }
                ],
            },
        )

        # 6. Network resources (Services + Prometheus Service, Endpoints, Ingress, IngressClass, NetworkPolicy)
        self.put_resource(
            "",
            "v1",
            "services",
            {
                "kind": "Service",
                "metadata": {"name": "web-svc", "namespace": "default", "labels": {"app": "web-app"}},
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.10",
                    "clusterIPs": ["10.96.0.10"],
                    "ipFamilies": ["IPv4"],
                    "ipFamilyPolicy": "SingleStack",
                    "sessionAffinity": "None",
                    "selector": {"app": "web-app"},
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                },
            },
            namespace="default",
        )

        # Active Prometheus Service for configured provider
        prom_cfg = PROMETHEUS_PROVIDER_SERVICES.get(self.prometheus_provider, PROMETHEUS_PROVIDER_SERVICES["lens"])
        self.put_resource(
            "",
            "v1",
            "services",
            {
                "kind": "Service",
                "metadata": {
                    "name": prom_cfg["name"],
                    "namespace": prom_cfg["namespace"],
                    "labels": dict(prom_cfg["labels"]),
                },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.90",
                    "selector": dict(prom_cfg["labels"]),
                    "ports": [{"name": "http", "port": prom_cfg["port"], "targetPort": prom_cfg["port"], "protocol": "TCP"}],
                },
            },
            namespace=prom_cfg["namespace"],
        )

        self.put_resource(
            "",
            "v1",
            "endpoints",
            {
                "kind": "Endpoints",
                "metadata": {"name": "web-svc", "namespace": "default"},
                "subsets": [
                    {
                        "addresses": [
                            {
                                "ip": "10.244.0.12",
                                "nodeName": "worker-0",
                                "targetRef": {
                                    "kind": "Pod",
                                    "namespace": "default",
                                    "name": "web-app-0",
                                    "uid": pod_web["metadata"]["uid"],
                                },
                            }
                        ],
                        "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
                    }
                ],
            },
            namespace="default",
        )

        self.put_resource(
            "networking.k8s.io",
            "v1",
            "ingresses",
            {
                "kind": "Ingress",
                "metadata": {"name": "web-ingress", "namespace": "default"},
                "spec": {
                    "ingressClassName": "nginx",
                    "tls": [{"hosts": ["app.example.com"], "secretName": "app-tls"}],
                    "rules": [
                        {
                            "host": "app.example.com",
                            "http": {
                                "paths": [
                                    {
                                        "path": "/",
                                        "pathType": "Prefix",
                                        "backend": {"service": {"name": "web-svc", "port": {"number": 80}}},
                                    }
                                ]
                            },
                        }
                    ],
                },
                "status": {"loadBalancer": {"ingress": [{"ip": "198.51.100.10"}]}},
            },
            namespace="default",
        )

        self.put_resource(
            "networking.k8s.io",
            "v1",
            "ingressclasses",
            {
                "kind": "IngressClass",
                "metadata": {
                    "name": "nginx",
                    "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"},
                },
                "spec": {"controller": "k8s.io/ingress-nginx"},
            },
        )

        self.put_resource(
            "networking.k8s.io",
            "v1",
            "networkpolicies",
            {
                "kind": "NetworkPolicy",
                "metadata": {"name": "web-netpol", "namespace": "default"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "web-app"}},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [{"ports": [{"protocol": "TCP", "port": 8080}]}],
                    "egress": [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}], "ports": [{"protocol": "TCP", "port": 443}]}],
                },
            },
            namespace="default",
        )

        # 7. Storage (PVC, PV, StorageClass)
        pvc = self.put_resource(
            "",
            "v1",
            "persistentvolumeclaims",
            {
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "data-pvc", "namespace": "default"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "standard",
                    "volumeName": "pv-data-0",
                    "resources": {"requests": {"storage": "10Gi"}},
                    "volumeMode": "Filesystem",
                },
                "status": {
                    "phase": "Bound",
                    "accessModes": ["ReadWriteOnce"],
                    "capacity": {"storage": "10Gi"},
                },
            },
            namespace="default",
        )

        self.put_resource(
            "",
            "v1",
            "persistentvolumes",
            {
                "kind": "PersistentVolume",
                "metadata": {"name": "pv-data-0"},
                "spec": {
                    "capacity": {"storage": "10Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy": "Retain",
                    "storageClassName": "standard",
                    "volumeMode": "Filesystem",
                    "claimRef": {
                        "apiVersion": "v1",
                        "kind": "PersistentVolumeClaim",
                        "namespace": "default",
                        "name": "data-pvc",
                        "uid": pvc["metadata"]["uid"],
                    },
                    "hostPath": {"path": "/var/data"},
                },
                "status": {"phase": "Bound"},
            },
        )

        self.put_resource(
            "storage.k8s.io",
            "v1",
            "storageclasses",
            {
                "kind": "StorageClass",
                "metadata": {
                    "name": "standard",
                    "annotations": {"storageclass.kubernetes.io/is-default-class": "true"},
                },
                "provisioner": "rancher.io/local-path",
                "reclaimPolicy": "Delete",
                "volumeBindingMode": "WaitForFirstConsumer",
                "allowVolumeExpansion": True,
            },
        )

        # 8. Events (Normal + Warning for ClusterIssues)
        self.put_resource(
            "",
            "v1",
            "events",
            {
                "kind": "Event",
                "metadata": {"name": "web-app-0.scheduled", "namespace": "default"},
                "type": "Normal",
                "reason": "Scheduled",
                "message": "Successfully assigned default/web-app-0 to worker-0",
                "count": 1,
                "firstTimestamp": "2026-12-25T09:01:00Z",
                "lastTimestamp": "2026-12-25T09:01:00Z",
                "source": {"component": "default-scheduler"},
                "involvedObject": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": "web-app-0",
                    "namespace": "default",
                    "uid": pod_web["metadata"]["uid"],
                },
            },
            namespace="default",
        )
        self.put_resource(
            "",
            "v1",
            "events",
            {
                "kind": "Event",
                "metadata": {"name": "crashloop-pod.backoff", "namespace": "default"},
                "type": "Warning",
                "reason": "BackOff",
                "message": "Back-off restarting failed container worker in pod crashloop-pod",
                "count": 5,
                "firstTimestamp": "2026-12-25T09:10:00Z",
                "lastTimestamp": "2026-12-25T09:50:00Z",
                "source": {"component": "kubelet", "host": "worker-0"},
                "involvedObject": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": "crashloop-pod",
                    "namespace": "default",
                },
            },
            namespace="default",
        )

        # 9. Access Control (ServiceAccount + SA Token Secret, ClusterRole, Role, ClusterRoleBinding, RoleBinding, PSP)
        self.put_resource(
            "",
            "v1",
            "serviceaccounts",
            {
                "kind": "ServiceAccount",
                "metadata": {"name": "default", "namespace": "default"},
                "secrets": [{"name": "default-token-xyz"}],
                "automountServiceAccountToken": True,
            },
            namespace="default",
        )
        self.set_sa_token_present("default", "default", True)

        self.put_resource(
            "rbac.authorization.k8s.io",
            "v1",
            "clusterroles",
            {
                "kind": "ClusterRole",
                "metadata": {"name": "cluster-reader"},
                "rules": [{"apiGroups": [""], "resources": ["pods", "services", "nodes"], "verbs": ["get", "list", "watch"]}],
            },
        )
        self.put_resource(
            "rbac.authorization.k8s.io",
            "v1",
            "roles",
            {
                "kind": "Role",
                "metadata": {"name": "ns-editor", "namespace": "default"},
                "rules": [{"apiGroups": ["", "apps"], "resources": ["pods", "deployments"], "verbs": ["get", "list", "watch", "update"]}],
            },
            namespace="default",
        )
        self.put_resource(
            "rbac.authorization.k8s.io",
            "v1",
            "clusterrolebindings",
            {
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "cluster-reader-binding"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-reader"},
                "subjects": [
                    {"kind": "ServiceAccount", "name": "default", "namespace": "default"},
                    {"kind": "User", "name": "alice@example.com", "apiGroup": "rbac.authorization.k8s.io"},
                ],
            },
        )
        self.put_resource(
            "rbac.authorization.k8s.io",
            "v1",
            "rolebindings",
            {
                "kind": "RoleBinding",
                "metadata": {"name": "ns-editor-binding", "namespace": "default"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "ns-editor"},
                "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "default"}],
            },
            namespace="default",
        )
        self.put_resource(
            "policy",
            "v1beta1",
            "podsecuritypolicies",
            {
                "kind": "PodSecurityPolicy",
                "metadata": {"name": "restricted"},
                "spec": {
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "volumes": ["configMap", "emptyDir", "secret", "persistentVolumeClaim"],
                    "hostNetwork": False,
                    "hostIPC": False,
                    "hostPID": False,
                    "runAsUser": {"rule": "MustRunAsNonRoot"},
                    "seLinux": {"rule": "RunAsAny"},
                    "supplementalGroups": {"rule": "RunAsAny"},
                    "fsGroup": {"rule": "RunAsAny"},
                },
            },
        )

        # 10. Additional built-in K8s API kinds (#39 ComponentStatus, #40 PodMetrics, #43 Cluster, + NodeMetrics)
        for comp in ("scheduler", "controller-manager", "etcd-0"):
            self.put_resource(
                "",
                "v1",
                "componentstatuses",
                {
                    "kind": "ComponentStatus",
                    "metadata": {"name": comp},
                    "conditions": [{"type": "Healthy", "status": "True", "message": "ok"}],
                },
            )
        self.put_resource(
            "metrics.k8s.io",
            "v1beta1",
            "pods",
            {
                "kind": "PodMetrics",
                "metadata": {"name": "web-app-0", "namespace": "default"},
                "timestamp": "2026-12-25T10:00:00Z",
                "window": "60s",
                "containers": [{"name": "app", "usage": {"cpu": "120m", "memory": "128Mi"}}],
            },
            namespace="default",
        )
        self.put_resource(
            "metrics.k8s.io",
            "v1beta1",
            "nodes",
            {
                "kind": "NodeMetrics",
                "metadata": {"name": "worker-0"},
                "timestamp": "2026-12-25T10:00:00Z",
                "window": "60s",
                "usage": {"cpu": "850m", "memory": "2048Mi"},
            },
        )
        self.put_resource(
            "cluster.k8s.io",
            "v1alpha1",
            "clusters",
            {
                "kind": "Cluster",
                "metadata": {"name": "local-cluster", "namespace": "default"},
                "spec": {
                    "clusterNetwork": {
                        "services": {"cidrBlocks": ["10.96.0.0/12"]},
                        "pods": {"cidrBlocks": ["10.244.0.0/16"]},
                        "serviceDomain": "cluster.local",
                    }
                },
                "status": {"apiEndpoints": [{"host": "127.0.0.1", "port": self.port or 6443}]},
            },
            namespace="default",
        )

        # 11. HNC SubnamespaceAnchor CRD + Instance
        self.register_crd(
            {
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "subnamespaceanchors.hnc.x-k8s.io"},
                "spec": {
                    "group": "hnc.x-k8s.io",
                    "scope": "Namespaced",
                    "names": {
                        "kind": "SubnamespaceAnchor",
                        "listKind": "SubnamespaceAnchorList",
                        "plural": "subnamespaceanchors",
                        "singular": "subnamespaceanchor",
                        "shortNames": ["subns"],
                    },
                    "versions": [
                        {
                            "name": "v1alpha2",
                            "served": True,
                            "storage": True,
                            "schema": {"openAPIV3Schema": {"type": "object"}},
                        }
                    ],
                },
            },
            served=True,
        )
        self.put_resource(
            "hnc.x-k8s.io",
            "v1alpha2",
            "subnamespaceanchors",
            {
                "kind": "SubnamespaceAnchor",
                "metadata": {"name": "team-child", "namespace": "team-parent"},
                "status": {"status": "Ok"},
            },
            namespace="team-parent",
        )

        # 12. Sample Dynamic CRD: widgets.example.kube-horizon.io (with priority 0 & 1 printer columns) + 2 Widget CRs
        self.register_crd(
            {
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.kube-horizon.io"},
                "spec": {
                    "group": "example.kube-horizon.io",
                    "scope": "Namespaced",
                    "names": {
                        "kind": "Widget",
                        "listKind": "WidgetList",
                        "plural": "widgets",
                        "singular": "widget",
                        "shortNames": ["wdg"],
                    },
                    "versions": [
                        {
                            "name": "v1",
                            "served": True,
                            "storage": True,
                            "schema": {"openAPIV3Schema": {"type": "object"}},
                            "additionalPrinterColumns": [
                                {"name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas", "priority": 0},
                                {"name": "Phase", "type": "string", "jsonPath": ".status.phase", "priority": 0},
                                {"name": "Endpoint", "type": "string", "jsonPath": ".spec.endpoint", "priority": 1},
                            ],
                        }
                    ],
                },
            },
            served=True,
        )
        self.put_resource(
            "example.kube-horizon.io",
            "v1",
            "widgets",
            {
                "kind": "Widget",
                "metadata": {"name": "alpha-widget", "namespace": "default", "labels": {"tier": "core"}},
                "spec": {"replicas": 3, "endpoint": "https://alpha.widgets.local"},
                "status": {"phase": "Ready"},
            },
            namespace="default",
        )
        self.put_resource(
            "example.kube-horizon.io",
            "v1",
            "widgets",
            {
                "kind": "Widget",
                "metadata": {"name": "beta-widget", "namespace": "production", "labels": {"tier": "edge"}},
                "spec": {"replicas": 1, "endpoint": "https://beta.widgets.local"},
                "status": {"phase": "Syncing"},
            },
            namespace="production",
        )

        # OpenShift Projects (when OpenShift distribution is enabled)
        if ("project.openshift.io", "v1", "projects") in self._specs:
            for proj_name, display_name in (("default", "Default Project"), ("production", "Production Project")):
                self.put_resource(
                    "project.openshift.io",
                    "v1",
                    "projects",
                    {
                        "apiVersion": "project.openshift.io/v1",
                        "kind": "Project",
                        "metadata": {
                            "name": proj_name,
                            "annotations": {"openshift.io/display-name": display_name},
                        },
                        "spec": {"finalizers": ["kubernetes"]},
                        "status": {"phase": "Active"},
                    },
                )

    # ---- High-Load Seeding (>= 5,000 objects + managedFields & last-applied-configuration) ----

    @staticmethod
    def _attach_bloat(obj: dict[str, Any]) -> None:
        meta = obj.setdefault("metadata", {})
        api_ver = obj.get("apiVersion", "v1")
        meta["managedFields"] = [
            {
                "manager": "kubectl-client-side-apply",
                "operation": "Update",
                "apiVersion": api_ver,
                "time": "2026-12-25T09:00:00Z",
                "fieldsType": "FieldsV1",
                "fieldsV1": {
                    "f:metadata": {
                        "f:annotations": {
                            ".": {},
                            "f:kubectl.kubernetes.io/last-applied-configuration": {},
                        },
                        "f:labels": {".": {}, "f:app": {}, "f:tier": {}, "f:env": {}},
                    },
                    "f:spec": {
                        "f:containers": {
                            'k:{"name":"app"}': {
                                ".": {},
                                "f:image": {},
                                "f:name": {},
                                "f:ports": {},
                                "f:resources": {
                                    ".": {},
                                    "f:limits": {".": {}, "f:cpu": {}, "f:memory": {}},
                                    "f:requests": {".": {}, "f:cpu": {}, "f:memory": {}},
                                },
                            }
                        },
                        "f:restartPolicy": {},
                        "f:terminationGracePeriodSeconds": {},
                    },
                },
            },
            {
                "manager": "kube-controller-manager",
                "operation": "Update",
                "apiVersion": api_ver,
                "time": "2026-12-25T09:05:00Z",
                "subresource": "status",
                "fieldsType": "FieldsV1",
                "fieldsV1": {
                    "f:status": {
                        "f:conditions": {},
                        "f:phase": {},
                        "f:podIP": {},
                        "f:containerStatuses": {},
                    }
                },
            },
        ]
        snapshot = {
            "apiVersion": api_ver,
            "kind": obj.get("kind", "Object"),
            "metadata": {
                "name": meta.get("name"),
                "namespace": meta.get("namespace"),
                "labels": meta.get("labels", {}),
            },
            "spec": obj.get("spec", {}),
            "data": obj.get("data", {}),
        }
        annotations = meta.setdefault("annotations", {})
        annotations["kubectl.kubernetes.io/last-applied-configuration"] = json.dumps(
            snapshot, separators=(",", ":")
        )

    def seed_high_load(
        self,
        total_objects: int = 5200,
        include_managed_fields: bool = True,
    ) -> int:
        """Deterministically seed exactly ``total_objects`` (>= 5,000) objects across 10 namespaces."""
        if self.total_object_count() == 0:
            self.seed_default_cluster()

        high_load_ns = [
            "default",
            "kube-system",
            "lens-metrics",
            "production",
            "staging",
            "monitoring",
            "ingress-nginx",
            "batch-jobs",
            "team-alpha",
            "team-beta",
        ]
        for ns in high_load_ns:
            if self.get_resource("", "v1", "namespaces", ns) is None:
                self.put_resource(
                    "",
                    "v1",
                    "namespaces",
                    {
                        "kind": "Namespace",
                        "metadata": {"name": ns, "labels": {"env": ns}},
                        "spec": {"finalizers": ["kubernetes"]},
                        "status": {"phase": "Active"},
                    },
                )

        # Ensure 20 Nodes total (3 control-plane + 17 workers)
        for i in range(1, 3):
            name = f"master-{i}"
            if self.get_resource("", "v1", "nodes", name) is None:
                self.put_resource(
                    "",
                    "v1",
                    "nodes",
                    {
                        "kind": "Node",
                        "metadata": {
                            "name": name,
                            "labels": {"node-role.kubernetes.io/control-plane": "", "kubernetes.io/hostname": name},
                        },
                        "spec": {"podCIDR": f"10.244.{i}.0/24", "unschedulable": False},
                        "status": {
                            "capacity": {"cpu": "4", "memory": "8192Mi", "pods": "110"},
                            "allocatable": {"cpu": "3800m", "memory": "7680Mi", "pods": "110"},
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "nodeInfo": {"kubeletVersion": self.git_version, "architecture": "amd64"},
                        },
                    },
                )
        for i in range(1, 17):
            name = f"worker-{i}"
            if self.get_resource("", "v1", "nodes", name) is None:
                self.put_resource(
                    "",
                    "v1",
                    "nodes",
                    {
                        "kind": "Node",
                        "metadata": {
                            "name": name,
                            "labels": {"node-role.kubernetes.io/worker": "", "kubernetes.io/hostname": name},
                        },
                        "spec": {"podCIDR": f"10.244.{10 + i}.0/24", "unschedulable": False},
                        "status": {
                            "capacity": {"cpu": "8", "memory": "16384Mi", "pods": "110"},
                            "allocatable": {"cpu": "7600m", "memory": "15360Mi", "pods": "110"},
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "nodeInfo": {"kubeletVersion": self.git_version, "architecture": "amd64"},
                        },
                    },
                )

        remaining = max(0, total_objects - self.total_object_count())
        if remaining > 0:
            n_events = int(remaining * 0.25)
            n_cms = int(remaining * 0.12)
            n_secrets = int(remaining * 0.08)
            n_deploys = int(remaining * 0.05)
            n_rs = int(remaining * 0.05)
            n_svcs = int(remaining * 0.025)
            n_eps = int(remaining * 0.025)
            n_pods = remaining - (n_events + n_cms + n_secrets + n_deploys + n_rs + n_svcs + n_eps)

            nodes_pool = [f"worker-{i}" for i in range(17)]
            phases = (["Running"] * 16) + (["Succeeded"] * 2) + ["Pending", "Failed"]
            cm_payload = "x" * 160

            # Bulk insert directly under lock to seed 5,200 objects in < 0.2s
            with self._lock:
                def _fast_insert(group: str, version: str, plural: str, obj: dict[str, Any], ns: str) -> None:
                    key = (group, version, plural)
                    api_ver = version if not group else f"{group}/{version}"
                    obj["apiVersion"] = api_ver
                    meta = obj["metadata"]
                    meta["namespace"] = ns
                    meta["uid"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{api_ver}/{plural}/{ns}/{meta['name']}"))
                    meta["creationTimestamp"] = "2026-12-25T09:00:00Z"
                    self._rv_counter += 1
                    meta["resourceVersion"] = str(self._rv_counter)
                    if include_managed_fields:
                        self._attach_bloat(obj)
                    self._store.setdefault(key, {})[(ns, meta["name"])] = obj

                for i in range(n_pods):
                    ns = high_load_ns[i % len(high_load_ns)]
                    phase = phases[i % len(phases)]
                    node = nodes_pool[i % len(nodes_pool)]
                    _fast_insert(
                        "",
                        "v1",
                        "pods",
                        {
                            "kind": "Pod",
                            "metadata": {
                                "name": f"load-pod-{i:05d}",
                                "labels": {"app": f"svc-{i % 40}", "tier": "backend", "env": ns},
                            },
                            "spec": {
                                "nodeName": node,
                                "restartPolicy": "Always",
                                "containers": [
                                    {
                                        "name": "app",
                                        "image": "nginx:1.27-alpine",
                                        "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                                        "resources": {
                                            "requests": {"cpu": "50m", "memory": "64Mi"},
                                            "limits": {"cpu": "250m", "memory": "256Mi"},
                                        },
                                    }
                                ],
                            },
                            "status": {
                                "phase": phase,
                                "podIP": f"10.244.{(i // 250) % 250}.{(i % 250) + 1}",
                                "hostIP": f"10.0.0.{(i % 20) + 10}",
                                "qosClass": "Burstable",
                                "containerStatuses": [
                                    {
                                        "name": "app",
                                        "ready": phase == "Running",
                                        "restartCount": 3 if phase == "Failed" else 0,
                                        "image": "nginx:1.27-alpine",
                                        "state": (
                                            {"running": {"startedAt": "2026-12-25T09:01:00Z"}}
                                            if phase == "Running"
                                            else {"waiting": {"reason": "CrashLoopBackOff"}}
                                            if phase == "Failed"
                                            else {"terminated": {"exitCode": 0, "reason": "Completed"}}
                                        ),
                                    }
                                ],
                            },
                        },
                        ns,
                    )

                for i in range(n_events):
                    ns = high_load_ns[i % len(high_load_ns)]
                    is_warn = (i % 7) == 0
                    _fast_insert(
                        "",
                        "v1",
                        "events",
                        {
                            "kind": "Event",
                            "metadata": {"name": f"load-event-{i:05d}", "labels": {"env": ns}},
                            "type": "Warning" if is_warn else "Normal",
                            "reason": "BackOff" if is_warn else "Pulled",
                            "message": f"Event message #{i} for load-pod-{i % max(n_pods, 1):05d}",
                            "count": (i % 5) + 1,
                            "firstTimestamp": "2026-12-25T09:05:00Z",
                            "lastTimestamp": "2026-12-25T09:55:00Z",
                            "source": {"component": "kubelet", "host": nodes_pool[i % len(nodes_pool)]},
                            "involvedObject": {
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "name": f"load-pod-{i % max(n_pods, 1):05d}",
                                "namespace": ns,
                            },
                        },
                        ns,
                    )

                for i in range(n_cms):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "",
                        "v1",
                        "configmaps",
                        {
                            "kind": "ConfigMap",
                            "metadata": {"name": f"load-cm-{i:05d}", "labels": {"env": ns}},
                            "data": {"k1": cm_payload, "k2": cm_payload, "k3": f"value-{i}"},
                        },
                        ns,
                    )

                for i in range(n_secrets):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "",
                        "v1",
                        "secrets",
                        {
                            "kind": "Secret",
                            "metadata": {"name": f"load-secret-{i:05d}", "labels": {"env": ns}},
                            "type": "Opaque",
                            "data": {"token": base64.b64encode(f"secret-val-{i}".encode()).decode("ascii")},
                        },
                        ns,
                    )

                for i in range(n_deploys):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "apps",
                        "v1",
                        "deployments",
                        {
                            "kind": "Deployment",
                            "metadata": {"name": f"load-deploy-{i:05d}", "labels": {"app": f"svc-{i % 40}", "env": ns}},
                            "spec": {
                                "replicas": 2,
                                "selector": {"matchLabels": {"app": f"svc-{i % 40}"}},
                                "template": {
                                    "metadata": {"labels": {"app": f"svc-{i % 40}"}},
                                    "spec": {"containers": [{"name": "app", "image": "nginx:1.27-alpine"}]},
                                },
                            },
                            "status": {"replicas": 2, "readyReplicas": 2, "availableReplicas": 2, "updatedReplicas": 2},
                        },
                        ns,
                    )

                for i in range(n_rs):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "apps",
                        "v1",
                        "replicasets",
                        {
                            "kind": "ReplicaSet",
                            "metadata": {"name": f"load-rs-{i:05d}", "labels": {"app": f"svc-{i % 40}", "env": ns}},
                            "spec": {
                                "replicas": 2,
                                "selector": {"matchLabels": {"app": f"svc-{i % 40}"}},
                                "template": {
                                    "metadata": {"labels": {"app": f"svc-{i % 40}"}},
                                    "spec": {"containers": [{"name": "app", "image": "nginx:1.27-alpine"}]},
                                },
                            },
                            "status": {"replicas": 2, "readyReplicas": 2, "availableReplicas": 2},
                        },
                        ns,
                    )

                for i in range(n_svcs):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "",
                        "v1",
                        "services",
                        {
                            "kind": "Service",
                            "metadata": {"name": f"load-svc-{i:05d}", "labels": {"app": f"svc-{i % 40}", "env": ns}},
                            "spec": {
                                "type": "ClusterIP",
                                "clusterIP": f"10.96.{(i // 250) + 1}.{(i % 250) + 1}",
                                "selector": {"app": f"svc-{i % 40}"},
                                "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                            },
                        },
                        ns,
                    )

                for i in range(n_eps):
                    ns = high_load_ns[i % len(high_load_ns)]
                    _fast_insert(
                        "",
                        "v1",
                        "endpoints",
                        {
                            "kind": "Endpoints",
                            "metadata": {"name": f"load-svc-{i:05d}", "labels": {"env": ns}},
                            "subsets": [{"addresses": [{"ip": f"10.244.1.{(i % 250) + 1}"}], "ports": [{"port": 8080}]}],
                        },
                        ns,
                    )

        if include_managed_fields:
            with self._lock:
                for bucket in self._store.values():
                    for obj in bucket.values():
                        if "managedFields" not in (obj.get("metadata") or {}):
                            self._attach_bloat(obj)

        return self.total_object_count()

    # ---- Discovery Payload Builders ----

    def _build_version_info(self) -> dict[str, str]:
        m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(.*)$", self.git_version)
        major = m.group(1) if m else "1"
        minor = m.group(2) if m else "31"
        return {
            "major": major,
            "minor": minor,
            "gitVersion": self.git_version,
            "gitCommit": "abcdef0123456789",
            "gitTreeState": "clean",
            "buildDate": "2026-12-25T00:00:00Z",
            "goVersion": "go1.23.4",
            "compiler": "gc",
            "platform": "linux/amd64",
        }

    def _active_specs(self) -> list[ResourceSpec]:
        with self._lock:
            return [s for k, s in self._specs.items() if k not in self._disabled_keys]

    def _build_root_paths(self) -> dict[str, Any]:
        paths = {
            "/api",
            "/api/v1",
            "/apis",
            "/openapi/v2",
            "/openapi/v3",
            "/version",
            "/healthz",
            "/livez",
            "/readyz",
        }
        for spec in self._active_specs():
            if spec.group:
                paths.add(f"/apis/{spec.group}")
                paths.add(f"/apis/{spec.group}/{spec.version}")
        if self.distribution_hints.get("openshift"):
            paths.add("/apis/project.openshift.io")
            paths.add("/apis/project.openshift.io/v1")
        for extra in self.distribution_hints.get("extra_root_paths") or []:
            paths.add(extra)
        return {"paths": sorted(paths)}

    def _build_api_group_list(self) -> dict[str, Any]:
        groups_map: dict[str, list[str]] = {}
        for spec in self._active_specs():
            if not spec.group:
                continue
            vers = groups_map.setdefault(spec.group, [])
            if spec.version not in vers:
                vers.append(spec.version)
        if self.distribution_hints.get("openshift"):
            groups_map.setdefault("project.openshift.io", ["v1"])

        groups_out: list[dict[str, Any]] = []
        for grp in sorted(groups_map.keys()):
            vers = groups_map[grp]
            ver_objs = [{"groupVersion": f"{grp}/{v}", "version": v} for v in vers]
            groups_out.append(
                {
                    "name": grp,
                    "versions": ver_objs,
                    "preferredVersion": ver_objs[0],
                }
            )
        return {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups_out}

    def _build_api_group(self, group: str) -> dict[str, Any] | None:
        all_groups = self._build_api_group_list()["groups"]
        for entry in all_groups:
            if entry["name"] == group:
                return {"kind": "APIGroup", "apiVersion": "v1", **entry}
        return None

    def _build_api_resource_list(self, group: str, version: str) -> dict[str, Any] | None:
        matching = [s for s in self._active_specs() if s.group == group and s.version == version]
        if not matching:
            if group == "project.openshift.io" and version == "v1" and self.distribution_hints.get("openshift"):
                return {
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "project.openshift.io/v1",
                    "resources": [
                        {
                            "name": "projects",
                            "singularName": "project",
                            "namespaced": False,
                            "kind": "Project",
                            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
                        }
                    ],
                }
            return None

        resources: list[dict[str, Any]] = []
        for s in matching:
            resources.append(
                {
                    "name": s.plural,
                    "singularName": s.resolved_singular,
                    "namespaced": s.namespaced,
                    "kind": s.kind,
                    "verbs": list(s.verbs),
                }
            )
        for sub in SUBRESOURCE_DISCOVERY.get((group, version), []):
            resources.append(dict(sub))
        gv = version if not group else f"{group}/{version}"
        return {
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": gv,
            "resources": resources,
        }

    def _build_openapi_v3_index(self) -> dict[str, Any]:
        gvs: set[tuple[str, str]] = set()
        for spec in self._active_specs():
            gvs.add((spec.group, spec.version))
        if self.distribution_hints.get("openshift"):
            gvs.add(("project.openshift.io", "v1"))
        paths: dict[str, dict[str, str]] = {}
        for group, version in sorted(gvs):
            rel = f"api/{version}" if not group else f"apis/{group}/{version}"
            paths[rel] = {"serverRelativeURL": f"/openapi/v3/{rel}"}
        return {"paths": paths}

    def _build_openapi_v3_document(self, group: str, version: str) -> dict[str, Any] | None:
        matching = [s for s in self._active_specs() if s.group == group and s.version == version]
        kinds: list[str] = []
        seen: set[str] = set()
        for spec in matching:
            if spec.kind not in seen:
                seen.add(spec.kind)
                kinds.append(spec.kind)
        if not kinds and group == "project.openshift.io" and version == "v1" and self.distribution_hints.get("openshift"):
            kinds.append("Project")
        if not kinds:
            return None

        prefix = "io.k8s.api.core" if not group else f"io.k8s.api.{group}"
        schemas: dict[str, Any] = {}
        for kind in kinds:
            schemas[f"{prefix}.{version}.{kind}"] = {
                "type": "object",
                "x-kubernetes-preserve-unknown-fields": True,
                "x-kubernetes-group-version-kind": [
                    {"group": group, "version": version, "kind": kind}
                ],
            }
        return {
            "openapi": "3.0.0",
            "info": {
                "title": "Kubernetes",
                "version": self.git_version,
            },
            "paths": {},
            "components": {
                "schemas": schemas,
            },
        }

    # ---- RBAC Evaluators ----

    def _evaluate_ssar(self, req_body: dict[str, Any]) -> dict[str, Any]:
        spec = req_body.get("spec") or {}
        attrs = spec.get("resourceAttributes") or {}
        verb = attrs.get("verb", "")
        resource = attrs.get("resource", "")
        ns = attrs.get("namespace", "")
        group = attrs.get("group", "")

        with self._lock:
            is_admin = self._rbac_is_admin
            global_watch = self._rbac_global_watch
            forbid_list_ns = self._rbac_forbid_list_namespaces
            rules = self._rbac_allowed_rules

        reason = ""
        if ns == "kube-system" and resource == "*" and verb == "create":
            allowed = is_admin
        elif not ns and resource == "*" and verb == "watch":
            allowed = global_watch
        elif forbid_list_ns and group == "" and resource == "namespaces" and verb in ("list", "watch"):
            allowed = False
            reason = "namespaces list/watch forbidden"
        elif rules is not None:
            allowed = False
            for rule in rules:
                r_verbs = rule.get("verbs", [])
                r_groups = rule.get("apiGroups", [])
                r_res = rule.get("resources", [])
                if ("*" in r_verbs or verb in r_verbs) and ("*" in r_groups or group in r_groups) and ("*" in r_res or resource in r_res):
                    allowed = True
                    break
        else:
            allowed = is_admin or verb in ("get", "list", "watch")

        if not allowed and not reason:
            reason = "RBAC denied"

        return {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "metadata": {"creationTimestamp": None},
            "spec": spec,
            "status": {"allowed": allowed, "denied": not allowed, "reason": "" if allowed else reason},
        }

    def _evaluate_ssrr(self, req_body: dict[str, Any]) -> dict[str, Any]:
        spec = req_body.get("spec") or {}
        with self._lock:
            if self._rbac_allowed_rules is not None:
                rules = copy.deepcopy(self._rbac_allowed_rules)
            else:
                rules = [{"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"]}]
            incomplete = self._rbac_incomplete
        return {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectRulesReview",
            "metadata": {"creationTimestamp": None},
            "spec": spec,
            "status": {
                "resourceRules": rules,
                "nonResourceRules": [],
                "incomplete": incomplete,
            },
        }

    # ---- Prometheus Service Proxy Evaluator ----

    def _handle_prometheus_query(
        self,
        is_range: bool,
        params: dict[str, list[str]],
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            mode = self._prometheus_mode
            if mode == "flaky_500":
                self._prometheus_flaky_seen += 1
                if self._prometheus_flaky_seen <= self._prometheus_fail_count:
                    return 500, {
                        "status": "error",
                        "errorType": "internal",
                        "error": f"injected flaky 500 ({self._prometheus_flaky_seen}/{self._prometheus_fail_count})",
                    }
                effective_mode = "ok"
            else:
                effective_mode = mode

        if effective_mode == "http_400":
            return 400, {
                "status": "error",
                "errorType": "bad_data",
                "error": "invalid parameter 'query': injected 400 parse error",
            }
        if effective_mode == "http_403":
            return 403, _k8s_status(403, "Forbidden", "services/proxy is forbidden")
        if effective_mode == "http_500":
            return 500, {
                "status": "error",
                "errorType": "internal",
                "error": "injected 500 internal prometheus error",
            }

        query = (params.get("query") or [""])[0]
        now = int(time.time())
        try:
            end_ts = int(float((params.get("end") or [str(now)])[0]))
        except ValueError:
            end_ts = now
        try:
            start_ts = int(float((params.get("start") or [str(end_ts - 3600)])[0]))
        except ValueError:
            start_ts = end_ts - 3600
        try:
            step = max(1, int(float((params.get("step") or ["60"])[0])))
        except ValueError:
            step = 60

        timestamps = list(range(start_ts, end_ts + 1, step))
        if not timestamps:
            timestamps = [end_ts]
        if len(timestamps) > 120:
            # Downsample cleanly to keep payload crisp
            stride = max(1, len(timestamps) // 60)
            timestamps = timestamps[::stride]

        over_limit = effective_mode == "over_limit"
        series = self._classify_promql_series(query, over_limit=over_limit)

        if is_range:
            result = []
            for metric_labels, base_val in series:
                values = [
                    [ts, f"{base_val * (1.0 + 0.02 * ((idx % 5) - 2)):.4f}".rstrip("0").rstrip(".")]
                    for idx, ts in enumerate(timestamps)
                ]
                result.append({"metric": metric_labels, "values": values})
            return 200, {"status": "success", "data": {"resultType": "matrix", "result": result}}
        else:
            instant_ts = end_ts
            result = [
                {"metric": metric_labels, "value": [instant_ts, f"{base_val:.4f}".rstrip("0").rstrip(".")]}
                for metric_labels, base_val in series
            ]
            return 200, {"status": "success", "data": {"resultType": "vector", "result": result}}

    def _classify_promql_series(
        self,
        query: str,
        over_limit: bool = False,
    ) -> list[tuple[dict[str, str], float]]:
        q = query or ""
        ql = q.lower()

        # Extract common label matchers from PromQL for accurate metric labeling
        m_pod = re.search(r'pod=~?"([^"]+)"', q)
        m_ns = re.search(r'namespace=~?"([^"]+)"', q)
        m_pvc = re.search(r'persistentvolumeclaim=~?"([^"]+)"', q)
        m_ing = re.search(r'ingress=~?"([^"]+)"', q)
        m_cont = re.search(r'container=~?"([^"]+)"', q)

        # 1. PersistentVolumeClaim metrics
        if "kubelet_volume_stats" in ql or "persistentvolumeclaim" in ql:
            pvc_name = m_pvc.group(1).split("|")[0] if m_pvc else "data-pvc"
            ns_name = m_ns.group(1).split("|")[0] if m_ns else "default"
            val = 10.7e9 if "capacity" in ql else 3.22e9
            return [({"persistentvolumeclaim": pvc_name, "namespace": ns_name}, val)]

        # 2. Ingress metrics
        if "nginx_ingress_controller" in ql or "ingress" in ql:
            ing_name = m_ing.group(1).split("|")[0] if m_ing else "web-ingress"
            ns_name = m_ns.group(1).split("|")[0] if m_ns else "default"
            if "duration" in ql:
                val = 0.045 if "request" in ql else 0.038
            elif "5" in q:
                val = 120.0
            else:
                val = 48000.0
            return [({"ingress": ing_name, "namespace": ns_name}, val)]

        # 3. Resource limits / requests / capacity / allocatable
        if "kube_pod_container_resource_limits" in ql:
            is_mem = "memory" in ql
            if over_limit:
                val = 24.0e9 if is_mem else 12.0
            else:
                val = 6.0e9 if is_mem else 4.0
            if m_pod:
                pods = [p for p in m_pod.group(1).split("|") if p][:5]
                return [({"pod": p}, (5.12e8 if is_mem else 0.5) if not over_limit else val) for p in pods]
            return [({"component": "cluster"}, val)]

        if "kube_pod_container_resource_requests" in ql:
            is_mem = "memory" in ql
            if m_pod:
                pods = [p for p in m_pod.group(1).split("|") if p][:5]
                return [({"pod": p}, 1.28e8 if is_mem else 0.1) for p in pods]
            return [({"component": "cluster"}, 4.0e9 if is_mem else 2.0)]

        if "kube_node_status_allocatable" in ql:
            if "memory" in ql:
                val = 15.5e9
            elif "pod" in ql:
                val = 220.0
            else:
                val = 7.6
            if "by (" in ql and any(k in ql for k in ("node", "instance")):
                nodes = [n["metadata"]["name"] for n in self.list_resources("", "v1", "nodes")][:5] or ["worker-0"]
                label_k = "kubernetes_node" if "kubernetes_node" in ql else ("instance" if "instance" in ql else "node")
                return [({label_k: n}, val / max(len(nodes), 1)) for n in nodes]
            return [({"component": "cluster"}, val)]

        if "kube_node_status_capacity" in ql:
            if "memory" in ql:
                val = 16.0e9
            elif "pod" in ql:
                val = 220.0
            else:
                val = 8.0
            if "by (" in ql and any(k in ql for k in ("node", "instance")):
                nodes = [n["metadata"]["name"] for n in self.list_resources("", "v1", "nodes")][:5] or ["worker-0"]
                label_k = "kubernetes_node" if "kubernetes_node" in ql else ("instance" if "instance" in ql else "node")
                return [({label_k: n}, val / max(len(nodes), 1)) for n in nodes]
            return [({"component": "cluster"}, val)]

        # 4. Container / Pod / Workload / Namespace metrics
        if "by (container)" in ql or m_cont:
            cname = m_cont.group(1).split("|")[0] if m_cont else "app"
            val = 1.34e8 if "memory" in ql else (2.5e7 if "fs_" in ql else 0.15)
            return [({"container": cname}, val)]

        if m_pod or "by (pod)" in ql:
            pods = [p for p in (m_pod.group(1).split("|") if m_pod else ["web-app-0"]) if p][:5]
            if "network_receive" in ql:
                val = 12500.0
            elif "network_transmit" in ql:
                val = 9800.0
            elif "fs_usage" in ql:
                val = 2.5e7
            elif "fs_" in ql:
                val = 4096.0
            elif "memory" in ql:
                val = 1.34e8
            else:
                val = 0.15
            return [({"pod": p}, val) for p in pods]

        if "by (namespace)" in ql or (m_ns and "container_" in ql):
            ns_name = m_ns.group(1).split("|")[0] if m_ns else "default"
            val = 5.36e8 if "memory" in ql else 0.45
            return [({"namespace": ns_name}, val)]

        # 5. Node / Cluster Overview metrics
        if "node_filesystem" in ql:
            val = 5.36e10 if "size" in ql else 1.6e10
            nodes = [n["metadata"]["name"] for n in self.list_resources("", "v1", "nodes")][:5] or ["worker-0"]
            return [({"node": n}, val) for n in nodes]

        if "kubelet_running_pod" in ql:
            return [({"component": "cluster"}, 18.0)]

        if "memory" in ql:
            val = 3.2e9
        elif "cpu" in ql:
            val = 1.4
        else:
            val = 1.0

        if "by (" in ql and any(k in ql for k in ("kubernetes_node", "node", "instance")):
            nodes = [n["metadata"]["name"] for n in self.list_resources("", "v1", "nodes")][:5] or ["worker-0"]
            label_k = "kubernetes_node" if "kubernetes_node" in ql else ("instance" if "instance" in ql else "node")
            return [({label_k: n}, val / max(len(nodes), 1)) for n in nodes]
        return [({"component": "cluster"}, val)]


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------


def _k8s_status(code: int, reason: str, message: str, status: str = "Failure") -> dict[str, Any]:
    return {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": status,
        "message": message,
        "reason": reason,
        "code": code,
    }


class _MockK8sRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy stderr logging during test runs
        return

    @property
    def mock(self) -> MockK8sServer:
        return self.server.mock_server  # type: ignore[attr-defined]

    def _read_body(self) -> bytes:
        cl = self.headers.get("Content-Length")
        if cl:
            try:
                return self.rfile.read(int(cl))
            except ValueError:
                return b""
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            buf = bytearray()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                if not size_str:
                    break
                chunk_len = int(size_str, 16)
                if chunk_len == 0:
                    self.rfile.readline()
                    break
                buf.extend(self.rfile.read(chunk_len))
                self.rfile.readline()
            return bytes(buf)
        return b""

    def _send_json(
        self,
        status_code: int,
        payload: Any,
        method: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.mock._record_request(method, path, query, dict(self.headers.items()), req_body, status_code)
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(raw)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass
        self.close_connection = True

    def _send_text(
        self,
        status_code: int,
        text: str,
        method: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        raw = text.encode("utf-8")
        self.mock._record_request(method, path, query, dict(self.headers.items()), req_body, status_code)
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(raw)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass
        self.close_connection = True

    def _send_bytes(
        self,
        status_code: int,
        raw: bytes,
        content_type: str,
        method: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        self.mock._record_request(method, path, query, dict(self.headers.items()), req_body, status_code)
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(raw)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass
        self.close_connection = True

    def _decode_request_object(
        self,
        req_body: bytes,
        expected_kind: str = "",
    ) -> tuple[Any, str | None]:
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype == "application/vnd.kubernetes.protobuf":
            if not req_body:
                return None, "Invalid protobuf: empty body"
            try:
                return decode_k8s_protobuf(req_body, expected_kind=expected_kind), None
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"Invalid protobuf: {exc}"
        try:
            return (json.loads(req_body.decode("utf-8")) if req_body else {}), None
        except Exception as exc:
            return None, f"Invalid JSON: {exc}"

    def _check_auth(self, method: str, path: str, query: str, req_body: bytes) -> bool:
        if not self.mock.require_auth and self.mock.basic_auth is None:
            return True
        auth_hdr = self.headers.get("Authorization", "")
        if self.mock.basic_auth is not None:
            u, p = self.mock.basic_auth
            expected = "Basic " + base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
            if auth_hdr == expected:
                return True
        if auth_hdr == f"Bearer {self.mock.token}":
            return True
        if self.mock.require_auth or self.mock.basic_auth is not None:
            self._send_json(
                401,
                _k8s_status(401, "Unauthorized", "Unauthorized"),
                method,
                path,
                query,
                req_body,
            )
            return False
        return True

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path or "/"
        query = parsed.query or ""
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        req_body = self._read_body() if method in ("POST", "PUT", "PATCH", "DELETE") else b""

        if not self._check_auth(method, path, query, req_body):
            return

        # 1. Health & Discovery root endpoints
        if path in ("/healthz", "/livez", "/readyz"):
            self._send_text(200, "ok", method, path, query, req_body)
            return
        if path == "/" and method == "GET":
            self._send_json(200, self.mock._build_root_paths(), method, path, query, req_body)
            return
        if path == "/version" and method == "GET":
            self._send_json(200, self.mock._build_version_info(), method, path, query, req_body)
            return
        if path == "/api" and method == "GET":
            self._send_json(
                200,
                {
                    "kind": "APIVersions",
                    "versions": ["v1"],
                    "serverAddressByClientCIDRs": [
                        {"clientCIDR": "0.0.0.0/0", "serverAddress": f"127.0.0.1:{self.mock.port}"}
                    ],
                },
                method,
                path,
                query,
                req_body,
            )
            return
        if path == "/api/v1" and method == "GET":
            res_list = self.mock._build_api_resource_list("", "v1")
            self._send_json(200, res_list, method, path, query, req_body)
            return
        if path == "/apis" and method == "GET":
            self._send_json(200, self.mock._build_api_group_list(), method, path, query, req_body)
            return
        if path == "/openapi/v3" and method in ("GET", "HEAD"):
            self._send_json(200, self.mock._build_openapi_v3_index(), method, path, query, req_body)
            return
        if path.startswith("/openapi/v3/") and method in ("GET", "HEAD"):
            oa_segs = [urllib.parse.unquote(s) for s in path[len("/openapi/v3/") :].strip("/").split("/") if s]
            oa_doc: dict[str, Any] | None = None
            if oa_segs == ["api", "v1"]:
                oa_doc = self.mock._build_openapi_v3_document("", "v1")
            elif len(oa_segs) == 3 and oa_segs[0] == "apis":
                oa_doc = self.mock._build_openapi_v3_document(oa_segs[1], oa_segs[2])
            if oa_doc is None:
                self._send_json(404, _k8s_status(404, "NotFound", f"OpenAPI v3 schema {path!r} not found"), method, path, query, req_body)
            else:
                self._send_json(200, oa_doc, method, path, query, req_body)
            return
        if path == "/openapi/v2" and method in ("GET", "HEAD"):
            accept_hdr = self.headers.get("Accept", "").lower()
            if "protobuf" in accept_hdr:
                self._send_bytes(200, b"\x0a\x032.0", "application/octet-stream", method, path, query, req_body)
            else:
                self._send_json(
                    200,
                    {
                        "swagger": "2.0",
                        "info": {"title": "Kubernetes", "version": self.mock.git_version},
                        "paths": {},
                        "definitions": {},
                    },
                    method,
                    path,
                    query,
                    req_body,
                )
            return

        # 2. Mock Prometheus Service Proxy
        m_prom = re.match(
            r"^/api/v1/namespaces/([^/]+)/services/([^/]+)/proxy(.*)/api/v1/(query_range|query)$",
            path,
        )
        if m_prom and method in ("GET", "POST"):
            is_range = m_prom.group(4) == "query_range"
            merged_params: dict[str, list[str]] = {k: list(v) for k, v in params.items()}
            ctype = self.headers.get("Content-Type", "")
            if req_body:
                if "multipart/form-data" in ctype.lower():
                    for k, v in _parse_multipart_form_data(ctype, req_body).items():
                        merged_params[k] = v
                elif "application/x-www-form-urlencoded" in ctype.lower():
                    for k, v in urllib.parse.parse_qs(req_body.decode("utf-8", errors="replace"), keep_blank_values=True).items():
                        merged_params[k] = v
                elif "application/json" in ctype.lower():
                    try:
                        parsed_j = json.loads(req_body.decode("utf-8"))
                        if isinstance(parsed_j, dict):
                            for k, v in parsed_j.items():
                                merged_params[str(k)] = [str(v)]
                    except Exception:
                        pass
            status, payload = self.mock._handle_prometheus_query(is_range, merged_params)
            self._send_json(status, payload, method, path, query, req_body)
            return

        # 3. Parse core (/api/v1/...) vs named group (/apis/{group}/{version}/...)
        segs = [urllib.parse.unquote(s) for s in path.strip("/").split("/") if s]

        if len(segs) == 2 and segs[0] == "apis" and method == "GET":
            grp = self.mock._build_api_group(segs[1])
            if grp is None:
                self._send_json(404, _k8s_status(404, "NotFound", f"API group {segs[1]!r} not found"), method, path, query, req_body)
            else:
                self._send_json(200, grp, method, path, query, req_body)
            return

        if len(segs) == 3 and segs[0] == "apis" and method == "GET":
            res_list = self.mock._build_api_resource_list(segs[1], segs[2])
            if res_list is None:
                self._send_json(404, _k8s_status(404, "NotFound", f"API groupVersion {segs[1]}/{segs[2]} not found"), method, path, query, req_body)
            else:
                self._send_json(200, res_list, method, path, query, req_body)
            return

        if len(segs) >= 3 and segs[0] == "api" and segs[1] == "v1":
            group, version, rest = "", "v1", segs[2:]
        elif len(segs) >= 4 and segs[0] == "apis":
            group, version, rest = segs[1], segs[2], segs[3:]
        else:
            self._send_json(404, _k8s_status(404, "NotFound", f"Unknown path {path}"), method, path, query, req_body)
            return

        # Extract optional namespace, plural, name, subresource
        namespace: str | None = None
        if len(rest) >= 3 and rest[0] == "namespaces" and not (len(rest) == 3 and rest[2] in ("status", "finalize")):
            namespace = rest[1]
            rest = rest[2:]

        if not rest:
            self._send_json(404, _k8s_status(404, "NotFound", f"Missing resource in {path}"), method, path, query, req_body)
            return

        plural = rest[0]
        name = rest[1] if len(rest) >= 2 else None
        subresource = rest[2] if len(rest) >= 3 else None

        # 4. Special RBAC create-only reviews
        if group == "authorization.k8s.io" and version == "v1" and method == "POST":
            if plural in ("selfsubjectaccessreviews", "selfsubjectrulesreviews"):
                try:
                    payload = json.loads(req_body.decode("utf-8")) if req_body else {}
                except Exception as exc:
                    self._send_json(400, _k8s_status(400, "BadRequest", f"Invalid JSON: {exc}"), method, path, query, req_body)
                    return
                if not isinstance(payload, dict):
                    self._send_json(
                        400,
                        _k8s_status(400, "BadRequest", f"Review body must be a JSON object, got {type(payload).__name__}"),
                        method,
                        path,
                        query,
                        req_body,
                    )
                    return
                if plural == "selfsubjectaccessreviews":
                    self._send_json(201, self.mock._evaluate_ssar(payload), method, path, query, req_body)
                    return
                self._send_json(201, self.mock._evaluate_ssrr(payload), method, path, query, req_body)
                return

        # 5. Check resource discovery / disabled fallback versions
        key = (group, version, plural)
        with self.mock._lock:
            is_disabled = key in self.mock._disabled_keys
            spec = self.mock._specs.get(key)
        if is_disabled or spec is None:
            self._send_json(
                404,
                _k8s_status(404, "NotFound", f"the server could not find the requested resource ({group}/{version}/{plural})"),
                method,
                path,
                query,
                req_body,
            )
            return

        # 6. Subresource routing
        if subresource is not None and name is not None:
            if subresource == "scale":
                self._handle_scale(method, key, namespace, name, path, query, req_body)
                return
            if subresource == "eviction" and plural == "pods" and method == "POST":
                self._handle_eviction(namespace, name, path, query, req_body)
                return
            if subresource == "log" and plural == "pods" and method == "GET":
                self._handle_pod_log(namespace or "default", name, params, path, query, req_body)
                return
            if subresource in ("exec", "attach", "portforward"):
                self._handle_stream_subresource(method, subresource, namespace or "default", name, params, path, query, req_body)
                return
            if subresource == "status":
                # Allow PUT/PATCH on /status to update object status
                pass
            else:
                self._send_json(404, _k8s_status(404, "NotFound", f"Unknown subresource {subresource!r}"), method, path, query, req_body)
                return

        # 7. Namespace listing RBAC 403 injection
        if (
            group == ""
            and version == "v1"
            and plural == "namespaces"
            and name is None
            and method == "GET"
            and self.mock._rbac_forbid_list_namespaces
        ):
            self._send_json(
                403,
                _k8s_status(
                    403,
                    "Forbidden",
                    'namespaces is forbidden: User "test-user" cannot list resource "namespaces" in API group "" at the cluster scope',
                ),
                method,
                path,
                query,
                req_body,
            )
            return

        # 8. Watch NDJSON streaming (?watch=true or ?watch=1)
        watch_flag = (params.get("watch") or [""])[0].lower()
        if method == "GET" and name is None and watch_flag in ("true", "1", "yes"):
            self._handle_watch(key, spec, namespace, params, path, query, req_body)
            return

        # 9. Standard CRUD + Patch
        if method == "GET":
            if name is None:
                lbl_sel = (params.get("labelSelector") or [None])[0]
                fld_sel = (params.get("fieldSelector") or [None])[0]
                items = self.mock.list_resources(
                    group,
                    version,
                    plural,
                    namespace=namespace,
                    label_selector=lbl_sel,
                    field_selector=fld_sel,
                )
                envelope = {
                    "apiVersion": spec.api_version,
                    "kind": spec.resolved_list_kind,
                    "metadata": {"resourceVersion": self.mock.current_rv()},
                    "items": items,
                }
                self._send_json(200, envelope, method, path, query, req_body)
                return
            else:
                obj = self.mock.get_resource(group, version, plural, name, namespace=namespace)
                if obj is None:
                    self._send_json(
                        404,
                        _k8s_status(404, "NotFound", f'{plural} "{name}" not found'),
                        method,
                        path,
                        query,
                        req_body,
                    )
                else:
                    self._send_json(200, obj, method, path, query, req_body)
                return

        if method == "POST" and name is None:
            body_obj, decode_err = self._decode_request_object(req_body, expected_kind=spec.kind)
            if decode_err is not None:
                self._send_json(400, _k8s_status(400, "BadRequest", decode_err), method, path, query, req_body)
                return
            if not isinstance(body_obj, dict):
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"Request body must be a JSON object, got {type(body_obj).__name__}"),
                    method,
                    path,
                    query,
                    req_body,
                )
                return
            meta = body_obj.get("metadata")
            if meta is not None and not isinstance(meta, dict):
                self._send_json(400, _k8s_status(400, "BadRequest", "metadata must be a JSON object"), method, path, query, req_body)
                return
            if group == "apiextensions.k8s.io" and plural == "customresourcedefinitions":
                created = self.mock.register_crd(body_obj, served=True)
            else:
                created = self.mock.put_resource(group, version, plural, body_obj, namespace=namespace)
            self._send_json(201, created, method, path, query, req_body)
            return

        if method == "PUT" and name is not None:
            body_obj, decode_err = self._decode_request_object(req_body, expected_kind=spec.kind)
            if decode_err is not None:
                self._send_json(400, _k8s_status(400, "BadRequest", decode_err), method, path, query, req_body)
                return
            if not isinstance(body_obj, dict):
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"Request body must be a JSON object, got {type(body_obj).__name__}"),
                    method,
                    path,
                    query,
                    req_body,
                )
                return
            meta = body_obj.get("metadata")
            if meta is not None and not isinstance(meta, dict):
                self._send_json(400, _k8s_status(400, "BadRequest", "metadata must be a JSON object"), method, path, query, req_body)
                return
            if meta is None:
                body_obj["metadata"] = {}
            body_obj["metadata"]["name"] = name
            updated = self.mock.put_resource(group, version, plural, body_obj, namespace=namespace)
            self._send_json(200, updated, method, path, query, req_body)
            return

        if method == "PATCH" and name is not None:
            self._handle_patch(key, spec, namespace, name, path, query, req_body)
            return

        if method == "DELETE" and name is not None:
            deleted = self.mock.delete_resource(group, version, plural, name, namespace=namespace)
            if deleted is None:
                self._send_json(
                    404,
                    _k8s_status(404, "NotFound", f'{plural} "{name}" not found'),
                    method,
                    path,
                    query,
                    req_body,
                )
            else:
                self._send_json(
                    200,
                    _k8s_status(200, "", f'Deleted {plural} "{name}"', status="Success"),
                    method,
                    path,
                    query,
                    req_body,
                )
            return

        self._send_json(405, _k8s_status(405, "MethodNotAllowed", f"Unsupported {method} on {path}"), method, path, query, req_body)

    # ---- Patch Handler ----

    def _handle_patch(
        self,
        key: tuple[str, str, str],
        spec: ResourceSpec,
        namespace: str | None,
        name: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        group, version, plural = key
        ctype = self.headers.get("Content-Type", "application/strategic-merge-patch+json").split(";", 1)[0].strip().lower()
        try:
            patch_data = json.loads(req_body.decode("utf-8")) if req_body else {}
        except Exception as exc:
            self._send_json(400, _k8s_status(400, "BadRequest", f"Invalid patch JSON: {exc}"), "PATCH", path, query, req_body)
            return

        try:
            updated = self.mock.patch_resource(
                group,
                version,
                plural,
                name,
                patch_data,
                content_type=ctype,
                namespace=namespace,
            )
        except PatchError as exc:
            self._send_json(
                exc.status_code,
                _k8s_status(exc.status_code, exc.reason, exc.message),
                "PATCH",
                path,
                query,
                req_body,
            )
            return

        if updated is None:
            self._send_json(
                404,
                _k8s_status(404, "NotFound", f'{plural} "{name}" not found'),
                "PATCH",
                path,
                query,
                req_body,
            )
            return

        self._send_json(200, updated, "PATCH", path, query, req_body)

    # ---- /scale Subresource ----

    def _handle_scale(
        self,
        method: str,
        key: tuple[str, str, str],
        namespace: str | None,
        name: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        group, version, plural = key

        def _make_scale(target_obj: dict[str, Any]) -> dict[str, Any]:
            reps = int((target_obj.get("spec") or {}).get("replicas", 0))
            sel_labels = ((target_obj.get("spec") or {}).get("selector") or {}).get("matchLabels") or (
                (target_obj.get("spec") or {}).get("selector") or {}
            )
            sel_str = ",".join(f"{k}={v}" for k, v in sel_labels.items()) if isinstance(sel_labels, dict) else ""
            meta = target_obj.get("metadata") or {}
            return {
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": {
                    "name": meta.get("name", name),
                    "namespace": meta.get("namespace", namespace or ""),
                    "uid": meta.get("uid", ""),
                    "resourceVersion": meta.get("resourceVersion", "1"),
                },
                "spec": {"replicas": reps},
                "status": {"replicas": reps, "selector": sel_str},
            }

        if method == "GET":
            obj = self.mock.get_resource(group, version, plural, name, namespace=namespace)
            if obj is None:
                self._send_json(404, _k8s_status(404, "NotFound", f'{plural} "{name}" not found'), method, path, query, req_body)
                return
            self._send_json(200, _make_scale(obj), method, path, query, req_body)
            return

        if method in ("PUT", "PATCH"):
            try:
                patch_data = json.loads(req_body.decode("utf-8")) if req_body else {}
            except Exception as exc:
                self._send_json(400, _k8s_status(400, "BadRequest", f"Invalid JSON: {exc}"), method, path, query, req_body)
                return
            if method == "PUT" and not isinstance(patch_data, dict):
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"Scale PUT body must be a JSON object, got {type(patch_data).__name__}"),
                    method,
                    path,
                    query,
                    req_body,
                )
                return
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()

            resp_status = 200
            resp_payload: dict[str, Any] = {}
            with self.mock._lock:
                obj = self.mock.get_resource(group, version, plural, name, namespace=namespace)
                if obj is None:
                    resp_status = 404
                    resp_payload = _k8s_status(404, "NotFound", f'{plural} "{name}" not found')
                else:
                    scale_obj = _make_scale(obj)
                    try:
                        if method == "PUT":
                            new_scale = patch_data
                        elif ctype == "application/json-patch+json":
                            new_scale = apply_json_patch(scale_obj, patch_data)
                        else:
                            new_scale = apply_merge_patch(scale_obj, patch_data)
                    except PatchError as exc:
                        resp_status = exc.status_code
                        resp_payload = _k8s_status(exc.status_code, exc.reason, exc.message)
                    else:
                        if not isinstance(new_scale, dict):
                            resp_status = 422
                            resp_payload = _k8s_status(
                                422,
                                "Invalid",
                                f"Patched Scale object must be a JSON object, got {type(new_scale).__name__}",
                            )
                        else:
                            spec_part = new_scale.get("spec")
                            if spec_part is not None and not isinstance(spec_part, dict):
                                resp_status = 422
                                resp_payload = _k8s_status(422, "Invalid", "Scale spec must be a JSON object")
                            else:
                                try:
                                    raw_reps = (spec_part or {}).get("replicas", 0)
                                    if isinstance(raw_reps, bool):
                                        raise TypeError("bool is not a valid replica count")
                                    new_reps = int(raw_reps)
                                except (TypeError, ValueError):
                                    resp_status = 422
                                    resp_payload = _k8s_status(422, "Invalid", "Scale spec.replicas must be an integer")
                                else:
                                    obj.setdefault("spec", {})["replicas"] = new_reps
                                    st = obj.setdefault("status", {})
                                    st["replicas"] = new_reps
                                    st["readyReplicas"] = new_reps
                                    st["availableReplicas"] = new_reps
                                    if "updatedReplicas" in st:
                                        st["updatedReplicas"] = new_reps
                                    updated = self.mock.put_resource(group, version, plural, obj, namespace=namespace)
                                    resp_payload = _make_scale(updated)

            self._send_json(resp_status, resp_payload, method, path, query, req_body)
            return

        self._send_json(405, _k8s_status(405, "MethodNotAllowed", f"Unsupported {method} on /scale"), method, path, query, req_body)

    # ---- /eviction Subresource ----

    def _handle_eviction(
        self,
        namespace: str | None,
        name: str,
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        ns = namespace or "default"
        pod = self.mock.get_resource("", "v1", "pods", name, namespace=ns)
        if pod is None:
            self._send_json(404, _k8s_status(404, "NotFound", f'pods "{name}" not found'), "POST", path, query, req_body)
            return

        # Check matching PodDisruptionBudget disruptionsAllowed == 0 -> 429
        pod_labels = (pod.get("metadata") or {}).get("labels") or {}
        for pdb in self.mock.list_resources("policy", "v1", "poddisruptionbudgets", namespace=ns):
            match_labels = ((pdb.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
            if match_labels and all(pod_labels.get(k) == v for k, v in match_labels.items()):
                if (pdb.get("status") or {}).get("disruptionsAllowed") == 0:
                    self._send_json(
                        429,
                        _k8s_status(429, "TooManyRequests", "Cannot evict pod as it would violate the pod's disruption budget."),
                        "POST",
                        path,
                        query,
                        req_body,
                    )
                    return

        self.mock.delete_resource("", "v1", "pods", name, namespace=ns)
        self._send_json(
            201,
            _k8s_status(200, "", f'Evicted pod "{name}"', status="Success"),
            "POST",
            path,
            query,
            req_body,
        )

    # ---- Pod /log Subresource ----

    def _handle_pod_log(
        self,
        namespace: str,
        pod_name: str,
        params: dict[str, list[str]],
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        pod = self.mock.get_resource("", "v1", "pods", pod_name, namespace=namespace)
        if pod is None:
            self._send_json(404, _k8s_status(404, "NotFound", f'pods "{pod_name}" not found'), "GET", path, query, req_body)
            return

        containers = (pod.get("spec") or {}).get("containers") or []
        init_containers = (pod.get("spec") or {}).get("initContainers") or []
        valid_names = [c["name"] for c in containers + init_containers if "name" in c]
        container = (params.get("container") or [None])[0]
        if not container:
            container = containers[0]["name"] if containers else "app"
        elif valid_names and container not in valid_names:
            with self.mock._lock:
                has_explicit = (namespace, pod_name, container) in self.mock._pod_logs
            if not has_explicit:
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"container {container} is not valid for pod {pod_name}"),
                    "GET",
                    path,
                    query,
                    req_body,
                )
                return

        previous = (params.get("previous") or ["false"])[0].lower() in ("true", "1")
        timestamps = (params.get("timestamps") or ["false"])[0].lower() in ("true", "1")
        follow = (params.get("follow") or ["false"])[0].lower() in ("true", "1")
        since_time_raw = (params.get("sinceTime") or [None])[0]
        since_seconds_raw = (params.get("sinceSeconds") or [None])[0]
        tail_lines_raw = (params.get("tailLines") or [None])[0]
        limit_bytes_raw = (params.get("limitBytes") or [None])[0]

        with self.mock._lock:
            entry = self.mock._pod_logs.get((namespace, pod_name, container))

        if entry is None:
            if previous:
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"previous terminated container \"{container}\" in pod \"{pod_name}\" not found"),
                    "GET",
                    path,
                    query,
                    req_body,
                )
                return
            now = float(int(time.time()))
            records: list[tuple[float, str]] = [(now - 1.0, f"[{pod_name}/{container}] container running")]
        else:
            if previous:
                if entry.get("previous") is None:
                    self._send_json(
                        400,
                        _k8s_status(400, "BadRequest", f"previous terminated container \"{container}\" in pod \"{pod_name}\" not found"),
                        "GET",
                        path,
                        query,
                        req_body,
                    )
                    return
                records = list(entry["previous"])
            else:
                records = list(entry["current"])

        if since_time_raw:
            try:
                cutoff = _parse_rfc3339_epoch(since_time_raw)
                records = [(ts, line) for ts, line in records if ts >= cutoff - 1e-6]
            except ValueError:
                pass
        elif since_seconds_raw:
            try:
                cutoff = time.time() - float(since_seconds_raw)
                records = [(ts, line) for ts, line in records if ts >= cutoff - 1e-6]
            except ValueError:
                pass

        if tail_lines_raw is not None:
            try:
                tl = int(tail_lines_raw)
                if tl >= 0:
                    records = records[-tl:] if tl > 0 else []
            except ValueError:
                pass

        formatted_lines = [
            f"{_format_rfc3339_nano(ts)} {line}" if timestamps else line
            for ts, line in records
        ]
        output = ("\n".join(formatted_lines) + "\n") if formatted_lines else ""

        if limit_bytes_raw is not None:
            try:
                lb = max(0, int(limit_bytes_raw))
                output = output.encode("utf-8")[:lb].decode("utf-8", errors="ignore")
            except ValueError:
                pass

        if follow:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.mock._record_request("GET", path, query, dict(self.headers.items()), req_body, 200)
            if output:
                chunk = output.encode("utf-8")
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
            return

        self._send_text(200, output, "GET", path, query, req_body)

    # ---- Pod /exec, /attach, /portforward (with pure-stdlib RFC 6455 WebSocket upgrade) ----

    def _handle_stream_subresource(
        self,
        method: str,
        subresource: str,
        namespace: str,
        name: str,
        params: dict[str, list[str]],
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        port_nums: list[int] = []
        if subresource == "portforward":
            raw_ports = params.get("ports")
            if not raw_ports:
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", "query parameter 'ports' is required for portforward"),
                    method,
                    path,
                    query,
                    req_body,
                )
                return
            tokens = [tok.strip() for entry in raw_ports for tok in entry.split(",")]
            if not tokens or any(not tok for tok in tokens):
                self._send_json(
                    400,
                    _k8s_status(400, "BadRequest", f"invalid empty port in query parameter ports={raw_ports!r}"),
                    method,
                    path,
                    query,
                    req_body,
                )
                return
            for tok in tokens:
                try:
                    p = int(tok)
                except ValueError:
                    self._send_json(
                        400,
                        _k8s_status(400, "BadRequest", f"invalid port {tok!r}: must be an integer in 1..65535"),
                        method,
                        path,
                        query,
                        req_body,
                    )
                    return
                if p < 1 or p > 65535:
                    self._send_json(
                        400,
                        _k8s_status(400, "BadRequest", f"port {p} out of valid range 1..65535"),
                        method,
                        path,
                        query,
                        req_body,
                    )
                    return
                port_nums.append(p)

        upgrade = self.headers.get("Upgrade", "").lower()
        ws_key = self.headers.get("Sec-WebSocket-Key")
        if upgrade == "websocket" and ws_key:
            accept = base64.b64encode(hashlib.sha1((ws_key.strip() + _WS_MAGIC).encode("ascii")).digest()).decode("ascii")
            req_protos = [p.strip() for p in self.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
            default_proto = "portforward.k8s.io" if subresource == "portforward" else "v4.channel.k8s.io"
            chosen_proto = req_protos[0] if req_protos else default_proto

            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            if req_protos:
                self.send_header("Sec-WebSocket-Protocol", chosen_proto)
            self.end_headers()
            self.wfile.flush()
            self.mock._record_request(method, path, query, dict(self.headers.items()), req_body, 101)

            sock = self.connection
            sock.settimeout(2.0)
            try:
                if subresource == "portforward":
                    for idx, port_num in enumerate(port_nums):
                        data_ch = idx * 2
                        err_ch = idx * 2 + 1
                        # Data channel + Error channel initial 2-byte LE port header
                        sock.sendall(_ws_build_frame(0x2, bytes([data_ch]) + struct.pack("<H", port_num)))
                        sock.sendall(_ws_build_frame(0x2, bytes([err_ch]) + struct.pack("<H", port_num)))
                else:
                    greeting = f"connected:{subresource}:{namespace}/{name}\n".encode("utf-8")
                    sock.sendall(_ws_build_frame(0x2, b"\x01" + greeting))

                while not self.mock._stop_event.is_set():
                    frame = _ws_read_frame(sock)
                    if frame is None:
                        break
                    opcode, payload = frame
                    if opcode == 0x8:  # Close
                        if subresource != "portforward":
                            sock.sendall(_ws_build_frame(0x2, b'\x03{"status":"Success"}'))
                        sock.sendall(_ws_build_frame(0x8, b""))
                        break
                    if opcode == 0x9:  # Ping -> Pong
                        sock.sendall(_ws_build_frame(0xA, payload))
                        continue
                    if opcode in (0x1, 0x2) and payload:
                        ch = payload[0]
                        data = payload[1:]
                        if subresource == "portforward":
                            if data.startswith(b"GET "):
                                resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                                sock.sendall(_ws_build_frame(0x2, bytes([ch]) + resp))
                            else:
                                sock.sendall(_ws_build_frame(0x2, bytes([ch]) + data))
                        elif ch == 0x00:  # stdin -> echo on stdout channel 0x01
                            sock.sendall(_ws_build_frame(0x2, b"\x01" + data))
            except OSError:
                pass
            self.close_connection = True
            return

        # Non-WebSocket probe fallback (records exact params)
        self._send_json(
            200,
            {
                "status": "Success",
                "subresource": subresource,
                "namespace": namespace,
                "name": name,
                "params": params,
            },
            method,
            path,
            query,
            req_body,
        )

    # ---- Watch NDJSON Streaming Handler ----

    def _handle_watch(
        self,
        key: tuple[str, str, str],
        spec: ResourceSpec,
        namespace: str | None,
        params: dict[str, list[str]],
        path: str,
        query: str,
        req_body: bytes,
    ) -> None:
        group, version, plural = key
        injected = self.mock._pop_watch_error(plural)
        if injected is not None:
            code = injected["status_code"]
            as_http = injected["as_http_status"]
            if code == 410 and as_http is not True:
                # Default K8s 410 watch behavior: HTTP 200 chunked NDJSON in-stream ERROR Status
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-cache, private")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                self.mock._record_request("GET", path, query, dict(self.headers.items()), req_body, 200)
                err_event = {
                    "type": "ERROR",
                    "object": _k8s_status(410, "Expired", f"too old resource version ({self.mock.current_rv()})"),
                }
                line = (json.dumps(err_event, separators=(",", ":")) + "\n").encode("utf-8")
                self.wfile.write(f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                self.close_connection = True
                return
            reason_map = {410: "Expired", 401: "Unauthorized", 404: "NotFound", 500: "InternalError"}
            msg_map = {
                410: f"too old resource version ({self.mock.current_rv()})",
                401: "Unauthorized",
                404: f"the server could not find the requested resource ({plural})",
                500: "Internal error occurred",
            }
            self._send_json(
                code,
                _k8s_status(code, reason_map.get(code, "Error"), msg_map.get(code, f"Watch error {code}")),
                "GET",
                path,
                query,
                req_body,
            )
            return

        lbl_sel = (params.get("labelSelector") or [None])[0]
        fld_sel = (params.get("fieldSelector") or [None])[0]
        rv_param = (params.get("resourceVersion") or [""])[0]
        allow_bookmarks = (params.get("allowWatchBookmarks") or ["false"])[0].lower() in ("true", "1")
        try:
            timeout_secs = float((params.get("timeoutSeconds") or ["600"])[0])
        except ValueError:
            timeout_secs = 600.0

        sub = _WatchSubscription(
            key=key,
            namespace=namespace,
            label_selector=lbl_sel,
            field_selector=fld_sel,
        )
        initial_items: list[dict[str, Any]] = []
        with self.mock._lock:
            if not rv_param or rv_param == "0":
                initial_items = self.mock.list_resources(
                    group,
                    version,
                    plural,
                    namespace=namespace,
                    label_selector=lbl_sel,
                    field_selector=fld_sel,
                )
                initial_items.sort(
                    key=lambda o: (
                        int((o.get("metadata") or {}).get("resourceVersion", "0"))
                        if str((o.get("metadata") or {}).get("resourceVersion", "")).isdigit()
                        else 0,
                        (o.get("metadata") or {}).get("namespace", ""),
                        (o.get("metadata") or {}).get("name", ""),
                    )
                )
            self.mock._watches.append(sub)

        def _write_chunk(event_dict: dict[str, Any]) -> bool:
            line = (json.dumps(event_dict, separators=(",", ":")) + "\n").encode("utf-8")
            try:
                self.wfile.write(f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n")
                self.wfile.flush()
                return True
            except OSError:
                return False

        deadline = time.monotonic() + max(0.05, timeout_secs)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-cache, private")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.mock._record_request("GET", path, query, dict(self.headers.items()), req_body, 200)

            for item in initial_items:
                if not _write_chunk({"type": "ADDED", "object": item}):
                    return

            while not self.mock._stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if allow_bookmarks:
                        _write_chunk(
                            {
                                "type": "BOOKMARK",
                                "object": {
                                    "apiVersion": spec.api_version,
                                    "kind": spec.kind,
                                    "metadata": {"resourceVersion": self.mock.current_rv()},
                                },
                            }
                        )
                    break
                try:
                    evt = sub.event_queue.get(timeout=min(0.15, remaining))
                except queue.Empty:
                    continue
                if evt is None:
                    break
                if not _write_chunk(evt):
                    return

            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass
        finally:
            with self.mock._lock:
                if sub in self.mock._watches:
                    self.mock._watches.remove(sub)
            self.close_connection = True
