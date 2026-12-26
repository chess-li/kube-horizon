"""Tier 3 E2E tests: Cross-feature pairwise interactions (T3-01 through T3-24).

Shared opaque-box helpers live here to keep the three Tier 3 test modules concise
and free of duplication. Strictly Python 3.12 stdlib + ``tests.e2e.harness``.
"""

from __future__ import annotations

import base64
import copy
import gzip
import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, TypeVar

from tests.e2e.harness import IsolatedTestEnv, KubeHorizonDriver, MockK8sServer

_T = TypeVar("_T")

# Valid accesskit 0.25.2 / gpui-kit 1.1.0 normalized role names (uses role:textinput).
TEXT_INSPECT_ROLES: tuple[str, ...] = (
    "textrun",
    "label",
    "paragraph",
    "code",
    "log",
    "heading",
    "document",
    "textinput",
    "multilinetextinput",
    "searchinput",
    "numberinput",
    "dialog",
    "alertdialog",
    "alert",
    "status",
    "genericcontainer",
    "region",
    "group",
    "cell",
    "row",
    "listitem",
    "treeitem",
    "tabpanel",
    "button",
    "tab",
    "menuitem",
    "checkbox",
    "switch",
)


def _escape_label(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _el_center(el: dict[str, Any]) -> tuple[float, float]:
    b = el.get("bounds") or {}
    return (
        float(b.get("x", 0.0)) + float(b.get("width", 0.0)) / 2.0,
        float(b.get("y", 0.0)) + float(b.get("height", 0.0)) / 2.0,
    )


def _is_sidebar_el(el: dict[str, Any]) -> bool:
    bounds = el.get("bounds")
    if isinstance(bounds, dict) and "x" in bounds:
        return float(bounds["x"]) < 280.0
    return True


def _has_positive_bounds(el: dict[str, Any]) -> bool:
    b = el.get("bounds") or {}
    return float(b.get("width", 0.0)) > 0.0 and float(b.get("height", 0.0)) > 0.0


def _get_window_size(driver: KubeHorizonDriver) -> tuple[float, float]:
    win_fn = getattr(driver, "windows", None)
    if callable(win_fn):
        try:
            reply = win_fn()
            if isinstance(reply, dict) and reply.get("ok", True):
                wins = reply.get("windows") or []
                if isinstance(wins, list) and wins:
                    target = next((w for w in wins if isinstance(w, dict) and w.get("target")), wins[0])
                    if isinstance(target, dict):
                        b = target.get("bounds") if isinstance(target.get("bounds"), dict) else target
                        raw_w = b.get("width", 0.0)
                        raw_h = b.get("height", 0.0)
                        if not isinstance(raw_w, bool) and not isinstance(raw_h, bool):
                            w = float(raw_w or 0.0)
                            h = float(raw_h or 0.0)
                            if 0.0 < w < 100000.0 and 0.0 < h < 100000.0:
                                return w, h
        except (RuntimeError, OSError, ValueError, TypeError):
            return 1280.0, 800.0
    return 1280.0, 800.0


def _is_path_descendant(el: dict[str, Any], ancestor_path: list[str]) -> bool:
    epath = [str(p) for p in (el.get("path") or [])]
    return bool(ancestor_path) and len(epath) > len(ancestor_path) and epath[: len(ancestor_path)] == ancestor_path


def _has_sheet_content_path(el: dict[str, Any]) -> bool:
    return any("sheet-content" in str(p) for p in (el.get("path") or []))


def _is_drawer_sheet(el: dict[str, Any], win_w: float, win_h: float) -> bool:
    if _has_sheet_content_path(el):
        return True
    b = el.get("bounds") or {}
    x = float(b.get("x", 0.0))
    w = float(b.get("width", 0.0))
    h = float(b.get("height", 0.0))
    return (x + w >= win_w - 24.0) and (h >= win_h * 0.72) and (x >= 100.0)


def get_header(req: Any, name: str) -> str:
    """Case-insensitive HTTP header lookup on ``RecordedRequest.headers``."""
    target = name.lower()
    headers = getattr(req, "headers", None) or {}
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return ""


def extract_promql_query(req: Any) -> str:
    """Extract the PromQL ``query`` parameter across URL query, form, JSON, and multipart bodies.

    Raises ``AssertionError`` if no ``query`` value can be parsed (never falls back to raw
    body slices or MIME boundaries).
    """
    params = req.query_params()
    if "query" in params and params["query"]:
        val = str(params["query"][0]).strip()
        if val:
            return val

    raw_body = getattr(req, "body", b"")
    body_bytes = raw_body if isinstance(raw_body, (bytes, bytearray)) else str(raw_body or "").encode("utf-8")
    text = req.body_text()
    content_type = get_header(req, "content-type")
    ct_lower = content_type.lower()

    # 1. application/json
    if "application/json" in ct_lower or text.lstrip().startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            q = payload.get("query")
            if isinstance(q, str) and q.strip():
                return q.strip()

    # 2. multipart/form-data (supports extra part headers & multiline PromQL expressions)
    if "multipart/form-data" in ct_lower or body_bytes.lstrip().startswith(b"--"):
        m_boundary = re.search(
            r'boundary=(?:"([^"]+)"|([^;\s]+))',
            content_type,
            flags=re.IGNORECASE,
        )
        boundary_bytes: bytes | None = None
        if m_boundary:
            boundary_bytes = (m_boundary.group(1) or m_boundary.group(2)).encode("latin1")
        else:
            m_lead = re.match(rb"^\s*--([^\r\n]+)", body_bytes)
            if m_lead:
                boundary_bytes = m_lead.group(1).strip()
        if boundary_bytes:
            delimiter = b"--" + boundary_bytes
            for part in body_bytes.split(delimiter)[1:]:
                if part.startswith(b"--"):
                    break
                part = part.lstrip(b"\r\n")
                if b"\r\n\r\n" in part:
                    header_blob, payload_bytes = part.split(b"\r\n\r\n", 1)
                    if payload_bytes.endswith(b"\r\n"):
                        payload_bytes = payload_bytes[:-2]
                elif b"\n\n" in part:
                    header_blob, payload_bytes = part.split(b"\n\n", 1)
                    if payload_bytes.endswith(b"\n"):
                        payload_bytes = payload_bytes[:-1]
                else:
                    continue
                header_text = header_blob.decode("utf-8", errors="replace")
                if re.search(r'\bname\s*=\s*"query"', header_text, flags=re.IGNORECASE):
                    val = payload_bytes.decode("utf-8", errors="replace").strip()
                    if val:
                        return val

    # 3. application/x-www-form-urlencoded
    if "application/x-www-form-urlencoded" in ct_lower or ("=" in text and "query" in text):
        parsed_qs = urllib.parse.parse_qs(text, keep_blank_values=False)
        if "query" in parsed_qs and parsed_qs["query"]:
            val = str(parsed_qs["query"][0]).strip()
            if val:
                return val

    raise AssertionError(
        f"Failed to extract PromQL 'query' parameter from {getattr(req, 'method', '?')} "
        f"{getattr(req, 'path', '?')}?{getattr(req, 'query', '')} "
        f"(Content-Type={content_type!r}, body_len={len(body_bytes)})"
    )


def poll_until(
    predicate: Callable[[], _T | None],
    timeout: float = 12.0,
    interval: float = 0.15,
    description: str = "condition",
) -> _T:
    """Poll ``predicate()`` until truthy; raise ``AssertionError`` on expiry."""
    deadline = time.monotonic() + timeout
    last_value: Any = None
    while True:
        last_value = predicate()
        if last_value:
            return last_value
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for {description}; "
                f"last_value={last_value!r}"
            )
        time.sleep(min(interval, max(0.01, deadline - time.monotonic())))


def assert_absent(
    driver: KubeHorizonDriver,
    selector: str,
    timeout: float = 6.0,
) -> None:
    """Assert that ``selector`` has zero visible matches via safe ``find`` polling.

    Fails loudly with ``AssertionError`` if the driver returns ``{"ok": False}``.
    """
    deadline = time.monotonic() + timeout
    while True:
        last_reply = driver.find(selector, timeout=min(5.0, max(0.2, deadline - time.monotonic())))
        if not last_reply.get("ok"):
            raise AssertionError(
                f"driver.find({selector!r}) failed while asserting absence: {last_reply!r}"
            )
        elements = last_reply.get("elements") or []
        visible = [el for el in elements if el.get("visible", True)]
        if not visible:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Expected selector {selector!r} to be absent after {timeout:.1f}s, "
                f"but found {len(visible)} visible element(s): {visible!r}"
            )
        time.sleep(0.15)


def _find_visible_elements_containing(
    driver: KubeHorizonDriver,
    substring: str,
    roles: tuple[str, ...] = TEXT_INSPECT_ROLES,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    exclude_prefixes: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Find visible UI elements whose ``label`` or ``value`` contains ``substring``."""
    def _is_excluded(el: dict[str, Any]) -> bool:
        if not exclude_prefixes:
            return False
        label_stripped = str(el.get("label") or "").lstrip()
        value_stripped = str(el.get("value") or "").lstrip()
        return any(
            label_stripped.startswith(pref) or value_stripped.startswith(pref)
            for pref in exclude_prefixes
        )

    matches: list[dict[str, Any]] = []
    if '"' not in substring and "\n" not in substring and predicate is None and not exclude_prefixes:
        exact_reply = driver.find(f'label:"{_escape_label(substring)}"')
        if not exact_reply.get("ok"):
            raise AssertionError(
                f"driver.find exact label failed for {substring!r}: {exact_reply!r}"
            )
        for el in exact_reply.get("elements") or []:
            if el.get("visible", True):
                matches.append(el)
        if matches:
            return matches

    for role in roles:
        reply = driver.find(f"role:{role}")
        if not reply.get("ok"):
            raise AssertionError(
                f"driver.find('role:{role}') failed while searching for {substring!r}: {reply!r}"
            )
        for el in reply.get("elements") or []:
            if not el.get("visible", True):
                continue
            if _is_excluded(el):
                continue
            label_text = str(el.get("label") or "")
            value_text = str(el.get("value") or "")
            if substring in label_text or substring in value_text:
                if predicate is None or predicate(el):
                    matches.append(el)
    return matches


def wait_for_text_containing(
    driver: KubeHorizonDriver,
    substring: str,
    roles: tuple[str, ...] = TEXT_INSPECT_ROLES,
    timeout: float = 15.0,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    exclude_prefixes: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Poll visible elements across valid gpui-kit 1.1.0 roles until ``substring`` appears."""
    deadline = time.monotonic() + timeout
    while True:
        hits = _find_visible_elements_containing(
            driver,
            substring,
            roles=roles,
            predicate=predicate,
            exclude_prefixes=exclude_prefixes,
        )
        if hits:
            return hits[0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for visible UI text containing {substring!r}\n"
                f"stderr:\n{driver.stderr_text()}"
            )
        time.sleep(0.15)


def assert_text_absent_containing(
    driver: KubeHorizonDriver,
    substring: str,
    roles: tuple[str, ...] = TEXT_INSPECT_ROLES,
    timeout: float = 6.0,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    exclude_prefixes: tuple[str, ...] = (),
) -> None:
    """Poll until no visible UI element contains ``substring`` in ``label`` or ``value``."""
    deadline = time.monotonic() + timeout
    while True:
        hits = _find_visible_elements_containing(
            driver,
            substring,
            roles=roles,
            predicate=predicate,
            exclude_prefixes=exclude_prefixes,
        )
        if not hits:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Expected UI text containing {substring!r} to be absent after {timeout:.1f}s, "
                f"but found {len(hits)} matching element(s): {hits[:5]!r}"
            )
        time.sleep(0.15)


def assert_disabled(
    driver: KubeHorizonDriver,
    selector: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Wait for ``selector`` to be visible and assert it is disabled WITHOUT clicking it."""
    reply = driver.wait_for(selector, timeout=timeout)
    elements = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
    if not elements:
        raise AssertionError(f"Selector {selector!r} returned no visible elements: {reply!r}")
    target = elements[0]
    if not bool(target.get("disabled", False)):
        raise AssertionError(
            f"Expected element {selector!r} to be disabled, but got disabled=False: {target!r}"
        )
    return target


def find_free_local_port() -> int:
    """Reserve and release an ephemeral localhost TCP port for explicit port-forward tests."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def delete_dummy_helm_secret(srv: MockK8sServer) -> None:
    """Remove placeholder Helm secret seeded by ``seed_default_cluster()``.

    ``seed_default_cluster()`` inserts ``sh.helm.release.v1.sample-release.v1`` with
    non-gzipped placeholder bytes; real ``helm`` CLI operations require valid Helm v3
    storage objects only.
    """
    srv.delete_resource(
        "",
        "v1",
        "secrets",
        "sh.helm.release.v1.sample-release.v1",
        namespace="default",
    )


def seed_helm_v3_release(
    srv: MockK8sServer,
    release_name: str,
    namespace: str = "default",
    chart_name: str = "sample-app",
    chart_version: str = "1.0.0",
    revision: int = 1,
    replica_count: int = 1,
) -> dict[str, Any]:
    """Seed a genuine Helm v3 ``sh.helm.release.v1`` Secret plus its managed K8s resources.

    Uses standard Helm v3 double-base64 gzip JSON encoding so real ``helm list``,
    ``helm get manifest``, and ``helm history`` decode it natively, and calling
    ``srv.put_resource`` emits an authentic Watch ``ADDED``/``MODIFIED`` event.
    """
    res_name = f"{release_name}-{chart_name}"
    manifest = (
        "---\n"
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata:\n"
        f"  name: {res_name}\n"
        f"  namespace: {namespace}\n"
        "data:\n"
        f"  release: {release_name}\n"
        "---\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        f"  name: {res_name}\n"
        f"  namespace: {namespace}\n"
        "spec:\n"
        f"  replicas: {replica_count}\n"
        "  selector:\n"
        "    matchLabels:\n"
        f"      app.kubernetes.io/instance: {release_name}\n"
        "  template:\n"
        "    metadata:\n"
        "      labels:\n"
        f"        app.kubernetes.io/instance: {release_name}\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: nginx:1.25\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        f"  name: {res_name}\n"
        f"  namespace: {namespace}\n"
        "spec:\n"
        "  ports:\n"
        "    - port: 80\n"
        "      targetPort: 8080\n"
    )
    release_obj = {
        "name": release_name,
        "info": {
            "first_deployed": "2026-12-25T10:00:00Z",
            "last_deployed": "2026-12-25T10:00:00Z",
            "deleted": "",
            "description": "Install complete",
            "status": "deployed",
            "notes": f"Thank you for installing {chart_name} {chart_version}.\nRelease: {release_name}",
        },
        "chart": {
            "metadata": {
                "name": chart_name,
                "version": chart_version,
                "appVersion": chart_version,
                "apiVersion": "v2",
                "description": f"Sample Helm chart ({chart_name})",
            },
            "values": {"replicaCount": 1},
        },
        "config": {"replicaCount": replica_count},
        "manifest": manifest,
        "version": revision,
        "namespace": namespace,
    }
    gz = gzip.compress(json.dumps(release_obj).encode("utf-8"))
    outer_b64 = base64.b64encode(base64.b64encode(gz)).decode("ascii")

    srv.put_resource(
        "",
        "v1",
        "configmaps",
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": res_name, "namespace": namespace},
            "data": {"release": release_name},
        },
        namespace=namespace,
    )
    srv.put_resource(
        "apps",
        "v1",
        "deployments",
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": res_name, "namespace": namespace},
            "spec": {
                "replicas": replica_count,
                "selector": {"matchLabels": {"app.kubernetes.io/instance": release_name}},
                "template": {
                    "metadata": {"labels": {"app.kubernetes.io/instance": release_name}},
                    "spec": {"containers": [{"name": "app", "image": "nginx:1.25"}]},
                },
            },
            "status": {"replicas": replica_count, "readyReplicas": replica_count, "availableReplicas": replica_count},
        },
        namespace=namespace,
    )
    srv.put_resource(
        "",
        "v1",
        "services",
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": res_name, "namespace": namespace},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]},
        },
        namespace=namespace,
    )
    return srv.put_resource(
        "",
        "v1",
        "secrets",
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": f"sh.helm.release.v1.{release_name}.v{revision}",
                "namespace": namespace,
                "labels": {
                    "owner": "helm",
                    "name": release_name,
                    "status": "deployed",
                    "version": str(revision),
                },
            },
            "type": "helm.sh/release.v1",
            "data": {"release": outer_b64},
        },
        namespace=namespace,
    )


def run_isolated_helm(
    env: IsolatedTestEnv,
    kubeconfig_path: Path,
    args: list[str],
    timeout: float = 45.0,
) -> subprocess.CompletedProcess[str]:
    """Execute the real host ``helm`` CLI strictly isolated to ``env`` + ``kubeconfig_path``."""
    cmd_env = os.environ.copy()
    cmd_env.update(env.app_env({"KUBECONFIG": str(kubeconfig_path)}))
    proc = subprocess.run(
        ["helm", *args],
        capture_output=True,
        text=True,
        env=cmd_env,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Isolated helm command failed (rc={proc.returncode}): helm {' '.join(args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def connect_cluster_via_catalog(
    driver: KubeHorizonDriver,
    context_name: str,
    ready_selector: str = 'label:"Nodes"',
) -> None:
    """Navigate from Welcome/Catalog to Clusters tab and open ``context_name``."""
    browse = driver.find('label:"Browse Clusters in Catalog"')
    if not browse.get("ok"):
        raise AssertionError(f"driver.find Browse Clusters in Catalog failed: {browse!r}")
    if int(browse.get("count", 0)) > 0:
        driver.click('label:"Browse Clusters in Catalog"')
    else:
        driver.key("ctrl-shift-c")
    driver.click('label:"Clusters" nth=0')
    driver.wait_for(f'label:"{context_name}"')
    driver.click(f'label:"{context_name}" nth=0')
    driver.wait_for(ready_selector, timeout=20.0)


def open_sidebar_view(
    driver: KubeHorizonDriver,
    view_label: str,
    group_label: str | None = None,
    timeout: float = 15.0,
) -> None:
    """Idempotently open a cluster sidebar view, expanding ``group_label`` only if collapsed."""
    view_sel = f'label:"{_escape_label(view_label)}"'

    def _visible_sidebar_indices(selector: str) -> list[int]:
        reply = driver.find(selector)
        if not reply.get("ok"):
            raise AssertionError(f"driver.find({selector!r}) failed in open_sidebar_view: {reply!r}")
        return [
            idx
            for idx, el in enumerate(reply.get("elements") or [])
            if el.get("visible", True) and not el.get("disabled", False) and _is_sidebar_el(el)
        ]

    indices = _visible_sidebar_indices(view_sel)
    if indices:
        driver.click(f"{view_sel} nth={indices[0]}", timeout=timeout)
        return

    if group_label is not None:
        grp_sel = f'label:"{_escape_label(group_label)}"'
        grp_indices = poll_until(
            lambda: _visible_sidebar_indices(grp_sel),
            timeout=timeout,
            description=f"visible sidebar group {group_label!r}",
        )
        driver.click(f"{grp_sel} nth={grp_indices[0]}", timeout=timeout)

    found_indices = poll_until(
        lambda: _visible_sidebar_indices(view_sel),
        timeout=timeout,
        description=f"visible sidebar item {view_label!r} (group={group_label!r})",
    )
    driver.click(f"{view_sel} nth={found_indices[0]}", timeout=timeout)


def select_all_namespaces(driver: KubeHorizonDriver, timeout: float = 10.0) -> None:
    """Switch the KubeObjectListLayout Namespace Filter to 'All Namespaces'."""
    driver.click('label:"Namespace Filter" nth=0', timeout=timeout)
    click_dropdown_option(driver, "All Namespaces", timeout=timeout)


def open_row_menu(
    driver: KubeHorizonDriver,
    item_name: str,
    nth: int = 0,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Open the trailing 3-dot ``<KubeObjectMenu>`` button aligned on the ``item_name`` table row."""
    sel = f'label:"{_escape_label(item_name)}"'
    driver.wait_for(sel, timeout=timeout)
    deadline = time.monotonic() + timeout
    while True:
        row_reply = driver.find(sel)
        if not row_reply.get("ok"):
            raise AssertionError(f"driver.find({sel!r}) failed in open_row_menu: {row_reply!r}")
        row_els = [el for el in (row_reply.get("elements") or []) if el.get("visible", True)]

        btn_reply = driver.find("role:button")
        if not btn_reply.get("ok"):
            raise AssertionError(f"driver.find('role:button') failed in open_row_menu: {btn_reply!r}")
        btns = [
            (idx, el)
            for idx, el in enumerate(btn_reply.get("elements") or [])
            if el.get("visible", True) and not el.get("disabled", False)
        ]

        # Match row elements that have a horizontally aligned trailing action button to their right.
        candidates: list[tuple[int, float, float, int]] = []
        for row_el in row_els:
            row_cx, row_cy = _el_center(row_el)
            same_row: list[tuple[float, int]] = []
            for idx, btn_el in btns:
                bx, by = _el_center(btn_el)
                if abs(by - row_cy) <= 22.0 and bx > row_cx:
                    same_row.append((bx, idx))
            if same_row:
                same_row.sort(key=lambda pair: pair[0], reverse=True)
                # Prefer the leftmost column (Name cell) over right-side columns (e.g. Namespace='default').
                col_bucket = int(row_cx // 60.0)
                candidates.append((col_bucket, row_cy, row_cx, same_row[0][1]))

        if candidates:
            candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            if nth < len(candidates):
                menu_idx = candidates[nth][3]
                return driver.click(f"role:button nth={menu_idx}", timeout=timeout)

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"No trailing 3-dot row action button found aligned with row {item_name!r} "
                f"(nth={nth}, visible_rows={len(row_els)}, visible_buttons={len(btns)})"
            )
        time.sleep(0.15)


def click_dialog_option(
    driver: KubeHorizonDriver,
    option_label: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Click a modal button, control, or dropdown option while disambiguating it from background elements.

    Queries both ``role:alertdialog`` (``gpui_component::AlertDialog`` / ``ConfirmDialog``) and
    ``role:dialog`` while excluding slide-over Drawer ``Sheet`` elements (``sheet-content`` path
    or right-edge tall sheet bounds), preferring ``alertdialog`` over non-sheet ``dialog``.
    Handles full-viewport ``gpui-base 1.1.0`` ``dialog-host`` containers via path-prefix
    ancestry (falling back to bounding-box containment only for compact non-fullscreen modals)
    and waits a brief mount grace window before falling back when no modal role is exposed yet.
    """
    sel = f'label:"{_escape_label(option_label)}"'
    interactive_roles = {
        "button",
        "menuitem",
        "listboxoption",
        "menulistoption",
        "listitem",
        "checkbox",
        "switch",
        "combobox",
        "radiobutton",
    }
    dropdown_roles = {"menuitem", "listboxoption", "menulistoption", "listitem"}
    portal_dropdown_roles = {"menuitem", "listboxoption", "menulistoption"}
    table_bg_roles = {"cell", "gridcell", "row", "columnheader"}
    win_w, win_h = _get_window_size(driver)
    start_time = time.monotonic()
    deadline = start_time + timeout
    fallback_grace_deadline = min(deadline, start_time + min(0.25, timeout / 2.0))

    def _in_bounds(
        el: dict[str, Any],
        b: dict[str, Any],
        pad_x: float = 0.0,
        pad_top: float = 0.0,
        pad_bottom: float = 0.0,
    ) -> bool:
        cx, cy = _el_center(el)
        dx = float(b.get("x", 0.0))
        dy = float(b.get("y", 0.0))
        dw = float(b.get("width", 0.0))
        dh = float(b.get("height", 0.0))
        return (dx - pad_x <= cx <= dx + dw + pad_x) and (dy - pad_top <= cy <= dy + dh + pad_bottom)

    while True:
        reply = driver.find(sel)
        if not reply.get("ok"):
            raise AssertionError(f"driver.find({sel!r}) failed in click_dialog_option: {reply!r}")
        visible_enabled = [
            (idx, el)
            for idx, el in enumerate(reply.get("elements") or [])
            if el.get("visible", True) and not el.get("disabled", False)
        ]

        alert_reply = driver.find("role:alertdialog")
        if not alert_reply.get("ok"):
            raise AssertionError(f"driver.find('role:alertdialog') failed: {alert_reply!r}")
        alert_dialogs = [
            el
            for el in (alert_reply.get("elements") or [])
            if el.get("visible", True)
            and isinstance(el.get("bounds"), dict)
            and _has_positive_bounds(el)
            and not _is_drawer_sheet(el, win_w, win_h)
        ]

        dialog_reply = driver.find("role:dialog")
        if not dialog_reply.get("ok"):
            raise AssertionError(f"driver.find('role:dialog') failed: {dialog_reply!r}")
        modal_dialogs: list[dict[str, Any]] = []
        sheet_bounds: list[dict[str, Any]] = []
        sheet_paths: list[list[str]] = []
        for el in dialog_reply.get("elements") or []:
            if not el.get("visible", True) or not isinstance(el.get("bounds"), dict) or not _has_positive_bounds(el):
                continue
            if _is_drawer_sheet(el, win_w, win_h):
                sheet_bounds.append(el["bounds"])
                sp = [str(p) for p in (el.get("path") or [])]
                if sp:
                    sheet_paths.append(sp)
            else:
                modal_dialogs.append(el)

        active_dialogs = alert_dialogs if alert_dialogs else modal_dialogs
        modal_candidates = [(idx, el) for idx, el in visible_enabled if not _has_sheet_content_path(el)]

        if active_dialogs:
            dlg = active_dialogs[-1]
            dpath = [str(p) for p in (dlg.get("path") or [])]
            b = dlg["bounds"]
            non_fullscreen = (
                float(b.get("width", 0.0)) < win_w - 20.0
                or float(b.get("height", 0.0)) < win_h - 20.0
            )

            def _in_sheet(el: dict[str, Any]) -> bool:
                return _has_sheet_content_path(el) or (
                    not _is_path_descendant(el, dpath)
                    and (
                        any(_is_path_descendant(el, sp) for sp in sheet_paths)
                        or any(_in_bounds(el, sb) for sb in sheet_bounds)
                    )
                )

            def _in_active_modal(
                el: dict[str, Any],
                pad_x: float = 40.0,
                pad_top: float = 4.0,
                pad_bottom: float = 4.0,
            ) -> bool:
                if _is_path_descendant(el, dpath):
                    return True
                if non_fullscreen:
                    return (
                        _in_bounds(el, b, pad_x=pad_x, pad_top=pad_top, pad_bottom=pad_bottom)
                        and not _in_sheet(el)
                    )
                if not dpath:
                    cx, cy = _el_center(el)
                    return (
                        cx >= 250.0
                        and cy >= 100.0
                        and not _in_sheet(el)
                        and str(el.get("role") or "").lower() not in table_bg_roles
                    )
                return False

            # Priority 1: Interactive control strictly inside the active modal.
            p1 = [
                idx
                for idx, el in modal_candidates
                if str(el.get("role") or "").lower() in interactive_roles
                and _in_active_modal(el)
                and not _in_sheet(el)
            ]
            if p1:
                return driver.click(f"{sel} nth={p1[-1]}", timeout=timeout)

            # Priority 2: Dropdown option inside modal subtree, compact modal apron, or root-level overlay portal.
            p2 = [
                idx
                for idx, el in modal_candidates
                if str(el.get("role") or "").lower() in dropdown_roles
                and _is_path_descendant(el, dpath)
                and not _has_sheet_content_path(el)
            ]
            if not p2:
                if non_fullscreen:
                    p2 = [
                        idx
                        for idx, el in modal_candidates
                        if str(el.get("role") or "").lower() in dropdown_roles
                        and str(el.get("role") or "").lower() not in table_bg_roles
                        and _in_bounds(el, b, pad_x=40.0, pad_top=260.0, pad_bottom=260.0)
                        and not _in_sheet(el)
                    ]
                else:
                    p2 = [
                        idx
                        for idx, el in modal_candidates
                        if str(el.get("role") or "").lower() in portal_dropdown_roles
                        and not _in_sheet(el)
                    ]
            if p2:
                return driver.click(f"{sel} nth={p2[-1]}", timeout=timeout)

            # Priority 3: Any other non-table-background element strictly inside the active modal.
            p3 = [
                idx
                for idx, el in modal_candidates
                if str(el.get("role") or "").lower() not in table_bg_roles
                and _in_active_modal(el)
                and not _in_sheet(el)
            ]
            if p3:
                return driver.click(f"{sel} nth={p3[-1]}", timeout=timeout)

            if time.monotonic() < deadline:
                time.sleep(0.05)
                continue

            raise AssertionError(
                f"No modal control or dropdown option matched {sel!r} inside active modal {dlg!r}; "
                f"visible_enabled={visible_enabled!r}"
            )

        # Fallback when no modal role:alertdialog / non-sheet role:dialog node is exposed:
        # wait through the async mount grace period before falling back, strictly excluding
        # Sheet Drawer elements and table cells/gridcells/rows/columnheaders.
        if time.monotonic() >= fallback_grace_deadline:
            fallback_pool = [
                (idx, el)
                for idx, el in modal_candidates
                if str(el.get("role") or "").lower() not in table_bg_roles
                and not any(_is_path_descendant(el, sp) for sp in sheet_paths)
                and not any(_in_bounds(el, sb) for sb in sheet_bounds)
            ]
            if fallback_pool:
                role_hits = [
                    idx
                    for idx, el in fallback_pool
                    if str(el.get("role") or "").lower() in interactive_roles
                ]
                chosen_idx = role_hits[-1] if role_hits else fallback_pool[-1][0]
                return driver.click(f"{sel} nth={chosen_idx}", timeout=timeout)

        if time.monotonic() < deadline:
            time.sleep(0.05)
            continue
        raise AssertionError(
            f"No eligible modal control or dropdown option matched {sel!r} after {timeout:.1f}s "
            f"(sheet_bounds={sheet_bounds!r}); last_reply={reply!r}"
        )


def click_bottom_most(
    driver: KubeHorizonDriver,
    label: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Click the bottom-most visible enabled non-table element matching ``label``.

    Excludes table structure roles (``cell``, ``gridcell``, ``row``, ``columnheader``),
    prefers interactive controls over static/generic labels, and picks the bottom-most
    (largest ``(cy, cx)``) match. Fails loudly with ``AssertionError`` if ``find``
    returns ``ok=False`` or no eligible target appears before ``timeout``.
    """
    sel = f'label:"{_escape_label(label)}"'
    interactive_roles = {
        "button",
        "link",
        "combobox",
        "menuitem",
        "listboxoption",
        "menulistoption",
        "listitem",
        "checkbox",
        "switch",
        "radiobutton",
    }
    table_bg_roles = {"cell", "gridcell", "row", "columnheader"}
    deadline = time.monotonic() + timeout
    last_reply: dict[str, Any] = {}

    while True:
        last_reply = driver.find(sel)
        if not last_reply.get("ok"):
            raise AssertionError(
                f"driver.find({sel!r}) failed in click_bottom_most: {last_reply!r}"
            )
        eligible = [
            (idx, el)
            for idx, el in enumerate(last_reply.get("elements") or [])
            if el.get("visible", True)
            and not el.get("disabled", False)
            and str(el.get("role") or "").lower() not in table_bg_roles
        ]
        if eligible:
            interactive = [
                (idx, el)
                for idx, el in eligible
                if str(el.get("role") or "").lower() in interactive_roles
            ]
            pool = interactive if interactive else eligible
            pool.sort(key=lambda pair: (_el_center(pair[1])[1], _el_center(pair[1])[0], pair[0]))
            target_idx = pool[-1][0]
            return driver.click(f"{sel} nth={target_idx}", timeout=timeout)

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"No eligible visible enabled non-table element matched {sel!r} in "
                f"click_bottom_most after {timeout:.1f}s; last_reply={last_reply!r}"
            )
        time.sleep(0.1)


def click_drawer_element(
    driver: KubeHorizonDriver,
    label: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Click a visible enabled element inside the active right-hand Details Drawer ``Sheet``.

    Locates active Drawer ``Sheet`` nodes (``role:dialog`` matching ``_is_drawer_sheet``):
    - Priority 1 selects visible enabled elements inside ``sheet-content`` or descending
      from the active Drawer ``Sheet`` path, explicitly ALLOWING ``cell``, ``gridcell``,
      and ``row`` (for Drawer-nested tables such as ``NodeDetails`` ``PodDetailsList``)
      while excluding only ``columnheader``.
    - Priority 2 (ONLY when the active Drawer ``Sheet`` has no ``path``) selects visible
      enabled non-table-background elements strictly inside the Drawer bounds.
    - When no ``role:dialog`` Drawer ``Sheet`` is exposed, waits a brief mount grace
      window before falling back to right-hand Drawer coordinates (``cx >= win_w * 0.42``)
      excluding ``table_bg_roles``.

    Fails loudly with ``AssertionError`` if any ``driver.find`` returns ``ok=False`` or
    no eligible Drawer element appears before ``timeout``.
    """
    sel = f'label:"{_escape_label(label)}"'
    interactive_roles = {
        "button",
        "link",
        "combobox",
        "menuitem",
        "listboxoption",
        "menulistoption",
        "listitem",
        "checkbox",
        "switch",
        "radiobutton",
    }
    table_bg_roles = {"cell", "gridcell", "row", "columnheader"}
    win_w, win_h = _get_window_size(driver)
    start_time = time.monotonic()
    deadline = start_time + timeout
    no_sheet_grace_deadline = min(deadline, start_time + min(0.25, timeout / 2.0))
    last_reply: dict[str, Any] = {}

    def _in_bounds(el: dict[str, Any], b: dict[str, Any]) -> bool:
        cx, cy = _el_center(el)
        dx = float(b.get("x", 0.0))
        dy = float(b.get("y", 0.0))
        dw = float(b.get("width", 0.0))
        dh = float(b.get("height", 0.0))
        return (dx <= cx <= dx + dw) and (dy <= cy <= dy + dh)

    def _pick_best(candidates: list[tuple[int, dict[str, Any]]]) -> int:
        interactive = [
            (idx, el)
            for idx, el in candidates
            if str(el.get("role") or "").lower() in interactive_roles
        ]
        pool = interactive if interactive else candidates
        pool.sort(key=lambda pair: (_el_center(pair[1])[1], _el_center(pair[1])[0], pair[0]))
        return pool[-1][0]

    while True:
        last_reply = driver.find(sel)
        if not last_reply.get("ok"):
            raise AssertionError(
                f"driver.find({sel!r}) failed in click_drawer_element: {last_reply!r}"
            )
        visible_enabled = [
            (idx, el)
            for idx, el in enumerate(last_reply.get("elements") or [])
            if el.get("visible", True) and not el.get("disabled", False)
        ]

        dialog_reply = driver.find("role:dialog")
        if not dialog_reply.get("ok"):
            raise AssertionError(
                f"driver.find('role:dialog') failed in click_drawer_element: {dialog_reply!r}"
            )
        active_sheets = [
            el
            for el in (dialog_reply.get("elements") or [])
            if el.get("visible", True)
            and isinstance(el.get("bounds"), dict)
            and _has_positive_bounds(el)
            and _is_drawer_sheet(el, win_w, win_h)
        ]

        if active_sheets:
            sheet = active_sheets[-1]
            spath = [str(p) for p in (sheet.get("path") or [])]
            sb = sheet["bounds"]

            # Priority 1: Descendants of sheet-content or active Drawer Sheet path.
            # Explicitly allows cell/gridcell/row for nested Drawer tables (e.g. PodDetailsList),
            # excluding only columnheader.
            p1 = [
                (idx, el)
                for idx, el in visible_enabled
                if (_has_sheet_content_path(el) or _is_path_descendant(el, spath))
                and str(el.get("role") or "").lower() != "columnheader"
            ]
            if p1:
                return driver.click(f"{sel} nth={_pick_best(p1)}", timeout=timeout)

            # Priority 2: Geometric Drawer bounds ONLY when active Sheet has no path.
            if not spath:
                p2 = [
                    (idx, el)
                    for idx, el in visible_enabled
                    if _in_bounds(el, sb)
                    and str(el.get("role") or "").lower() not in table_bg_roles
                ]
                if p2:
                    return driver.click(f"{sel} nth={_pick_best(p2)}", timeout=timeout)

            if time.monotonic() < deadline:
                time.sleep(0.05)
                continue
            raise AssertionError(
                f"No eligible Drawer element matched {sel!r} inside active Sheet {sheet!r} "
                f"after {timeout:.1f}s; last_reply={last_reply!r}"
            )

        # Even if role:dialog is omitted, honor explicit sheet-content path immediately.
        sheet_path_hits = [
            (idx, el)
            for idx, el in visible_enabled
            if _has_sheet_content_path(el)
            and str(el.get("role") or "").lower() != "columnheader"
        ]
        if sheet_path_hits:
            return driver.click(f"{sel} nth={_pick_best(sheet_path_hits)}", timeout=timeout)

        # Fallback when no role:dialog Drawer Sheet is exposed after mount grace period:
        # restrict strictly to right-hand Drawer coordinates excluding table_bg_roles.
        if time.monotonic() >= no_sheet_grace_deadline:
            fallback = [
                (idx, el)
                for idx, el in visible_enabled
                if _el_center(el)[0] >= win_w * 0.42
                and str(el.get("role") or "").lower() not in table_bg_roles
            ]
            if fallback:
                return driver.click(f"{sel} nth={_pick_best(fallback)}", timeout=timeout)

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"No eligible Drawer element matched {sel!r} in click_drawer_element "
                f"after {timeout:.1f}s; last_reply={last_reply!r}"
            )
        time.sleep(0.05)


def click_dropdown_option(
    driver: KubeHorizonDriver,
    label: str,
    timeout: float = 10.0,
    mods: str | None = None,
) -> dict[str, Any]:
    """Click a visible enabled dropdown/popover option matching ``label``, excluding table cells/headers.

    Priority 1 selects menu/list/option/checkbox/switch/radio roles (preferring largest
    ``(cy, cx)``); Priority 2 falls back after a brief mount grace period to the
    bottom-most/right-most non-``cell``/``gridcell``/``row``/``columnheader`` element.
    Forwards ``mods`` (e.g. ``mods="ctrl"``) to ``driver.click`` when specified.
    """
    sel = f'label:"{_escape_label(label)}"'
    dropdown_roles = {
        "menuitem",
        "listboxoption",
        "menulistoption",
        "listitem",
        "checkbox",
        "switch",
        "radiobutton",
    }
    table_bg_roles = {"cell", "gridcell", "row", "columnheader"}
    start_time = time.monotonic()
    deadline = start_time + timeout
    p2_grace_deadline = min(deadline, start_time + min(0.25, timeout / 2.0))
    last_reply: dict[str, Any] = {}

    while True:
        last_reply = driver.find(sel)
        if not last_reply.get("ok"):
            raise AssertionError(
                f"driver.find({sel!r}) failed in click_dropdown_option: {last_reply!r}"
            )
        eligible = [
            (idx, el)
            for idx, el in enumerate(last_reply.get("elements") or [])
            if el.get("visible", True)
            and not el.get("disabled", False)
            and str(el.get("role") or "").lower() not in table_bg_roles
        ]
        if eligible:
            p1 = [
                (idx, el)
                for idx, el in eligible
                if str(el.get("role") or "").lower() in dropdown_roles
            ]
            if p1:
                p1.sort(key=lambda pair: (_el_center(pair[1])[1], _el_center(pair[1])[0], pair[0]))
                target_idx = p1[-1][0]
                if mods is not None:
                    return driver.click(f"{sel} nth={target_idx}", timeout=timeout, mods=mods)
                return driver.click(f"{sel} nth={target_idx}", timeout=timeout)

            if time.monotonic() >= p2_grace_deadline:
                eligible.sort(key=lambda pair: (_el_center(pair[1])[1], _el_center(pair[1])[0], pair[0]))
                target_idx = eligible[-1][0]
                if mods is not None:
                    return driver.click(f"{sel} nth={target_idx}", timeout=timeout, mods=mods)
                return driver.click(f"{sel} nth={target_idx}", timeout=timeout)

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"No eligible dropdown option matched {sel!r} in click_dropdown_option "
                f"after {timeout:.1f}s; last_reply={last_reply!r}"
            )
        time.sleep(0.05)


class NodeShellReadyWatcher:
    """Background poller transitioning POSTed ``node-shell-*`` pods to ``Running``.

    ``MockK8sServer`` stores newly created pods verbatim without synthesizing a
    kubelet lifecycle transition. This watcher captures every created ``node-shell-*``
    pod spec for strict assertion and promotes it to ``status.phase = "Running"``
    once so ``NodeShellSession`` finishes its readiness watch cleanly.
    """

    def __init__(self, srv: MockK8sServer, namespace: str = "kube-system") -> None:
        self.srv = srv
        self.namespace = namespace
        self.captured_pods: list[dict[str, Any]] = []
        self._promoted_uids: set[str] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> "NodeShellReadyWatcher":
        self._thread = threading.Thread(target=self._run, name="node-shell-ready", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "NodeShellReadyWatcher":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _run(self) -> None:
        while not self._stop.is_set():
            pods = self.srv.list_resources("", "v1", "pods", namespace=self.namespace)
            for pod in pods:
                meta = pod.get("metadata") or {}
                name = str(meta.get("name") or "")
                uid = str(meta.get("uid") or name)
                if not name.startswith("node-shell-") or uid in self._promoted_uids:
                    continue
                self._promoted_uids.add(uid)
                running = copy.deepcopy(pod)
                containers = (running.get("spec") or {}).get("containers") or []
                cname = str(containers[0].get("name", "shell")) if containers else "shell"
                running["status"] = {
                    "phase": "Running",
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "containerStatuses": [
                        {"name": cname, "ready": True, "state": {"running": {}}}
                    ],
                }
                self.srv.put_resource("", "v1", "pods", running, namespace=self.namespace)
                self.captured_pods.append(copy.deepcopy(pod))
            self._stop.wait(0.1)


def wait_for_tier1_store(
    env: IsolatedTestEnv,
    filename: str,
    predicate: Callable[[Any], bool],
    timeout: float = 8.0,
    description: str = "Tier 1 store update",
) -> Any:
    """Poll a Tier 1 JSON store file until ``predicate(data)`` holds."""
    def _check() -> Any:
        data = env.read_tier1_store(filename)
        if data is not None and predicate(data):
            return data
        return None

    return poll_until(_check, timeout=timeout, description=f"{filename}: {description}")


def wait_for_tier2_store(
    env: IsolatedTestEnv,
    scope_id: str,
    predicate: Callable[[dict[str, Any]], bool],
    timeout: float = 8.0,
    description: str = "Tier 2 store update",
) -> dict[str, Any]:
    """Poll a debounced Tier 2 local storage JSON file until ``predicate(data)`` holds."""
    def _check() -> dict[str, Any] | None:
        data = env.read_tier2_store(scope_id)
        if isinstance(data, dict) and predicate(data):
            return data
        return None

    return poll_until(_check, timeout=timeout, description=f"{scope_id}.json: {description}")
