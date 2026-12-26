"""Tier 2 opaque-box E2E edge/boundary/error tests for Helm & Terminal F16-F18.

Covers deprecated chart filtering, zero-repo bootstrap/offline handling, 401/TLS
custom Helm repo rejection, invalid install values YAML, rev-1 rollback omission
& corrupt release Secret tolerance, bulk uninstall PVC warning & duplicate name
error (F16); non-zero exit 15s auto-close/restart, invalid terminalCWD fallback,
Ctrl+W protection & Ctrl+C SIGINT, invalid shell path, offline kubectl fallback
& child PTY reaping on tab close (F17); Node Shell Failed phase cleanup, Pending
tab-close cleanup, RBAC denial, empty image fallback, deleted pod exec error &
attach stream disconnect recovery (F18).
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import json
import os
import re
import signal
import socket
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    DEFAULT_HELM_CHARTS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    RecordedRequest,
    assert_non_blank_render,
    cluster_id_for,
    dump_yaml,
    e2e_test,
)


# ---------------------------------------------------------------------------
# Module-Level Shared Helpers (non-test_*)
# ---------------------------------------------------------------------------

_TEXT_QUERY_ROLES: tuple[str, ...] = (
    "role:alert",
    "role:status",
    "role:label",
    "role:textrun",
    "role:log",
    "role:paragraph",
    "role:heading",
    "role:code",
    "role:note",
    "role:button",
    "role:menuitem",
    "role:listitem",
    "role:cell",
    "role:row",
    "role:treeitem",
    "role:dialog",
    "role:alertdialog",
    "role:genericcontainer",
    "role:link",
    "role:tooltip",
)


def _escape_label(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _label_sel(text: str) -> str:
    return f'label:"{_escape_label(text)}"'


def _parse_selector_expectations(selector: str) -> tuple[str | None, str | None]:
    expected_label: str | None = None
    expected_role: str | None = None
    m_lbl = re.search(r'label:"((?:\\.|[^"\\])*)"', selector)
    if m_lbl:
        expected_label = m_lbl.group(1).replace('\\"', '"').replace("\\\\", "\\")
    m_role = re.search(r"role:([A-Za-z0-9_-]+)", selector)
    if m_role:
        expected_role = re.sub(r"[-_ ]", "", m_role.group(1)).lower()
    return expected_label, expected_role


def _element_matches_selector(el: dict[str, Any], selector: str) -> bool:
    if not isinstance(el, dict) or not el.get("visible", True):
        return False
    expected_label, expected_role = _parse_selector_expectations(selector)
    if expected_label is not None and str(el.get("label") or "") != expected_label:
        return False
    if expected_role is not None:
        actual_role = re.sub(r"[-_ ]", "", str(el.get("role") or "")).lower()
        if actual_role != expected_role:
            return False
    return True


def _el_center(el: dict[str, Any]) -> tuple[float, float]:
    b = el.get("bounds") or {}
    return (
        float(b.get("x", 0.0)) + float(b.get("width", 0.0)) / 2.0,
        float(b.get("y", 0.0)) + float(b.get("height", 0.0)) / 2.0,
    )


def _wait_for_requests(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    predicate: Callable[[RecordedRequest], bool] | None = None,
    min_count: int = 1,
    timeout: float = 12.0,
) -> list[RecordedRequest]:
    deadline = time.monotonic() + timeout
    while True:
        reqs = srv.get_requests(method=method, path_contains=path_contains)
        if predicate is not None:
            reqs = [r for r in reqs if predicate(r)]
        if len(reqs) >= min_count:
            return reqs
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} K8s requests "
                f"(method={method!r}, path_contains={path_contains!r})"
            )
        time.sleep(0.1)


def _wait_for_helm_requests(
    repo: MockHelmRepoServer,
    predicate: Callable[[RecordedRequest], bool] | None = None,
    min_count: int = 1,
    timeout: float = 12.0,
) -> list[RecordedRequest]:
    deadline = time.monotonic() + timeout
    while True:
        reqs = list(repo.recorded_requests)
        if predicate is not None:
            reqs = [r for r in reqs if predicate(r)]
        if len(reqs) >= min_count:
            return reqs
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} Helm repo requests; "
                f"recorded={[(r.method, r.path, r.status_code) for r in repo.recorded_requests]!r}"
            )
        time.sleep(0.1)


def _wait_for_file(path: Path, timeout: float = 12.0) -> str:
    deadline = time.monotonic() + timeout
    while True:
        if path.exists() and path.stat().st_size > 0:
            return path.read_text(encoding="utf-8", errors="replace")
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out after {timeout:.1f}s waiting for file {path}")
        time.sleep(0.15)


def _wait_for_label(drv: KubeHorizonDriver, label: str, timeout: float = 15.0) -> dict[str, Any]:
    sel = _label_sel(label)
    deadline = time.monotonic() + timeout
    last_reply: dict[str, Any] = {}
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        last_reply = drv.find(sel, timeout=min(5.0, max(0.2, rem)))
        if last_reply.get("ok"):
            matched = [el for el in (last_reply.get("elements") or []) if _element_matches_selector(el, sel)]
            if matched:
                return last_reply
        time.sleep(0.15)
    raise AssertionError(
        f"Timed out after {timeout:.1f}s waiting for exact visible label {label!r}; "
        f"last_reply={last_reply!r}\nstderr:\n{drv.stderr_text()}"
    )


def _click_label(
    drv: KubeHorizonDriver,
    label: str,
    nth: int = 0,
    timeout: float = 10.0,
    button: str | None = None,
    count: int | None = None,
    mods: str | None = None,
) -> dict[str, Any]:
    _wait_for_label(drv, label, timeout=timeout)
    return drv.click(
        f"{_label_sel(label)} nth={nth}",
        timeout=timeout,
        button=button,
        count=count,
        mods=mods,
    )


def _assert_label_absent(drv: KubeHorizonDriver, label: str, msg: str = "") -> None:
    reply = drv.find(_label_sel(label))
    visible = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
    if not reply.get("ok") or len(visible) != 0:
        detail = msg or f"Expected {label!r} to be absent from visible UI"
        raise AssertionError(f"{detail}; reply={reply!r}")


def _wait_for_any(
    drv: KubeHorizonDriver,
    selectors: list[str],
    timeout: float = 15.0,
) -> tuple[str, dict[str, Any]]:
    deadline = time.monotonic() + timeout
    last_replies: dict[str, Any] = {}
    while True:
        for sel in selectors:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            reply = drv.find(sel, timeout=min(5.0, max(0.2, rem)))
            last_replies[sel] = reply
            visible = [el for el in (reply.get("elements") or []) if _element_matches_selector(el, sel)]
            if reply.get("ok") and visible:
                return sel, reply
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for any of {selectors!r}; "
                f"last_replies={last_replies!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _find_text_containing(
    drv: KubeHorizonDriver,
    fragments: tuple[str, ...] | list[str],
    roles: tuple[str, ...] = _TEXT_QUERY_ROLES,
    timeout: float = 3.0,
) -> dict[str, Any] | None:
    needles = [f.lower() for f in fragments if f]
    for frag in fragments:
        if '"' not in frag and "\n" not in frag:
            exact = drv.find(_label_sel(frag), timeout=timeout)
            if exact.get("ok"):
                for el in exact.get("elements") or []:
                    if not el.get("visible", True):
                        continue
                    hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
                    if any(n in hay for n in needles):
                        return el
    for role in roles:
        reply = drv.find(role, timeout=timeout)
        if not reply.get("ok"):
            continue
        for el in reply.get("elements") or []:
            if not el.get("visible", True):
                continue
            hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
            if any(n in hay for n in needles):
                return el
    return None


def _wait_for_text_containing(
    drv: KubeHorizonDriver,
    fragments: tuple[str, ...] | list[str],
    timeout: float = 12.0,
    roles: tuple[str, ...] = _TEXT_QUERY_ROLES,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        hit = _find_text_containing(drv, fragments, roles=roles, timeout=min(5.0, max(0.2, rem)))
        if hit is not None:
            return hit
        time.sleep(0.15)
    raise AssertionError(
        f"Timed out after {timeout:.1f}s waiting for visible UI text containing any of {fragments!r}\n"
        f"stderr:\n{drv.stderr_text()}"
    )


def _find_bottom_most_element(
    drv: KubeHorizonDriver,
    selectors: list[str],
    timeout: float = 10.0,
    require_enabled: bool = False,
) -> tuple[str, int, dict[str, Any]]:
    deadline = time.monotonic() + timeout
    last_replies: dict[str, Any] = {}
    while True:
        for sel in selectors:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            reply = drv.find(sel, timeout=min(5.0, max(0.2, rem)))
            last_replies[sel] = reply
            if not reply.get("ok"):
                continue
            candidates: list[tuple[float, int, dict[str, Any]]] = []
            for idx, el in enumerate(reply.get("elements") or []):
                if not _element_matches_selector(el, sel):
                    continue
                if require_enabled and el.get("disabled", False):
                    continue
                y = float((el.get("bounds") or {}).get("y", 0.0))
                candidates.append((y, idx, el))
            if candidates:
                candidates.sort(key=lambda item: item[0], reverse=True)
                _, best_idx, best_el = candidates[0]
                return sel, best_idx, best_el
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for bottom-most control among {selectors!r}; "
                f"last_replies={last_replies!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _click_bottom_most(
    drv: KubeHorizonDriver,
    selectors: list[str],
    timeout: float = 10.0,
) -> dict[str, Any]:
    sel, idx, _ = _find_bottom_most_element(drv, selectors, timeout=timeout, require_enabled=True)
    return drv.click(f"{sel} nth={idx}", timeout=timeout)


def _click_right_most(
    drv: KubeHorizonDriver,
    selectors: list[str],
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Click the visible, enabled matching element with the largest horizontal x coordinate (e.g. right Drawer)."""
    deadline = time.monotonic() + timeout
    last_replies: dict[str, Any] = {}
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        best: tuple[float, float, str, int] | None = None
        for sel in selectors:
            reply = drv.find(sel, timeout=min(5.0, max(0.2, rem)))
            last_replies[sel] = reply
            if not reply.get("ok"):
                continue
            for idx, el in enumerate(reply.get("elements") or []):
                if not _element_matches_selector(el, sel) or el.get("disabled", False):
                    continue
                bounds = el.get("bounds") or {}
                x = float(bounds.get("x", 0.0))
                y = float(bounds.get("y", 0.0))
                cand = (x, y, sel, idx)
                if best is None or (cand[0], cand[1]) > (best[0], best[1]):
                    best = cand
        if best is not None:
            return drv.click(f"{best[2]} nth={best[3]}", timeout=timeout)
        time.sleep(0.15)
    raise AssertionError(
        f"Timed out after {timeout:.1f}s waiting for right-most control among {selectors!r}; "
        f"last_replies={last_replies!r}\nstderr:\n{drv.stderr_text()}"
    )


def _has_distinct_deprecated_indicator(
    drv: KubeHorizonDriver,
    version_str: str,
    timeout: float = 2.0,
) -> bool:
    """Return True only if visible UI text contains 'deprecated' beyond the bare version string itself."""
    ver_lower = version_str.lower()
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False
        for role_sel in _TEXT_QUERY_ROLES:
            reply = drv.find(role_sel, timeout=min(5.0, max(0.2, rem)))
            if not reply.get("ok"):
                continue
            for el in reply.get("elements") or []:
                if not _element_matches_selector(el, role_sel):
                    continue
                hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
                if "deprecated" in hay.replace(ver_lower, "").strip():
                    return True
        time.sleep(0.1)


def _open_row_menu(drv: KubeHorizonDriver, row_label: str, timeout: float = 10.0) -> dict[str, Any]:
    """Open the trailing 3-dot row action menu button on ``row_label``'s table row."""
    sel = _label_sel(row_label)
    deadline = time.monotonic() + timeout
    while True:
        row_reply = _wait_for_label(drv, row_label, timeout=max(0.5, deadline - time.monotonic()))
        row_els = [el for el in (row_reply.get("elements") or []) if _element_matches_selector(el, sel)]
        btns_reply = drv.find("role:button", timeout=min(5.0, max(0.5, deadline - time.monotonic())))
        btns = btns_reply.get("elements") or []

        explicit_hits: list[tuple[float, float, int]] = []
        trailing_hits: list[tuple[float, float, int]] = []
        for row_el in row_els:
            rb = row_el.get("bounds") or {}
            row_y0 = float(rb.get("y", 0.0))
            row_h = float(rb.get("height", 0.0))
            row_cx, row_cy = _el_center(row_el)
            for idx, btn in enumerate(btns):
                if not btn.get("visible", True) or btn.get("disabled", False):
                    continue
                if str(btn.get("role") or "").lower() != "button":
                    continue
                bb = btn.get("bounds") or {}
                if float(bb.get("width", 0.0)) <= 0.0 or float(bb.get("height", 0.0)) <= 0.0:
                    continue
                bx, by = _el_center(btn)
                in_band = (
                    (row_y0 - 4.0 <= by <= row_y0 + row_h + 4.0)
                    if row_h > 0.0
                    else (abs(by - row_cy) <= 14.0)
                )
                if in_band:
                    dy = abs(by - row_cy)
                    lbl = str(btn.get("label") or "").strip().lower()
                    if (
                        lbl in ("more", "actions", "menu", "row actions", "object actions", "...", "⋮")
                        or "menu" in lbl
                        or "action" in lbl
                    ):
                        explicit_hits.append((dy, bx, idx))
                    elif bx > row_cx:
                        trailing_hits.append((dy, bx, idx))

        chosen = explicit_hits or trailing_hits
        if chosen:
            chosen.sort(key=lambda item: (round(item[0] / 6.0), -item[1], item[0]))
            return drv.click(f"role:button nth={chosen[0][2]}", timeout=timeout)

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"No trailing 3-dot row action button found on horizontal band of {row_label!r}\n"
                f"stderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _close_active_dock_tab(
    drv: KubeHorizonDriver,
    tab_hint: str | None = None,
    timeout: float = 10.0,
) -> None:
    """Close the active Bottom Dock tab (never 'Close Dock', which only minimizes the panel)."""
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        for close_sel in ('label:"Close Tab"', 'label:"Close tab"'):
            reply = drv.find(close_sel, timeout=min(5.0, max(0.2, rem)))
            if reply.get("ok"):
                matches = [
                    (float((el.get("bounds") or {}).get("y", 0.0)), idx)
                    for idx, el in enumerate(reply.get("elements") or [])
                    if _element_matches_selector(el, close_sel) and not el.get("disabled", False)
                ]
                if matches:
                    matches.sort(key=lambda item: item[0], reverse=True)
                    drv.click(f"{close_sel} nth={matches[0][1]}", timeout=timeout)
                    return

        tabs_reply = drv.find("role:tab", timeout=min(5.0, max(0.2, rem)))
        if tabs_reply.get("ok"):
            tab_candidates: list[tuple[int, int, float, int, dict[str, Any]]] = []
            for idx, tab in enumerate(tabs_reply.get("elements") or []):
                if not _element_matches_selector(tab, "role:tab"):
                    continue
                lbl = str(tab.get("label") or "")
                y = float((tab.get("bounds") or {}).get("y", 0.0))
                hint_match = 1 if (tab_hint and tab_hint.lower() in lbl.lower()) else 0
                is_selected = 1 if tab.get("selected", False) else 0
                tab_candidates.append((hint_match, is_selected, y, idx, tab))
            if tab_candidates:
                max_y = max(item[2] for item in tab_candidates)
                dock_tabs = [c for c in tab_candidates if c[2] >= max_y - 32.0]
                dock_tabs.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
                _, _, _, tab_idx, tab_el = dock_tabs[0]
                tb = tab_el.get("bounds") or {}
                tx0 = float(tb.get("x", 0.0))
                ty0 = float(tb.get("y", 0.0))
                tw = float(tb.get("width", 0.0))
                th = float(tb.get("height", 0.0))
                if tw > 0.0 and th > 0.0:
                    btns_reply = drv.find("role:button", timeout=min(5.0, max(0.2, rem)))
                    inline_close: list[tuple[float, int]] = []
                    for b_idx, btn in enumerate(btns_reply.get("elements") or []):
                        if not _element_matches_selector(btn, "role:button") or btn.get("disabled", False):
                            continue
                        blbl = str(btn.get("label") or "").strip().lower()
                        if blbl not in ("close", "×", "x", "close tab"):
                            continue
                        bx, by = _el_center(btn)
                        if (ty0 - 8.0) <= by <= (ty0 + th + 8.0) and (tx0 - 4.0) <= bx <= (tx0 + tw + 28.0):
                            inline_close.append((bx, b_idx))
                    if inline_close:
                        inline_close.sort(key=lambda item: item[0], reverse=True)
                        drv.click(f"role:button nth={inline_close[0][1]}", timeout=timeout)
                        return

                # Dock tab header right-click context menu -> Close (never Ctrl+W inside Terminal)
                drv.click(f"role:tab nth={tab_idx}", button="right", timeout=timeout)
                _click_label(drv, "Close", timeout=timeout)
                return

        time.sleep(0.15)

    raise AssertionError(
        f"Timed out after {timeout:.1f}s closing active Dock tab (tab_hint={tab_hint!r})\n"
        f"stderr:\n{drv.stderr_text()}"
    )


def _write_single_kc(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "ht-edge-ctx",
    filename: str = "ht_edge.yaml",
) -> Path:
    return env.write_kubeconfig(
        filename,
        contexts=[
            {
                "name": ctx_name,
                "server": srv.url,
                "ca_cert_b64": srv.ca_cert_b64,
                "token": srv.token,
            }
        ],
        current_context=ctx_name,
    )


def _connect_cluster(drv: KubeHorizonDriver, ctx_name: str) -> None:
    _click_label(drv, "Browse Clusters in Catalog")
    _click_label(drv, "Clusters")
    _wait_for_label(drv, ctx_name, timeout=15.0)
    _click_label(drv, ctx_name)
    _wait_for_label(drv, "Nodes", timeout=15.0)


def _seed_helm_repo_config(env: IsolatedTestEnv, repo: MockHelmRepoServer, repo_name: str = "mockrepo") -> Path:
    cfg_path = env.helm_dir / "config" / "repositories.yaml"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "apiVersion": "",
        "generated": "2026-01-15T00:00:00Z",
        "repositories": [
            {
                "caFile": str(repo.ca_cert_path) if repo.ca_cert_path else "",
                "certFile": "",
                "insecure_skip_tls_verify": False,
                "keyFile": "",
                "name": repo_name,
                "pass_credentials_all": False,
                "password": repo.password or "",
                "url": repo.url,
                "username": repo.username or "",
            }
        ],
    }
    cfg_path.write_text(dump_yaml(doc), encoding="utf-8")
    cache_dir = env.helm_dir / "cache" / "repository"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / f"{repo_name}-index.yaml").write_text(repo.render_index_yaml(), encoding="utf-8")
    return cfg_path


def _encode_helm_v3_release_secret(
    name: str,
    namespace: str = "default",
    revision: int = 1,
    chart_version: str = "1.1.0",
) -> dict[str, Any]:
    rel_obj = {
        "name": name,
        "info": {
            "first_deployed": "2026-01-15T00:00:00Z",
            "last_deployed": "2026-01-15T00:00:00Z",
            "deleted": "",
            "description": "Install complete",
            "status": "deployed",
            "notes": "Installed.\n",
        },
        "chart": {
            "metadata": {
                "name": "sample-app",
                "version": chart_version,
                "appVersion": "2.1.0",
                "apiVersion": "v2",
            },
            "values": {"replicaCount": 1},
        },
        "config": {"replicaCount": 1},
        "manifest": f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-cm\n  namespace: {namespace}\n",
        "version": revision,
        "namespace": namespace,
    }
    inner_b64 = base64.b64encode(gzip.compress(json.dumps(rel_obj).encode("utf-8"))).decode("ascii")
    outer_b64 = base64.b64encode(inner_b64.encode("ascii")).decode("ascii")
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": {
            "name": f"sh.helm.release.v1.{name}.v{revision}",
            "namespace": namespace,
            "labels": {"owner": "helm", "name": name, "status": "deployed", "version": str(revision)},
        },
        "data": {"release": outer_b64},
    }


def _open_terminal_tab(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "New Dock Tab")
    sel, _ = _wait_for_any(drv, ['label:"Terminal session"', 'label:"Terminal"'], timeout=10.0)
    drv.click(f"{sel} nth=0")
    drv.wait_ms(400)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# F16 Edges — Deprecated Charts, Zero-Repo Offline, Auth/TLS, Bad YAML, Rev-1
# ---------------------------------------------------------------------------


class TestF16HelmEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F16."""

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Charts with only deprecated versions are filtered out and deprecated version 0.9.0-deprecated is disabled",
    )
    def test_f16_edge_deprecated_chart_version_disabled_and_all_deprecated_filtered(self) -> None:
        charts = [
            *DEFAULT_HELM_CHARTS,
            {"name": "legacy-only", "version": "0.1.0", "appVersion": "0.1.0", "deprecated": True},
        ]
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer(charts=charts) as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            kc = _write_single_kc(env, srv, ctx_name="helm-dep-ctx", filename="helm_dep.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-dep-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _click_label(drv, "Helm")
                _click_label(drv, "Charts")
                _wait_for_label(drv, "sample-app", timeout=15.0)
                _assert_label_absent(
                    drv,
                    "legacy-only",
                    "All-deprecated chart 'legacy-only' must be filtered out of Charts table",
                )

                _click_label(drv, "sample-app")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_label(drv, "Install", timeout=10.0)
                # Use right-most selector to target the HelmChartDetails Drawer version picker (never left Charts table)
                _click_right_most(drv, ['label:"Chart Version"', 'label:"1.1.0"', 'label:"Version"'], timeout=10.0)
                dep_el = _wait_for_text_containing(drv, ("0.9.0-deprecated",), timeout=10.0)
                is_disabled = bool(dep_el.get("disabled", False))
                has_dep_badge = _has_distinct_deprecated_indicator(drv, "0.9.0-deprecated", timeout=2.0)
                self.assertTrue(
                    is_disabled or has_dep_badge,
                    f"Deprecated version must be disabled or display a distinct Deprecated indicator: {dep_el!r}",
                )

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Zero Helm repositories keeps Add Custom Helm Repo usable and renders offline Charts view without crash",
    )
    def test_f16_edge_zero_repositories_auto_bootstrap_and_offline_handling(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="helm-zero-ctx", filename="helm_zero.yaml")
            dead_port = _free_local_port()
            offline_env = env.app_env(
                {
                    "HTTP_PROXY": f"http://127.0.0.1:{dead_port}",
                    "HTTPS_PROXY": f"http://127.0.0.1:{dead_port}",
                    "NO_PROXY": "127.0.0.1,localhost",
                }
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=offline_env,
            ) as drv:
                _wait_for_label(drv, "Kubernetes", timeout=15.0)
                _wait_for_label(drv, "Add Custom Helm Repo", timeout=12.0)
                drv.key("escape")

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "helm-zero-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)

                _click_label(drv, "Helm")
                _click_label(drv, "Charts")
                drv.wait_ms(600)
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Custom Helm repo rejects wrong Basic Auth (401) and untrusted TLS without saving repositories.yaml",
    )
    def test_f16_edge_custom_repo_wrong_credentials_401_and_untrusted_tls_rejected(self) -> None:
        with IsolatedTestEnv() as env, MockHelmRepoServer(
            use_tls=True, username="helmuser", password="helmpass"
        ) as repo:
            assert repo.ca_cert_path is not None
            # (a) Wrong password with valid CA -> HTTP 401
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv1:
                _wait_for_label(drv1, "Kubernetes", timeout=15.0)
                _click_label(drv1, "Add Custom Helm Repo")
                name_sel, _ = _wait_for_any(drv1, ['label:"Helm repo name"', 'label:"Name"'], timeout=10.0)
                drv1.click(f"{name_sel} nth=0")
                drv1.type_text("badauth-repo")
                url_sel, _ = _wait_for_any(drv1, ['label:"URL"', 'label:"Helm repo URL"'], timeout=10.0)
                drv1.click(f"{url_sel} nth=0")
                drv1.type_text(repo.url)
                _click_label(drv1, "Username")
                drv1.type_text("helmuser")
                _click_label(drv1, "Password")
                drv1.type_text("wrong-pass")
                ca_sel, _ = _wait_for_any(drv1, ['label:"CA file"', 'label:"caFile"'], timeout=10.0)
                drv1.click(f"{ca_sel} nth=0")
                drv1.type_text(str(repo.ca_cert_path))
                add_sel, _ = _wait_for_any(drv1, ['label:"Add"', 'label:"Save"'], timeout=10.0)
                drv1.click(f"{add_sel} nth=0")

                _wait_for_helm_requests(
                    repo,
                    predicate=lambda r: r.status_code == 401,
                    timeout=12.0,
                )
                _wait_for_text_containing(drv1, ("401", "unauthorized", "failed", "error"), timeout=10.0)
                drv1.quit()

            # (b) Fresh session so Step (a)'s sticky 401 toast cannot bleed over:
            # Untrusted self-signed TLS with valid credentials & NO caFile (insecureSkipTlsVerify=false)
            repo.clear_requests()
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "Kubernetes", timeout=15.0)
                _click_label(drv2, "Add Custom Helm Repo")
                name_sel2, _ = _wait_for_any(drv2, ['label:"Helm repo name"', 'label:"Name"'], timeout=10.0)
                drv2.click(f"{name_sel2} nth=0")
                drv2.type_text("selfsigned-repo")
                url_sel2, _ = _wait_for_any(drv2, ['label:"URL"', 'label:"Helm repo URL"'], timeout=10.0)
                drv2.click(f"{url_sel2} nth=0")
                drv2.type_text(repo.url)
                _click_label(drv2, "Username")
                drv2.type_text("helmuser")
                _click_label(drv2, "Password")
                drv2.type_text("helmpass")
                add_sel2, _ = _wait_for_any(drv2, ['label:"Add"', 'label:"Save"'], timeout=10.0)
                drv2.click(f"{add_sel2} nth=0")

                _wait_for_text_containing(
                    drv2,
                    ("certificate", "x509", "unknown authority", "self-signed", "untrusted", "handshake"),
                    timeout=12.0,
                )
                ok_200s = [r for r in repo.recorded_requests if r.status_code == 200]
                self.assertEqual(ok_200s, [], f"Untrusted TLS repo should never succeed with 200: {ok_200s!r}")
                drv2.quit()

            repos_file = env.helm_dir / "config" / "repositories.yaml"
            repos_content = repos_file.read_text(encoding="utf-8") if repos_file.exists() else ""
            self.assertNotIn("badauth-repo", repos_content)
            self.assertNotIn("selfsigned-repo", repos_content)

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Invalid YAML in Install Chart Dock tab disables Install button and sends zero K8s POST requests",
    )
    def test_f16_edge_install_chart_invalid_values_yaml_disables_submit(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer() as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            kc = _write_single_kc(env, srv, ctx_name="helm-badyaml-ctx", filename="helm_badyaml.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-badyaml-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _click_label(drv, "Helm")
                _click_label(drv, "Charts")
                _click_label(drv, "sample-app")
                _click_label(drv, "Install")

                _click_bottom_most(drv, ['label:"Values"', "role:multilinetextinput", "role:textinput"])
                drv.key("ctrl-a")
                drv.type_text("replicaCount: [broken\n")
                srv.clear_requests()
                drv.wait_ms(400)

                _, _, inst_el = _find_bottom_most_element(drv, ['label:"Install"'], require_enabled=False)
                self.assertTrue(inst_el.get("disabled", False), f"Dock Install must be disabled on invalid YAML: {inst_el!r}")
                self.assertEqual(srv.get_requests(method="POST"), [])

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Revision 1 release omits Rollback and corrupt placeholder release Secret never crashes Releases view",
    )
    def test_f16_edge_release_revision_1_omits_rollback_and_corrupt_release_secret(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # Keep seeded corrupt non-gzip placeholder sh.helm.release.v1.sample-release.v1
            # AND add a valid rev-1 Helm release
            srv.put_resource(
                "",
                "v1",
                "secrets",
                _encode_helm_v3_release_secret("rev1-only", namespace="default", revision=1),
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="helm-rev1-ctx", filename="helm_rev1.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-rev1-ctx")
                _click_label(drv, "Helm")
                _click_label(drv, "Releases")
                _wait_for_requests(srv, method="GET", path_contains="/secrets", timeout=12.0)
                _wait_for_label(drv, "rev1-only", timeout=15.0)
                _open_row_menu(drv, "rev1-only")
                _wait_for_label(drv, "Upgrade", timeout=10.0)
                _assert_label_absent(
                    drv,
                    "Rollback",
                    "Rollback action must be hidden for revision 1 Helm releases",
                )
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F16"],
        summary="Bulk uninstall displays StatefulSet PVC warning and duplicate release install surfaces Helm error",
    )
    def test_f16_edge_bulk_uninstall_shows_statefulset_pvc_warning_and_duplicate_name_error(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer() as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            for rel_name in ("rel-a", "rel-b"):
                srv.put_resource(
                    "",
                    "v1",
                    "secrets",
                    _encode_helm_v3_release_secret(rel_name, namespace="default", revision=1),
                    namespace="default",
                )
            kc = _write_single_kc(env, srv, ctx_name="helm-bulk-ctx", filename="helm_bulk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-bulk-ctx")
                _click_label(drv, "Helm")
                _click_label(drv, "Releases")
                _wait_for_requests(srv, method="GET", path_contains="/secrets", timeout=12.0)
                _wait_for_label(drv, "rel-a", timeout=15.0)
                _wait_for_label(drv, "rel-b", timeout=15.0)

                # Multi-select & bulk delete FAB should display StatefulSet PVC warning
                _click_label(drv, "Select all")
                bulk_sel, _ = _wait_for_any(drv, ['label:"Remove selected"', 'label:"Delete selected"'], timeout=10.0)
                drv.click(f"{bulk_sel} nth=0")
                _wait_for_text_containing(drv, ("StatefulSet Volumes",), timeout=10.0)
                drv.key("escape")

                # Duplicate install of already-existing release name 'rel-a' surfaces Helm error
                _click_label(drv, "Charts")
                _click_label(drv, "sample-app")
                _click_label(drv, "Install")
                _click_bottom_most(drv, ['label:"Release name"', 'label:"Name"'])
                drv.key("ctrl-a")
                drv.type_text("rel-a")
                _click_bottom_most(drv, ['label:"Install"'])
                _wait_for_text_containing(drv, ("cannot re-use a name", "already exists", "error", "failed"), timeout=15.0)
                self.assertIsNotNone(
                    srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.rel-a.v1", namespace="default")
                )
                self.assertIsNone(
                    srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.rel-a.v2", namespace="default"),
                    "Duplicate install must not create revision 2 secret",
                )


# ---------------------------------------------------------------------------
# F17 Edges — Exit 15s/Restart, Bad CWD, Ctrl+W/Ctrl+C, Bad Shell, Offline, Reap
# ---------------------------------------------------------------------------


class TestF17PtyTerminalEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F17."""

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Non-zero shell exit displays 15s auto-close notice and Restart session respawns live PTY",
    )
    def test_f17_edge_nonzero_exit_code_displays_15s_autoclose_and_restart(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-exit-ctx", filename="pty_exit.yaml")
            restarted_file = env.root / "restarted.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-exit-ctx")
                _open_terminal_tab(drv)
                drv.type_text("exit 42\n")
                _wait_for_text_containing(
                    drv,
                    ("Terminal will auto-close in 15 seconds", "Restart session"),
                    timeout=12.0,
                )
                _click_label(drv, "Restart session")
                drv.wait_ms(400)
                drv.type_text(f'echo RESTART_OK > "{restarted_file}"\n')
                self.assertEqual(_wait_for_file(restarted_file, timeout=12.0).strip(), "RESTART_OK")

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Pre-seeded non-existent terminalCWD falls back cleanly to valid existing working directory",
    )
    def test_f17_edge_invalid_terminal_cwd_falls_back_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-badcwd-ctx", filename="pty_badcwd.yaml")
            cid = cluster_id_for(kc, "pty-badcwd-ctx")
            pwd_file = env.root / "fallback_pwd.txt"
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "pty-badcwd-ctx",
                            "preferences": {"terminalCWD": "/nonexistent/kh/cwd/999"},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-badcwd-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'pwd > "{pwd_file}"\n')
                fallback_pwd = _wait_for_file(pwd_file, timeout=12.0).strip()
                self.assertTrue(Path(fallback_pwd).is_dir(), f"Expected valid fallback CWD, got {fallback_pwd!r}")
                self.assertNotEqual(fallback_pwd, "/nonexistent/kh/cwd/999")

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Ctrl+W does not close focused Terminal tab and Ctrl+C interrupts running foreground command",
    )
    def test_f17_edge_ctrl_w_does_not_close_terminal_tab_and_ctrl_c_interrupts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-keys-ctx", filename="pty_keys.yaml")
            bad_file = env.root / "not_interrupted.txt"
            ok_file = env.root / "after_sigint.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-keys-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'sleep 30 && echo NOT_INTERRUPTED > "{bad_file}"\n')
                drv.wait_ms(300)

                # Ctrl+W must be protected inside Terminal and NOT close the Dock tab
                drv.key("ctrl-w")
                drv.wait_ms(200)
                _wait_for_text_containing(drv, ("Terminal",), timeout=10.0)

                # Ctrl+C must send SIGINT to running sleep 30
                drv.key("ctrl-c")
                drv.wait_ms(300)
                drv.type_text(f'echo AFTER_SIGINT > "{ok_file}"\n')
                self.assertEqual(_wait_for_file(ok_file, timeout=12.0).strip(), "AFTER_SIGINT")
                self.assertFalse(bad_file.exists(), "sleep 30 was not interrupted by Ctrl+C")

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Invalid custom preferences.shell binary surfaces error/restart UI or falls back to working shell",
    )
    def test_f17_edge_custom_invalid_shell_path_surfaces_error_without_crash(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # Remove pre-existing warning/crashloop fixtures so ClusterIssues has zero pre-existing 'failed' text
            srv.delete_resource("", "v1", "events", "crashloop-pod.backoff", namespace="default")
            srv.delete_resource("", "v1", "pods", "crashloop-pod", namespace="default")
            kc = _write_single_kc(env, srv, ctx_name="pty-badshell-ctx", filename="pty_badshell.yaml")
            fallback_sentinel = env.root / "fallback_shell_ok.txt"
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"shell": "/nonexistent/kh-shell-binary"}},
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-badshell-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                pre_err = _find_text_containing(
                    drv,
                    ("kh-shell-binary", "no such file", "spawn", "failed to start", "not found", "exited", "error", "failed"),
                    timeout=1.0,
                )
                self.assertIsNone(
                    pre_err,
                    f"Unexpected pre-existing shell/cluster error text before opening Terminal tab: {pre_err!r}",
                )

                _open_terminal_tab(drv)
                drv.type_text(f'echo FALLBACK_SHELL_OK > "{fallback_sentinel}"\n')

                # Either genuine new shell-spawn error/exit text appears (not always-present toolbar chrome)
                # OR fallback shell executes command cleanly
                handled = False
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    if fallback_sentinel.exists() and "FALLBACK_SHELL_OK" in fallback_sentinel.read_text(encoding="utf-8", errors="replace"):
                        handled = True
                        break
                    err_el = _find_text_containing(
                        drv,
                        ("kh-shell-binary", "no such file", "spawn", "failed to start", "not found", "exited", "error", "failed"),
                        timeout=1.5,
                    )
                    if err_el is not None:
                        handled = True
                        break
                    time.sleep(0.2)
                self.assertTrue(
                    handled,
                    "Expected invalid preferences.shell to either show genuine shell-spawn error/exit feedback or fall back to a working shell",
                )
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Offline kubectl download failure falls back cleanly to system/bundled kubectl in Terminal",
    )
    def test_f17_edge_kubectl_download_failure_offline_falls_back_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(git_version="v1.99.99-offline") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-kfb-ctx", filename="pty_kfb.yaml")
            out_file = env.root / "fallback_k.txt"
            dead_port = _free_local_port()
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"downloadKubectlBinaries": True}})
            offline_env = env.app_env(
                {
                    "HTTP_PROXY": f"http://127.0.0.1:{dead_port}",
                    "HTTPS_PROXY": f"http://127.0.0.1:{dead_port}",
                    "NO_PROXY": "127.0.0.1,localhost",
                }
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=offline_env,
            ) as drv:
                _connect_cluster(drv, "pty-kfb-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'kubectl version --client > "{out_file}"\n')
                kout = _wait_for_file(out_file, timeout=15.0)
                self.assertIn("Client Version", kout, f"Expected fallback kubectl client output, got: {kout!r}")

    @e2e_test(
        tier=2,
        features=["F17"],
        summary="Closing a Terminal Dock tab terminates and reaps the child PTY process with zero leak",
    )
    def test_f17_edge_closing_terminal_tab_reaps_child_pty_process(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-reap-ctx", filename="pty_reap.yaml")
            pid_file = env.root / "child.pid"
            child_pid: int | None = None
            try:
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc,
                    env_overrides=env.app_env(),
                ) as drv:
                    _connect_cluster(drv, "pty-reap-ctx")
                    _open_terminal_tab(drv)
                    drv.type_text(f'sh -c \'echo $$ > "{pid_file}"; exec sleep 120\'\n')
                    child_pid = int(_wait_for_file(pid_file, timeout=12.0).strip())
                    os.kill(child_pid, 0)  # Confirm alive before tab close

                    # Close the active Terminal Dock tab (NOT Close Dock panel minimize!)
                    _close_active_dock_tab(drv, tab_hint="Terminal")
                    reaped = False
                    deadline = time.monotonic() + 6.0
                    while time.monotonic() < deadline:
                        try:
                            os.kill(child_pid, 0)
                        except ProcessLookupError:
                            reaped = True
                            break
                        time.sleep(0.15)
                    self.assertTrue(reaped, f"Child PTY process {child_pid} leaked after closing Terminal tab")
            finally:
                if child_pid is not None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        os.kill(child_pid, signal.SIGKILL)


# ---------------------------------------------------------------------------
# F18 Edges — Node Shell Failed/Pending/RBAC/Empty-Image & Pod Exec/Attach Errs
# ---------------------------------------------------------------------------


class TestF18NodeShellAndPodExecEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F18."""

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Node Shell pod transitioning to Failed phase aborts wait and auto-deletes node-shell-* pod",
    )
    def test_f18_edge_node_shell_pod_failed_phase_aborts_and_deletes_pod(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-fail-ctx", filename="nshell_fail.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-fail-ctx")
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    timeout=12.0,
                )
                pod_name = reqs[-1].body_json()["metadata"]["name"]
                stored = srv.get_resource("", "v1", "pods", pod_name, namespace="kube-system")
                self.assertIsNotNone(stored)
                stored["status"] = {"phase": "Failed", "reason": "ImagePullBackOff"}
                srv.put_resource("", "v1", "pods", stored, namespace="kube-system")

                _wait_for_requests(
                    srv,
                    method="DELETE",
                    path_contains=f"/api/v1/namespaces/kube-system/pods/{pod_name}",
                    timeout=12.0,
                )
                remaining = [
                    p for p in srv.list_resources("", "v1", "pods", namespace="kube-system")
                    if p.get("metadata", {}).get("name", "").startswith("node-shell-")
                ]
                self.assertEqual(remaining, [])

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Closing Node Shell Dock tab while pod is still Pending immediately deletes node-shell-* pod",
    )
    def test_f18_edge_node_shell_tab_closed_while_pending_deletes_pod(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-pend-ctx", filename="nshell_pend.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-pend-ctx")
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    timeout=12.0,
                )
                pod_name = reqs[-1].body_json()["metadata"]["name"]

                # Close the active Node Shell Dock tab (NOT Close Dock panel minimize!)
                _close_active_dock_tab(drv, tab_hint="Node")

                _wait_for_requests(
                    srv,
                    method="DELETE",
                    path_contains=f"/api/v1/namespaces/kube-system/pods/{pod_name}",
                    timeout=12.0,
                )
                remaining = [
                    p for p in srv.list_resources("", "v1", "pods", namespace="kube-system")
                    if p.get("metadata", {}).get("name", "").startswith("node-shell-")
                ]
                self.assertEqual(remaining, [])

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Read-only RBAC (non-admin SSAR/SSRR) hides/disables Node Shell action with zero kube-system pod POSTs",
    )
    def test_f18_edge_node_shell_rbac_or_create_error_surfaces_in_terminal(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=True,
                allowed_rules=[
                    {"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["nodes", "pods", "namespaces"]},
                ],
            )
            kc = _write_single_kc(env, srv, ctx_name="nshell-rbac-ctx", filename="nshell_rbac.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-rbac-ctx")
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/apis/authorization.k8s.io/v1/selfsubject",
                    timeout=12.0,
                )
                _click_label(drv, "Nodes")
                _wait_for_requests(srv, method="GET", path_contains="/api/v1/nodes", timeout=12.0)
                _wait_for_label(drv, "worker-0", timeout=15.0)
                _open_row_menu(drv, "worker-0")

                # Wait for a guaranteed always-present menu item so the row menu is definitely open
                _wait_for_any(drv, ['label:"View Details"', 'label:"Edit"', 'label:"Cordon"'], timeout=10.0)

                shell_reply = drv.find('label:"Shell"')
                visible_shell = [
                    el for el in (shell_reply.get("elements") or []) if _element_matches_selector(el, 'label:"Shell"')
                ]
                self.assertTrue(
                    not visible_shell or bool(visible_shell[0].get("disabled", False)),
                    f"Non-admin RBAC must hide or disable Node Shell action; found enabled: {visible_shell!r}",
                )

                post_pods = srv.get_requests(method="POST", path_contains="/api/v1/namespaces/kube-system/pods")
                self.assertEqual(post_pods, [], f"Non-admin RBAC must not POST kube-system pods: {post_pods!r}")
                remaining = [
                    p for p in srv.list_resources("", "v1", "pods", namespace="kube-system")
                    if p.get("metadata", {}).get("name", "").startswith("node-shell-")
                ]
                self.assertEqual(remaining, [], "Non-admin RBAC must not leave any node-shell-* pods in kube-system")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Empty nodeShellImage and imagePullSecret fall back to docker.io/alpine:3.13 with no imagePullSecrets",
    )
    def test_f18_edge_node_shell_empty_image_falls_back_to_default_alpine(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-def-ctx", filename="nshell_def.yaml")
            cid = cluster_id_for(kc, "nshell-def-ctx")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "nshell-def-ctx",
                            "preferences": {"nodeShellImage": "", "imagePullSecret": ""},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-def-ctx")
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    timeout=12.0,
                )
                spec = reqs[-1].body_json()["spec"]
                self.assertEqual(spec["containers"][0]["image"], "docker.io/alpine:3.13")
                self.assertFalse(spec.get("imagePullSecrets"), f"Expected no imagePullSecrets, got {spec.get('imagePullSecrets')!r}")

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Pod Shell exec against a deleted pod surfaces real error/not-found feedback while keeping Dock operable",
    )
    def test_f18_edge_pod_exec_deleted_or_invalid_pod_surfaces_error(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="exec-del-ctx", filename="exec_del.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "exec-del-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_requests(srv, method="GET", path_contains="/pods", timeout=12.0)
                _wait_for_label(drv, "crashloop-pod", timeout=15.0)
                _open_row_menu(drv, "crashloop-pod")
                srv.delete_resource("", "v1", "pods", "crashloop-pod", namespace="default")
                # Also disable v1/pods in MockK8sServer discovery so /exec returns genuine HTTP 404 NotFound
                srv.remove_resource_from_discovery("", "v1", "pods")
                _click_label(drv, "Shell")

                _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/default/pods/crashloop-pod",
                    predicate=lambda r: r.status_code == 404,
                    timeout=10.0,
                )
                _wait_for_text_containing(
                    drv,
                    ("Error", "NotFound", "not found", "404", "could not find", "Disconnected", "Failed"),
                    timeout=12.0,
                )
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F18"],
        summary="Pod Attach server-side stream disconnect transitions cleanly without freezing GPUI driver",
    )
    def test_f18_edge_pod_attach_stream_disconnect_transitions_cleanly(self) -> None:
        with IsolatedTestEnv() as env:
            srv = MockK8sServer()
            srv.start()
            try:
                srv.seed_default_cluster()
                kc = _write_single_kc(env, srv, ctx_name="att-drop-ctx", filename="att_drop.yaml")

                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc,
                    env_overrides=env.app_env(),
                ) as drv:
                    _connect_cluster(drv, "att-drop-ctx")
                    _click_label(drv, "Workloads")
                    _click_label(drv, "Pods")
                    _open_row_menu(drv, "web-app-0")
                    _click_label(drv, "Attach")
                    _wait_for_requests(
                        srv,
                        path_contains="/api/v1/namespaces/default/pods/web-app-0/attach",
                        timeout=12.0,
                    )
                    # Abruptly drop server connection while attach session is live
                    srv.stop()
                    drv.wait_ms(800)
                    self.assertTrue(drv.windows().get("ok"))
                    self.assertNotIn("panicked at", drv.stderr_text())
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
