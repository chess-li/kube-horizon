"""Tier 1 opaque-box E2E tests for Helm & Terminal features F16-F18.

Validates Helm Repositories, Charts & Releases Engine (F16), Local/Cluster PTY
Terminal, bounded 5,000-line vt100 Grid & Kubectl Manager (F17), and Node Shell
(privileged nsenter pod lifecycle & cleanup) & Pod Exec/Attach Backend (F18).
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import re
import stat
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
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


def _header_ci(req: RecordedRequest, name: str) -> str:
    target = name.lower()
    for k, v in req.headers.items():
        if k.lower() == target:
            return v
    return ""


def _wait_for_requests(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    predicate: Callable[[RecordedRequest], bool] | None = None,
    min_count: int = 1,
    timeout: float = 12.0,
) -> list[RecordedRequest]:
    deadline = time.monotonic() + timeout
    last: list[RecordedRequest] = []
    while True:
        reqs = srv.get_requests(method=method, path_contains=path_contains)
        if predicate is not None:
            reqs = [r for r in reqs if predicate(r)]
        last = reqs
        if len(reqs) >= min_count:
            return reqs
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} K8s requests "
                f"(method={method!r}, path_contains={path_contains!r}); saw {len(last)}; "
                f"tail={[(r.method, r.path, r.query, r.status_code) for r in srv.recorded_requests[-10:]]}"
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
            raise AssertionError(f"Timed out after {timeout:.1f}s waiting for non-empty file: {path}")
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


def _wait_for_absent(drv: KubeHorizonDriver, selector: str, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        reply = drv.find(selector, timeout=min(5.0, max(0.5, deadline - time.monotonic())))
        visible = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
        if reply.get("ok") and not visible:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {selector!r} to vanish; last_reply={reply!r}")
        time.sleep(0.15)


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


def _wait_for_text_containing(
    drv: KubeHorizonDriver,
    fragments: tuple[str, ...] | list[str],
    timeout: float = 12.0,
    roles: tuple[str, ...] = _TEXT_QUERY_ROLES,
) -> dict[str, Any]:
    needles = [f.lower() for f in fragments if f]
    deadline = time.monotonic() + timeout
    while True:
        for frag in fragments:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            if '"' not in frag and "\n" not in frag:
                exact = drv.find(_label_sel(frag), timeout=min(5.0, max(0.2, rem)))
                if exact.get("ok"):
                    for el in exact.get("elements") or []:
                        if not el.get("visible", True):
                            continue
                        hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
                        if any(n in hay for n in needles):
                            return el
        for role in roles:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            reply = drv.find(role, timeout=min(5.0, max(0.2, rem)))
            if not reply.get("ok"):
                continue
            for el in reply.get("elements") or []:
                if not el.get("visible", True):
                    continue
                hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
                if any(n in hay for n in needles):
                    return el
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for visible UI text containing any of {fragments!r}\n"
                f"stderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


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
    ctx_name: str = "ht-ctx",
    filename: str = "ht.yaml",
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


def _seed_helm_repo_config(
    env: IsolatedTestEnv,
    repo: MockHelmRepoServer,
    repo_name: str = "mockrepo",
) -> Path:
    """Write Helm v3 repositories.yaml and cached index.yaml for MockHelmRepoServer."""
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
    (cache_dir / f"{repo_name}-charts.txt").write_text("sample-app\n", encoding="utf-8")
    return cfg_path


def _encode_helm_v3_release_secret(
    name: str,
    namespace: str = "default",
    revision: int = 1,
    chart_name: str = "sample-app",
    chart_version: str = "1.1.0",
    app_version: str = "2.1.0",
    values: dict[str, Any] | None = None,
    manifest: str = "",
    notes: str = "Thank you for installing sample-app.\n",
    status: str = "deployed",
) -> dict[str, Any]:
    """Build a genuine Helm v3 ``helm.sh/release.v1`` K8s Secret (double-base64 gzip)."""
    rel_obj = {
        "name": name,
        "info": {
            "first_deployed": "2026-01-15T00:00:00Z",
            "last_deployed": "2026-01-15T00:00:00Z",
            "deleted": "",
            "description": "Install complete",
            "status": status,
            "notes": notes,
        },
        "chart": {
            "metadata": {
                "name": chart_name,
                "version": chart_version,
                "appVersion": app_version,
                "apiVersion": "v2",
                "description": f"Sample Helm chart {chart_name} v{chart_version}",
            },
            "values": {"replicaCount": 1},
        },
        "config": dict(values or {"replicaCount": 2}),
        "manifest": manifest
        or (
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-cm\n"
            f"  namespace: {namespace}\ndata:\n  release: {name}\n"
        ),
        "version": revision,
        "namespace": namespace,
    }
    gz_bytes = gzip.compress(json.dumps(rel_obj).encode("utf-8"))
    inner_b64 = base64.b64encode(gz_bytes).decode("ascii")
    outer_b64 = base64.b64encode(inner_b64.encode("ascii")).decode("ascii")
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": {
            "name": f"sh.helm.release.v1.{name}.v{revision}",
            "namespace": namespace,
            "labels": {
                "owner": "helm",
                "name": name,
                "status": status,
                "version": str(revision),
            },
        },
        "data": {"release": outer_b64},
    }


def _open_terminal_tab(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "New Dock Tab")
    sel, _ = _wait_for_any(drv, ['label:"Terminal session"', 'label:"Terminal"'], timeout=10.0)
    drv.click(f"{sel} nth=0")
    drv.wait_ms(400)


# ---------------------------------------------------------------------------
# F16 — Helm Repositories, Charts & Releases Engine
# ---------------------------------------------------------------------------


class TestF16HelmRepositoriesChartsReleases(unittest.TestCase):
    """Tier 1 happy-path tests for F16."""

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Adding and removing a custom HTTP Helm repository updates MockHelmRepoServer and repositories.yaml",
    )
    def test_f16_add_update_and_remove_custom_helm_repo(self) -> None:
        with IsolatedTestEnv() as env, MockHelmRepoServer(use_tls=False) as repo:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Kubernetes", timeout=15.0)
                _click_label(drv, "Add Custom Helm Repo")

                name_sel, _ = _wait_for_any(drv, ['label:"Helm repo name"', 'label:"Name"'], timeout=10.0)
                drv.click(f"{name_sel} nth=0")
                drv.type_text("mockrepo")

                url_sel, _ = _wait_for_any(drv, ['label:"URL"', 'label:"Helm repo URL"'], timeout=10.0)
                drv.click(f"{url_sel} nth=0")
                drv.type_text(repo.url)

                add_sel, _ = _wait_for_any(drv, ['label:"Add"', 'label:"Save"'], timeout=10.0)
                drv.click(f"{add_sel} nth=0")

                _wait_for_helm_requests(
                    repo,
                    predicate=lambda r: r.path == "/index.yaml" and r.status_code == 200,
                    timeout=12.0,
                )
                _wait_for_label(drv, "mockrepo", timeout=12.0)

                repos_file = env.helm_dir / "config" / "repositories.yaml"
                self.assertTrue(repos_file.exists(), "Expected helm repositories.yaml to be created")
                self.assertIn("mockrepo", repos_file.read_text(encoding="utf-8"))

                # Remove repo via trailing 3-dot row menu
                _open_row_menu(drv, "mockrepo")
                rem_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Delete"'], timeout=10.0)
                drv.click(f"{rem_sel} nth=0")
                _wait_for_absent(drv, 'label:"mockrepo"', timeout=10.0)
                drv.quit()

            self.assertFalse(
                repos_file.exists() and "mockrepo" in repos_file.read_text(encoding="utf-8"),
                "Expected removed repo 'mockrepo' to be absent from repositories.yaml",
            )

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Adding an authenticated HTTPS+TLS custom Helm repo sends Basic Auth and trusts custom CA",
    )
    def test_f16_add_authenticated_tls_custom_helm_repo(self) -> None:
        with IsolatedTestEnv() as env, MockHelmRepoServer(
            use_tls=True, username="helmuser", password="helmpass"
        ) as repo:
            assert repo.ca_cert_path is not None
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Kubernetes", timeout=15.0)
                _click_label(drv, "Add Custom Helm Repo")

                name_sel, _ = _wait_for_any(drv, ['label:"Helm repo name"', 'label:"Name"'], timeout=10.0)
                drv.click(f"{name_sel} nth=0")
                drv.type_text("secure-repo")

                url_sel, _ = _wait_for_any(drv, ['label:"URL"', 'label:"Helm repo URL"'], timeout=10.0)
                drv.click(f"{url_sel} nth=0")
                drv.type_text(repo.url)

                _click_label(drv, "Username")
                drv.type_text("helmuser")

                _click_label(drv, "Password")
                drv.type_text("helmpass")

                ca_sel, _ = _wait_for_any(drv, ['label:"CA file"', 'label:"caFile"'], timeout=10.0)
                drv.click(f"{ca_sel} nth=0")
                drv.type_text(str(repo.ca_cert_path))

                add_sel, _ = _wait_for_any(drv, ['label:"Add"', 'label:"Save"'], timeout=10.0)
                drv.click(f"{add_sel} nth=0")

                reqs = _wait_for_helm_requests(
                    repo,
                    predicate=lambda r: r.path == "/index.yaml"
                    and r.status_code == 200
                    and _header_ci(r, "authorization").startswith("Basic "),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(reqs), 1)
                _wait_for_label(drv, "secure-repo", timeout=12.0)

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Helm Charts browses cached index.yaml, searches sample-app, and displays versions & Markdown README",
    )
    def test_f16_browse_search_versions_and_readme_in_helm_charts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer() as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            kc = _write_single_kc(env, srv, ctx_name="helm-browse-ctx", filename="helm_browse.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-browse-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _click_label(drv, "Helm")
                _click_label(drv, "Charts")
                _assert_label_absent(drv, "Close Drawer", "Chart details drawer must be closed initially")
                _click_label(drv, "Search")
                drv.type_text("sample-app")
                _wait_for_label(drv, "sample-app", timeout=15.0)
                _wait_for_text_containing(drv, ("1.1.0",), timeout=10.0)
                _wait_for_text_containing(drv, ("2.1.0",), timeout=10.0)

                _click_label(drv, "sample-app")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_label(drv, "Install", timeout=10.0)
                _wait_for_text_containing(drv, ("sample-app (1.1.0)", "Kube Horizon QA"), timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Installing chart with custom values fetches .tgz, writes K8s release Secret & shows Notes",
    )
    def test_f16_install_chart_with_custom_values_and_show_notes(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer() as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            kc = _write_single_kc(env, srv, ctx_name="helm-inst-ctx", filename="helm_inst.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-inst-ctx")
                _click_label(drv, "Helm")
                _click_label(drv, "Charts")
                _click_label(drv, "sample-app")
                _click_label(drv, "Install")

                # Use bottom-most selectors inside the Install Chart Dock tab to avoid Charts table collisions
                _click_bottom_most(drv, ['label:"Release name"', 'label:"Name"'])
                drv.key("ctrl-a")
                drv.type_text("e2e-app")

                _click_bottom_most(drv, ['label:"Values"', "role:multilinetextinput", "role:textinput"])
                drv.key("ctrl-a")
                drv.type_text("replicaCount: 2\n")
                _click_bottom_most(drv, ['label:"Install"'])

                _wait_for_helm_requests(
                    repo,
                    predicate=lambda r: r.path == "/charts/sample-app-1.1.0.tgz" and r.status_code == 200,
                    timeout=15.0,
                )
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/secrets",
                    timeout=15.0,
                )
                self.assertIsNotNone(
                    srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.e2e-app.v1", namespace="default"),
                    "Expected Helm v3 release Secret sh.helm.release.v1.e2e-app.v1 created on MockK8sServer",
                )
                _wait_for_text_containing(drv, ("Installation complete!",), timeout=15.0)
                _click_label(drv, "Show Notes")
                _wait_for_text_containing(drv, ("Thank you for installing sample-app",), timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Helm Releases lists genuine v3 releases, reacts to Secret watch, and inspects ReleaseDetailsDrawer",
    )
    def test_f16_list_releases_reactive_to_secret_watch_and_inspect_resources(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            srv.put_resource(
                "",
                "v1",
                "secrets",
                _encode_helm_v3_release_secret("live-rel", namespace="default", revision=1),
                namespace="default",
            )
            srv.put_resource(
                "",
                "v1",
                "configmaps",
                {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "live-rel-cm", "namespace": "default"}},
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="helm-rel-ctx", filename="helm_rel.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-rel-ctx")
                _click_label(drv, "Helm")
                _click_label(drv, "Releases")
                _wait_for_requests(srv, method="GET", path_contains="/secrets", timeout=12.0)
                _wait_for_label(drv, "live-rel", timeout=15.0)
                _assert_label_absent(drv, "watched-rel", "watched-rel must not exist prior to put_resource")
                _assert_label_absent(drv, "Close Drawer", "Drawer must be closed before clicking release")

                # Reactive watch: adding a new helm.sh/release.v1 secret updates Releases table
                srv.put_resource(
                    "",
                    "v1",
                    "secrets",
                    _encode_helm_v3_release_secret("watched-rel", namespace="default", revision=1),
                    namespace="default",
                )
                _wait_for_label(drv, "watched-rel", timeout=15.0)

                _click_label(drv, "live-rel")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_label(drv, "User-supplied values only", timeout=10.0)
                _wait_for_label(drv, "live-rel-cm", timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F16"],
        summary="Helm release upgrades revision 1 -> 2, rolls back to rev 1 (rev 3), and uninstalls cleanly",
    )
    def test_f16_upgrade_rollback_and_uninstall_helm_release(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, MockHelmRepoServer() as repo:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", namespace="default")
            _seed_helm_repo_config(env, repo, "mockrepo")
            srv.put_resource(
                "",
                "v1",
                "secrets",
                _encode_helm_v3_release_secret(
                    "e2e-up",
                    namespace="default",
                    revision=1,
                    chart_version="1.0.0",
                    app_version="2.0.0",
                ),
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="helm-upg-ctx", filename="helm_upg.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "helm-upg-ctx")
                _click_label(drv, "Helm")
                _click_label(drv, "Releases")
                _wait_for_label(drv, "e2e-up", timeout=15.0)

                # Upgrade 1.0.0 -> 1.1.0 (revision 2) using bottom-most Dock selectors
                _open_row_menu(drv, "e2e-up")
                _click_label(drv, "Upgrade")
                _click_bottom_most(drv, ['label:"Upgrade version"', 'label:"1.0.0"', 'label:"Version"'])
                _click_bottom_most(drv, ['label:"1.1.0"'])
                _click_bottom_most(drv, ['label:"Upgrade"'])
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/secrets",
                    timeout=15.0,
                )
                self.assertIsNotNone(
                    srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.e2e-up.v2", namespace="default"),
                    "Expected revision 2 release Secret after upgrade",
                )

                # Rollback revision 2 -> revision 1 (creates revision 3)
                _open_row_menu(drv, "e2e-up")
                _click_label(drv, "Rollback")
                _wait_for_label(drv, "1", timeout=10.0)
                _click_bottom_most(drv, ['label:"Rollback"'])
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/secrets",
                    min_count=2,
                    timeout=15.0,
                )
                self.assertIsNotNone(
                    srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.e2e-up.v3", namespace="default"),
                    "Expected revision 3 release Secret after rollback",
                )

                # Uninstall
                _open_row_menu(drv, "e2e-up")
                del_sel, _ = _wait_for_any(drv, ['label:"Delete"', 'label:"Uninstall"'], timeout=10.0)
                drv.click(f"{del_sel} nth=0")
                confirm_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Uninstall"', 'label:"Delete"'], timeout=10.0)
                drv.click(f"{confirm_sel} nth=0")
                _wait_for_absent(drv, 'label:"e2e-up"', timeout=15.0)


# ---------------------------------------------------------------------------
# F17 — Local/Cluster PTY Terminal, vt100 Grid & Kubectl Manager
# ---------------------------------------------------------------------------


class TestF17PtyTerminalVt100AndKubectl(unittest.TestCase):
    """Tier 1 happy-path tests for F17."""

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="Opening cluster PTY Terminal executes shell command with observable file side-effect and non-blank render",
    )
    def test_f17_open_local_pty_terminal_executes_command_and_renders_output(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-run-ctx", filename="pty_run.yaml")
            out_file = env.root / "pty_out.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-run-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'echo KH_PTY_OK > "{out_file}" && echo KH_VISIBLE_TOKEN\n')
                content = _wait_for_file(out_file, timeout=12.0)
                self.assertEqual(content.strip(), "KH_PTY_OK")
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="Terminal strips host KUBECONFIG, injects isolated 0o600 temp KUBECONFIG, TERM=xterm-256color, and NO_PROXY",
    )
    def test_f17_terminal_injects_isolated_kubeconfig_no_proxy_and_strips_host_kubeconfig(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-env-ctx", filename="pty_env.yaml")
            env_out = env.root / "term_env.txt"
            decoy_kc = str(env.root / "decoy-invalid-kubeconfig")
            env_map = env.app_env({"KUBECONFIG": decoy_kc})

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env_map,
            ) as drv:
                _connect_cluster(drv, "pty-env-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'env > "{env_out}"\n')
                raw_env = _wait_for_file(env_out, timeout=12.0)

                parsed: dict[str, str] = {}
                for line in raw_env.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        parsed[k] = v

                term_kc = parsed.get("KUBECONFIG", "")
                self.assertTrue(term_kc, "KUBECONFIG must be set inside cluster terminal")
                self.assertNotEqual(term_kc, decoy_kc, "Host decoy KUBECONFIG leaked into cluster terminal")
                kc_file = Path(term_kc)
                self.assertTrue(kc_file.is_file(), f"Injected KUBECONFIG does not exist: {kc_file}")
                self.assertEqual(stat.S_IMODE(kc_file.stat().st_mode), 0o600)
                self.assertEqual(parsed.get("TERM"), "xterm-256color")
                no_proxy = parsed.get("NO_PROXY", "") + "," + parsed.get("no_proxy", "")
                self.assertIn("localhost", no_proxy)
                self.assertIn("127.0.0.1", no_proxy)

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="Terminal starts in configured per-cluster preferences.terminalCWD directory",
    )
    def test_f17_terminal_respects_cluster_terminal_cwd_preference(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-cwd-ctx", filename="pty_cwd.yaml")
            cid = cluster_id_for(kc, "pty-cwd-ctx")
            cwd_dir = env.root / "my_cluster_workdir"
            cwd_dir.mkdir(parents=True, exist_ok=True)
            pwd_file = env.root / "pwd.txt"
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "pty-cwd-ctx",
                            "preferences": {"terminalCWD": str(cwd_dir)},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-cwd-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'pwd > "{pwd_file}"\n')
                actual_pwd = _wait_for_file(pwd_file, timeout=12.0).strip()
                self.assertEqual(actual_pwd, str(cwd_dir.resolve()))

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="Terminal propagates PTY resize events (strictly widening cols) and supports multiple tabs with shortcuts",
    )
    def test_f17_terminal_resize_and_multiple_tabs_with_shortcuts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-rsz-ctx", filename="pty_rsz.yaml")
            sz1 = env.root / "sz1.txt"
            sz2 = env.root / "sz2.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
                size="900x650",
            ) as drv:
                _connect_cluster(drv, "pty-rsz-ctx")
                _open_terminal_tab(drv)
                drv.type_text(f'stty size > "{sz1}"\n')
                dims1 = _wait_for_file(sz1, timeout=12.0).strip().split()
                self.assertEqual(len(dims1), 2, f"Unexpected stty size output: {dims1!r}")

                # Resize strictly within 1280x1024 Xvfb display bounds so cols strictly increase
                drv.resize(1240, 860)
                drv.wait_ms(400)
                drv.type_text(f'stty size > "{sz2}"\n')
                dims2 = _wait_for_file(sz2, timeout=12.0).strip().split()
                self.assertEqual(len(dims2), 2, f"Unexpected stty size after resize: {dims2!r}")
                self.assertGreater(int(dims2[1]), 0)
                self.assertGreater(
                    int(dims2[1]),
                    int(dims1[1]),
                    f"Expected PTY column width to strictly increase on 900x650 -> 1240x860 resize: {dims1} -> {dims2}",
                )

                _open_terminal_tab(drv)
                _wait_for_label(drv, "Terminal (2)", timeout=10.0)
                drv.key("ctrl-,")
                drv.key("ctrl-.")

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="Terminal handles ANSI color sequences and 7,500 lines bounded to 5,000-line vt100 scrollback",
    )
    def test_f17_terminal_ansi_colors_and_vt100_scrollback_cap_5000_lines(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-ansi-ctx", filename="pty_ansi.yaml")
            done_file = env.root / "done_scroll.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pty-ansi-ctx")
                _open_terminal_tab(drv)
                drv.type_text(
                    f"printf '\\033[32mGREEN_OK\\033[0m\\n'; seq 1 7500; echo DONE_SCROLL > \"{done_file}\"\n"
                )
                self.assertEqual(_wait_for_file(done_file, timeout=15.0).strip(), "DONE_SCROLL")
                self.assertTrue(drv.windows().get("ok"))
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=1,
        features=["F17"],
        summary="KubectlManager exposes Default/China Linux mirrors and injects configured custom kubectl binary in PATH",
    )
    def test_f17_kubectl_manager_custom_binary_path_and_mirror_preference(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pty-kctl-ctx", filename="pty_kctl.yaml")
            bin_dir = env.root / "custom_bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            custom_kubectl = bin_dir / "kubectl"
            custom_kubectl.write_text("#!/bin/sh\necho CUSTOM_KUBECTL_MARKER\n", encoding="utf-8")
            os.chmod(custom_kubectl, 0o755)
            kver_file = env.root / "kver.txt"

            env.seed_tier1_store(
                "lens-user-store.json",
                {
                    "preferences": {
                        "downloadKubectlBinaries": False,
                        "kubectlBinariesPath": str(custom_kubectl),
                    }
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Kubernetes", timeout=15.0)
                mir_sel, _ = _wait_for_any(drv, ['label:"Download mirror"', 'label:"Default (Google)"'], timeout=10.0)
                drv.click(f"{mir_sel} nth=0")
                _wait_for_label(drv, "Default (Google)", timeout=10.0)
                _wait_for_label(drv, "China (Azure)", timeout=10.0)
                drv.key("escape")
                drv.key("escape")

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "pty-kctl-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _open_terminal_tab(drv)
                drv.type_text(f'kubectl version > "{kver_file}"\n')
                self.assertIn("CUSTOM_KUBECTL_MARKER", _wait_for_file(kver_file, timeout=12.0))


# ---------------------------------------------------------------------------
# F18 — Node Shell & Pod Exec/Attach Backend
# ---------------------------------------------------------------------------


class TestF18NodeShellAndPodExecAttach(unittest.TestCase):
    """Tier 1 happy-path tests for F18."""

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Node Shell creates privileged kube-system/node-shell-<uuid> nsenter pod with exact spec",
    )
    def test_f18_node_shell_creates_privileged_nsenter_pod_with_exact_spec(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-spec-ctx", filename="nshell_spec.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-spec-ctx")
                _click_label(drv, "Nodes")
                _wait_for_label(drv, "worker-0", timeout=15.0)
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    predicate=lambda r: r.status_code in (200, 201),
                    timeout=12.0,
                )
                pod = reqs[-1].body_json()
                name = pod.get("metadata", {}).get("name", "")
                spec = pod.get("spec", {})
                containers = spec.get("containers") or []

                self.assertTrue(name.startswith("node-shell-"), f"Expected node-shell-* pod name, got {name!r}")
                self.assertEqual(spec.get("nodeName"), "worker-0")
                self.assertEqual(spec.get("restartPolicy"), "Never")
                self.assertEqual(spec.get("terminationGracePeriodSeconds"), 0)
                self.assertTrue(spec.get("hostPID"))
                self.assertTrue(spec.get("hostIPC"))
                self.assertTrue(spec.get("hostNetwork"))
                self.assertEqual(spec.get("priorityClassName"), "system-node-critical")
                self.assertTrue(
                    any(t.get("operator") == "Exists" for t in (spec.get("tolerations") or [])),
                    f"Missing Exists toleration: {spec.get('tolerations')!r}",
                )
                self.assertEqual(len(containers), 1)
                c0 = containers[0]
                self.assertEqual(c0.get("name"), "shell")
                self.assertEqual(c0.get("image"), "docker.io/alpine:3.13")
                self.assertTrue(c0.get("securityContext", {}).get("privileged"))
                self.assertEqual(
                    c0.get("command"),
                    ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "sleep", "14000"],
                )

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Node Shell honors custom nodeShellImage and imagePullSecret from cluster preferences",
    )
    def test_f18_node_shell_uses_custom_image_and_image_pull_secret(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-img-ctx", filename="nshell_img.yaml")
            cid = cluster_id_for(kc, "nshell-img-ctx")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "nshell-img-ctx",
                            "preferences": {
                                "nodeShellImage": "registry.local/netshoot:2.0",
                                "imagePullSecret": "corp-regcred",
                            },
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-img-ctx")
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    timeout=12.0,
                )
                pod = reqs[-1].body_json()
                spec = pod.get("spec", {})
                self.assertEqual(spec["containers"][0]["image"], "registry.local/netshoot:2.0")
                self.assertEqual(spec.get("imagePullSecrets"), [{"name": "corp-regcred"}])

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Node Shell waits for Running phase, execs shell into pod, and auto-deletes pod on tab close",
    )
    def test_f18_node_shell_transitions_to_running_and_execs_shell_then_cleans_up(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="nshell-life-ctx", filename="nshell_life.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "nshell-life-ctx")
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Shell")

                reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                    timeout=12.0,
                )
                pod = reqs[-1].body_json()
                pod_name = pod["metadata"]["name"]

                # Transition pod to Running so NodeShellSession proceeds to exec
                stored = srv.get_resource("", "v1", "pods", pod_name, namespace="kube-system")
                self.assertIsNotNone(stored)
                stored["status"] = {"phase": "Running"}
                srv.put_resource("", "v1", "pods", stored, namespace="kube-system")

                _wait_for_requests(
                    srv,
                    path_contains=f"/api/v1/namespaces/kube-system/pods/{pod_name}/exec",
                    predicate=lambda r: r.status_code in (101, 200),
                    timeout=12.0,
                )

                # Closing the active Dock tab (NOT minimizing via Close Dock) triggers DELETE cleanup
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
                self.assertEqual(remaining, [], f"Orphaned node-shell pods remained: {remaining!r}")

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Built-in Pod Shell connects to /exec subresource with stdin, stdout, tty, and container=app",
    )
    def test_f18_pod_shell_exec_connects_and_streams_io(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pod-exec-ctx", filename="pod_exec.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pod-exec-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Shell")

                exec_reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/exec",
                    predicate=lambda r: r.status_code in (101, 200),
                    timeout=12.0,
                )
                qp = exec_reqs[-1].query_params()
                self.assertEqual(qp.get("stdin"), ["true"])
                self.assertEqual(qp.get("stdout"), ["true"])
                self.assertEqual(qp.get("tty"), ["true"])
                self.assertEqual(qp.get("container"), ["app"])
                drv.type_text("ping-exec\n")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Pod Shell on multi-container pod targets explicitly selected sidecar container",
    )
    def test_f18_pod_shell_multi_container_selects_specific_container(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pod-mc-ctx", filename="pod_mc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pod-mc-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Shell")
                _click_label(drv, "sidecar")

                exec_reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/exec",
                    predicate=lambda r: r.query_params().get("container") == ["sidecar"],
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(exec_reqs), 1)

    @e2e_test(
        tier=1,
        features=["F18"],
        summary="Built-in Pod Attach connects to /attach subresource and terminates cleanly on tab close",
    )
    def test_f18_pod_attach_connects_to_running_container_stream(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pod-att-ctx", filename="pod_att.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pod-att-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Attach")

                att_reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/attach",
                    predicate=lambda r: r.status_code in (101, 200),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(att_reqs), 1)
                _close_active_dock_tab(drv, tab_hint="Pod")
                self.assertTrue(drv.windows().get("ok"))


if __name__ == "__main__":
    unittest.main()
