"""Tier 2 Opaque-Box E2E Tests: Boundary, Fault & Edge Cases for Bottom Dock & E2E/RSS Contract (F33–F34).

Covers edge cases, error guards, negative fail-loud checks, and hard ceilings for:
  - F33: Dock <100px auto-collapse, corrupt persisted tabs drop, Close all tabs auto-collapse,
         Terminal Ctrl+W protection & non-zero exit status notice, Pod Logs missing previous HTTP 400
         & 10k-line cap responsiveness, Create Resource invalid YAML submit disable,
         Edit Resource not-found / 422 conflict & invalid YAML, Install Chart 50-char release name cap
         & Upgrade Chart invalid values YAML
  - F34: Invalid CLI flags / missing values fail cleanly, missing binary resolvers fail loud (after
         verifying real ambient binary first — zero tautology!), release binary ignores GPUI_KIT_DRIVER
         & ELF guard rejects driver binary, invalid DISPLAY fails loud without hang, strict RSS ceiling
         breach triggers AssertionError + /proc smaps dump, invalid KUBE_HORIZON_RSS_DURATION_SECS & bad X11 display

Pure Python 3.12 stdlib + ``tests.e2e.harness`` only. Zero skips, zero mock-only tautologies.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import subprocess
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    DEFAULT_DISPLAY,
    DEFAULT_VK_DRIVER_FILES,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    capture_x11_image,
    cluster_id_for,
    dump_yaml,
    e2e_test,
    resolve_driver_binary,
    resolve_release_binary,
    run_cli,
    run_release_rss_gate,
    verify_clean_release_binary,
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Opaque-Box Helpers (Non-TestCase Module Functions)
# ---------------------------------------------------------------------------

_INPUT_ROLES: tuple[str, ...] = (
    "role:textinput",
    "role:multilinetextinput",
    "role:urlinput",
    "role:passwordinput",
    "role:numberinput",
    "role:searchinput",
    "role:editablecombobox",
    "role:emailinput",
)

_NON_INPUT_TEXT_ROLES: tuple[str, ...] = (
    "role:listitem",
    "role:listboxoption",
    "role:menuitem",
    "role:menuitemcheckbox",
    "role:button",
    "role:tab",
    "role:label",
    "role:textrun",
    "role:heading",
    "role:cell",
    "role:gridcell",
    "role:columnheader",
    "role:treeitem",
    "role:row",
    "role:link",
    "role:status",
    "role:alert",
    "role:log",
    "role:dialog",
    "role:alertdialog",
    "role:checkbox",
    "role:switch",
    "role:combobox",
)

_TEXT_ROLES: tuple[str, ...] = _NON_INPUT_TEXT_ROLES + _INPUT_ROLES


def _escape_label(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _label_sel(text: str) -> str:
    return f'label:"{_escape_label(text)}"'


def _norm_text(text: str) -> str:
    return text.replace("\u200b", "")


def _el_center(el: dict[str, Any]) -> tuple[float, float]:
    b = el.get("bounds") or {}
    return (
        float(b.get("x", 0.0)) + float(b.get("width", 0.0)) / 2.0,
        float(b.get("y", 0.0)) + float(b.get("height", 0.0)) / 2.0,
    )


def _has_positive_bounds(el: dict[str, Any]) -> bool:
    b = el.get("bounds") or {}
    return float(b.get("width", 0.0)) > 0.0 and float(b.get("height", 0.0)) > 0.0


def _in_sidebar(el: dict[str, Any]) -> bool:
    return float((el.get("bounds") or {}).get("x", 0.0)) < 460.0


def _in_drawer(el: dict[str, Any]) -> bool:
    b = el.get("bounds") or {}
    return float(b.get("x", 0.0)) > 500.0 and float(b.get("y", 0.0)) > 40.0


def _in_dock(el: dict[str, Any]) -> bool:
    return _el_center(el)[1] >= 350.0


def _send_coord_click(
    drv: KubeHorizonDriver,
    el: dict[str, Any],
    description: str,
    button: str | None = None,
    count: int | None = None,
    mods: str | None = None,
) -> dict[str, Any]:
    cx, cy = _el_center(el)
    parts = ["click", f"{cx:.1f}", f"{cy:.1f}", button or "left"]
    if count is not None:
        parts.append(f"count={int(count)}")
    if mods:
        parts.append(f"mods={mods}")
    res = drv.send(" ".join(parts))
    if not res.get("ok"):
        raise AssertionError(
            f"Coordinate click for {description} at ({cx:.1f}, {cy:.1f}) failed: {res!r}"
        )
    return res


def _find_visible_text(
    drv: KubeHorizonDriver,
    substring: str,
    roles: tuple[str, ...] = _TEXT_ROLES,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> list[dict[str, Any]]:
    needle = _norm_text(substring)
    matches: list[dict[str, Any]] = []
    if roles == _TEXT_ROLES and '"' not in substring and "\n" not in substring:
        exact = drv.find(_label_sel(substring))
        for el in exact.get("elements") or []:
            if not el.get("visible", True):
                continue
            if region_filter is not None and not region_filter(el):
                continue
            matches.append(el)
        if matches:
            return matches
    seen: set[tuple[str, str, float, float]] = set()
    for role in roles:
        reply = drv.find(role)
        for el in reply.get("elements") or []:
            if not el.get("visible", True):
                continue
            if region_filter is not None and not region_filter(el):
                continue
            lbl = _norm_text(str(el.get("label") or ""))
            val = _norm_text(str(el.get("value") or ""))
            if needle in lbl or needle in val:
                b = el.get("bounds") or {}
                key = (
                    str(el.get("role") or ""),
                    lbl,
                    round(float(b.get("x", 0.0)), 1),
                    round(float(b.get("y", 0.0)), 1),
                )
                if key not in seen:
                    seen.add(key)
                    matches.append(el)
    return matches


def _wait_for_text(
    drv: KubeHorizonDriver,
    substring: str,
    timeout: float = 15.0,
    roles: tuple[str, ...] = _TEXT_ROLES,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        hits = _find_visible_text(drv, substring, roles=roles, region_filter=region_filter)
        if hits:
            return hits[0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for visible UI text {substring!r}\n"
                f"stderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _wait_for_any_text(
    drv: KubeHorizonDriver,
    substrings: tuple[str, ...],
    timeout: float = 12.0,
    roles: tuple[str, ...] = _TEXT_ROLES,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[str, dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while True:
        for sub in substrings:
            hits = _find_visible_text(drv, sub, roles=roles, region_filter=region_filter)
            if hits:
                return sub, hits[0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for any of {substrings!r}\n"
                f"stderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _click_text(
    drv: KubeHorizonDriver,
    text: str,
    timeout: float = 10.0,
    button: str | None = None,
    count: int | None = None,
    mods: str | None = None,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    roles: tuple[str, ...] = _TEXT_ROLES,
) -> dict[str, Any]:
    """Click a visible, enabled element matching ``text``, strictly enforcing ``region_filter`` and ``not disabled``."""
    sel = _label_sel(text)
    norm_target = _norm_text(text)
    deadline = time.monotonic() + timeout
    while True:
        if roles == _TEXT_ROLES:
            reply = drv.find(sel)
            elements = reply.get("elements") or []
            chosen_idx: int | None = None
            for idx, el in enumerate(elements):
                if not el.get("visible", True) or bool(el.get("disabled", False)):
                    continue
                if region_filter is not None and not region_filter(el):
                    continue
                chosen_idx = idx
                break
            if chosen_idx is not None:
                target_sel = sel if len(elements) == 1 else f"{sel} nth={chosen_idx}"
                return drv.click(target_sel, timeout=timeout, button=button, count=count, mods=mods)

        exact_norm_hits = [
            el
            for el in _find_visible_text(drv, text, roles=roles, region_filter=region_filter)
            if el.get("visible", True)
            and not bool(el.get("disabled", False))
            and _has_positive_bounds(el)
            and _norm_text(str(el.get("label") or "")) == norm_target
        ]
        if exact_norm_hits:
            return _send_coord_click(
                drv, exact_norm_hits[0], repr(text), button=button, count=count, mods=mods
            )

        if time.monotonic() >= deadline:
            sub_hits = [
                el
                for el in _find_visible_text(drv, text, roles=roles, region_filter=region_filter)
                if el.get("visible", True)
                and not bool(el.get("disabled", False))
                and _has_positive_bounds(el)
            ]
            if not sub_hits:
                raise AssertionError(
                    f"Timed out after {timeout:.1f}s waiting for clickable enabled element "
                    f"matching {text!r} (region_filter={region_filter is not None})\n"
                    f"stderr:\n{drv.stderr_text()}"
                )
            return _send_coord_click(
                drv, sub_hits[0], repr(text), button=button, count=count, mods=mods
            )
        time.sleep(0.15)


def _find_visible_inputs(
    drv: KubeHorizonDriver,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    roles: tuple[str, ...] = _INPUT_ROLES,
) -> list[dict[str, Any]]:
    exclude_set = {_norm_text(x).lower() for x in exclude_labels}
    seen_bounds: set[tuple[float, float, float, float]] = set()
    found: list[dict[str, Any]] = []
    for role in roles:
        if exclude_set and role == "role:searchinput":
            continue
        for el in drv.find(role).get("elements") or []:
            if not el.get("visible", True) or bool(el.get("disabled", False)):
                continue
            if not _has_positive_bounds(el):
                continue
            lbl = _norm_text(str(el.get("label") or "")).strip().lower()
            if lbl in exclude_set:
                continue
            if region_filter is not None and not region_filter(el):
                continue
            b = el["bounds"]
            key = (
                round(float(b["x"]), 1),
                round(float(b["y"]), 1),
                round(float(b["width"]), 1),
                round(float(b["height"]), 1),
            )
            if key in seen_bounds:
                continue
            seen_bounds.add(key)
            found.append(el)
    found.sort(key=lambda el: (round(float(el["bounds"]["y"]) / 6.0), round(float(el["bounds"]["x"]), 1)))
    return found


def _find_dock_inputs(
    drv: KubeHorizonDriver,
    multiline: bool | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
) -> list[dict[str, Any]]:
    if multiline is True:
        hits = _find_visible_inputs(
            drv, region_filter=_in_dock, exclude_labels=exclude_labels, roles=("role:multilinetextinput",)
        )
        if hits:
            return hits
        return _find_visible_inputs(drv, region_filter=_in_dock, exclude_labels=exclude_labels)
    if multiline is False:
        single_roles = (
            "role:textinput",
            "role:numberinput",
            "role:urlinput",
            "role:passwordinput",
            "role:editablecombobox",
            "role:emailinput",
        )
        return _find_visible_inputs(
            drv, region_filter=_in_dock, exclude_labels=exclude_labels, roles=single_roles
        )
    return _find_visible_inputs(drv, region_filter=_in_dock, exclude_labels=exclude_labels)


def _click_dock_input(
    drv: KubeHorizonDriver,
    idx: int = 0,
    multiline: bool | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Focus input #idx strictly inside the Bottom Dock safely via coordinate click (never emits nth=-1)."""
    min_count = (idx + 1) if idx >= 0 else abs(idx)
    deadline = time.monotonic() + timeout
    while True:
        inputs = _find_dock_inputs(drv, multiline=multiline, exclude_labels=exclude_labels)
        if len(inputs) >= min_count:
            target = inputs[idx]
            _send_coord_click(drv, target, f"dock input[{idx}]")
            return target
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for dock input[{idx}] multiline={multiline!r} "
                f"(found {len(inputs)}): {inputs!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _click_sidebar(drv: KubeHorizonDriver, label: str) -> dict[str, Any]:
    return _click_text(drv, label, region_filter=_in_sidebar)


def _navigate_section(drv: KubeHorizonDriver, group: str | None, item: str) -> None:
    if group is not None:
        sb_item = [
            el
            for el in (drv.find(_label_sel(item)).get("elements") or [])
            if el.get("visible", True) and _in_sidebar(el)
        ]
        if not sb_item:
            _click_sidebar(drv, group)
    _click_sidebar(drv, item)


def _open_row_menu(
    drv: KubeHorizonDriver,
    row_text: str,
    timeout: float = 10.0,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    row_el = _wait_for_text(drv, row_text, timeout=timeout, region_filter=region_filter)
    _, row_cy = _el_center(row_el)
    same_row: list[tuple[float, dict[str, Any]]] = []
    for el in drv.find("role:button").get("elements") or []:
        if not el.get("visible", True) or bool(el.get("disabled", False)) or not _has_positive_bounds(el):
            continue
        if region_filter is not None and not region_filter(el):
            continue
        bx, by = _el_center(el)
        if abs(by - row_cy) <= 22.0:
            same_row.append((bx, el))
    if not same_row:
        raise AssertionError(f"No trailing 3-dot row action button found for {row_text!r}")
    same_row.sort(key=lambda pair: pair[0], reverse=True)
    return _send_coord_click(drv, same_row[0][1], f"row menu for {row_text!r}")


def _replace_focused_input(drv: KubeHorizonDriver, text: str) -> None:
    drv.key("ctrl-a")
    drv.key("backspace")
    if text:
        drv.type_text(text)


def _wait_for_k8s_request(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    predicate: Callable[[Any], bool] | None = None,
    timeout: float = 12.0,
) -> list[Any]:
    deadline = time.monotonic() + timeout
    while True:
        reqs = srv.get_requests(method=method, path_contains=path_contains)
        if predicate is not None:
            reqs = [r for r in reqs if predicate(r)]
        if reqs:
            return reqs
        if time.monotonic() >= deadline:
            recent = [(r.method, r.path, r.status_code) for r in srv.recorded_requests[-15:]]
            raise AssertionError(
                f"Timed out waiting for MockK8sServer request method={method!r} path_contains={path_contains!r}; "
                f"recent={recent!r}"
            )
        time.sleep(0.15)


def _wait_for_condition(
    fn: Callable[[], Any],
    predicate: Callable[[Any], bool],
    description: str,
    timeout: float = 12.0,
) -> Any:
    deadline = time.monotonic() + timeout
    last_val: Any = None
    while True:
        try:
            last_val = fn()
            if predicate(last_val):
                return last_val
        except json.JSONDecodeError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {description}; last_value={last_val!r}")
        time.sleep(0.15)


def _write_cluster_kc(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "dock-edge-ctx",
    filename: str = "dock_edge.yaml",
) -> tuple[Path, str]:
    ctx: dict[str, Any] = {
        "name": ctx_name,
        "server": srv.url,
        "token": srv.token,
    }
    if srv.use_tls and srv.ca_cert_b64:
        ctx["ca_cert_b64"] = srv.ca_cert_b64
    else:
        ctx["insecure_skip_tls_verify"] = True
    kc = env.write_kubeconfig(filename, contexts=[ctx], current_context=ctx_name)
    return kc, cluster_id_for(kc, ctx_name)


def _write_helm_repo_config(env: IsolatedTestEnv, repo_name: str, helm_srv: MockHelmRepoServer) -> None:
    repo_cfg = env.helm_dir / "config" / "repositories.yaml"
    repo_cfg.parent.mkdir(parents=True, exist_ok=True)
    repos_doc = {
        "apiVersion": "",
        "generated": "2026-01-15T10:00:00Z",
        "repositories": [
            {
                "caFile": str(helm_srv.ca_cert_path) if helm_srv.ca_cert_path else "",
                "certFile": "",
                "insecure_skip_tls_verify": False,
                "keyFile": "",
                "name": repo_name,
                "pass_credentials_all": False,
                "password": "",
                "url": helm_srv.url,
                "username": "",
            }
        ],
    }
    repo_cfg.write_text(dump_yaml(repos_doc), encoding="utf-8")
    idx_path = env.helm_dir / "cache" / "repository" / f"{repo_name}-index.yaml"
    idx_path.parent.mkdir(parents=True, exist_ok=True)
    idx_path.write_text(helm_srv.render_index_yaml(), encoding="utf-8")


def _seed_helm_release_secret(srv: MockK8sServer, release_name: str, namespace: str = "default") -> None:
    srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", "default")
    release_obj = {
        "name": release_name,
        "info": {
            "first_deployed": "2026-01-15T10:00:00Z",
            "last_deployed": "2026-01-15T10:05:00Z",
            "deleted": "",
            "description": "Install complete",
            "status": "deployed",
            "notes": f"Notes for {release_name}\n",
        },
        "chart": {
            "metadata": {"name": "sample-app", "version": "1.0.0", "appVersion": "2.0.0", "apiVersion": "v2", "type": "application"},
            "templates": [],
            "values": {"replicaCount": 1},
            "files": [],
        },
        "config": {"replicaCount": 1},
        "manifest": "",
        "version": 1,
        "namespace": namespace,
    }
    raw_json = json.dumps(release_obj, separators=(",", ":")).encode("utf-8")
    secret_b64 = base64.b64encode(base64.b64encode(gzip.compress(raw_json))).decode("ascii")
    srv.put_resource(
        "",
        "v1",
        "secrets",
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": f"sh.helm.release.v1.{release_name}.v1",
                "namespace": namespace,
                "labels": {"modifiedAt": str(int(time.time())), "name": release_name, "owner": "helm", "status": "deployed", "version": "1"},
            },
            "type": "helm.sh/release.v1",
            "data": {"release": secret_b64},
        },
        namespace=namespace,
    )


# ---------------------------------------------------------------------------
# Feature F33 Edges — Bottom Dock Container & All 6 Tab Kinds
# ---------------------------------------------------------------------------


class TestF33BottomDockEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F33."""

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Dock drops corrupt persisted tabs, auto-collapses below 100px, and Close all tabs collapses Dock",
    )
    def test_f33_dock_below_100px_auto_collapse_corrupt_tabs_and_close_all_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dkcor-ctx", filename="dkcor.yaml")
            env.seed_tier2_store(
                cid,
                {
                    "dock": {
                        "height": 60,  # below minHeight=100px
                        "isOpen": True,
                        "selectedTabId": "corrupt-tab-1",
                        "tabs": [
                            {"id": "corrupt-tab-1", "kind": "unknown-kind", "title": "CorruptTab"},
                            {"id": "term-1", "kind": "terminal", "title": "Terminal"},
                        ],
                    }
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                # 1. Corrupt persisted tab auto-dropped AND sub-100px persisted Dock auto-collapsed on startup
                self.assertEqual(len(_find_visible_text(drv, "CorruptTab")), 0)
                drv.wait_for(_label_sel("Open Dock"), timeout=10.0)
                dock_boot = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("dock"),
                    lambda d: isinstance(d, dict)
                    and d.get("isOpen") is False
                    and not any(t.get("id") == "corrupt-tab-1" for t in (d.get("tabs") or [])),
                    description="sub-100px persisted Dock auto-collapsed (isOpen=False) and dropped corrupt tab",
                )
                self.assertFalse(dock_boot.get("isOpen"))

                # 2. Open Dock and drag its top resize handle down past window_height - 90px (below 100px minHeight)
                drv.click(_label_sel("Open Dock"))
                _wait_for_text(drv, "Terminal", region_filter=_in_dock)
                close_dock_el = drv.wait_for(_label_sel("Close Dock"), timeout=10.0)["elements"][0]
                win_h = float(drv.windows()["windows"][0]["height"])
                dock_top_y = float((close_dock_el.get("bounds") or {}).get("y", win_h - 321.0))
                drag_target_y = win_h - 40.0
                drag_res = drv.send(
                    f"drag 640.0 {dock_top_y:.1f} to 640.0 {drag_target_y:.1f} steps=12 duration=180"
                )
                self.assertTrue(drag_res.get("ok"), f"Dock resize drag below 100px failed: {drag_res!r}")
                drv.wait_for(_label_sel("Open Dock"), timeout=10.0)
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("dock"),
                    lambda d: isinstance(d, dict) and d.get("isOpen") is False,
                    description="dragging Dock below 100px minHeight auto-collapsed Dock (isOpen=False)",
                )

                # 3. Re-open Dock + second tab -> right-click tab -> "Close all tabs" auto-collapses Dock
                drv.click(_label_sel("Open Dock"))
                drv.click(_label_sel("New Dock Tab"))
                _click_text(drv, "Create resource")
                _click_text(drv, "Create resource", button="right", region_filter=_in_dock)
                _click_text(drv, "Close all tabs")
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("dock"),
                    lambda d: isinstance(d, dict) and d.get("isOpen") is False,
                    description="Close all tabs auto-collapsed Dock (isOpen=False)",
                )

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Terminal Dock tab blocks Ctrl+W tab close and shows clean exit notice on non-zero shell exit",
    )
    def test_f33_terminal_ctrl_w_protection_and_nonzero_exit_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="termcw-ctx", filename="termcw.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                drv.click(_label_sel("Open Dock"))
                _wait_for_text(drv, "Terminal")
                drv.wait_ms(500)

                # Ctrl+W inside focused Terminal MUST NOT close the Terminal tab
                drv.key("ctrl-w")
                drv.wait_ms(250)
                self.assertGreaterEqual(
                    len(_find_visible_text(drv, "Terminal")),
                    1,
                    "Ctrl+W must be prevented from closing focused Terminal tab",
                )

                # Non-zero exit code 7 prints exit notice / Restart session without crashing app
                drv.type_text("exit 7\n")
                _wait_for_text(drv, "Restart session", timeout=10.0)
                drv.assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Pod Logs handles missing previous container HTTP 400 cleanly and proves genuine 10,000-line FIFO ring eviction",
    )
    def test_f33_pod_logs_missing_previous_400_and_10k_line_cap_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            t0_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(time.time()) - 120))
            initial_lines = [f"{t0_str} sentinel-evicted-{i:05d}" for i in range(10)]
            srv.set_pod_logs("default", "web-app-0", "app", initial_lines, previous_lines=None)
            srv.set_pod_logs("default", "web-app-0", "sidecar", ["sidecar-only-current"], previous_lines=None)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="log400-ctx", filename="log400.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Logs")

                # 1. Prove earliest sentinel line WAS delivered to the Pod Logs buffer (anti-tailLines=500 vacuity)
                _wait_for_text(drv, "sentinel-evicted-00000", roles=_NON_INPUT_TEXT_ROLES, region_filter=_in_dock)

                # 2. Push 10,500 newer lines (ts = now > T0) so live sinceTime poll delivers > 10,000 lines
                t1_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(time.time())))
                burst_lines = [f"{t1_str} burst-line-{i:05d}" for i in range(10500)]
                srv.set_pod_logs("default", "web-app-0", "app", initial_lines + burst_lines, previous_lines=None)
                _wait_for_text(
                    drv,
                    "burst-line-10499",
                    roles=_NON_INPUT_TEXT_ROLES,
                    region_filter=_in_dock,
                    timeout=16.0,
                )

                # 3. Prove >500-line ring retention (burst-line-01000 is 9,500 behind tail, still within 10,000 FIFO window)
                _click_text(drv, "Search", region_filter=_in_dock)
                _replace_focused_input(drv, "burst-line-01000")
                drv.wait_ms(300)
                drv.key("enter")
                _wait_for_text(
                    drv,
                    "burst-line-01000",
                    roles=_NON_INPUT_TEXT_ROLES,
                    region_filter=_in_dock,
                    timeout=6.0,
                )

                # 4. Prove genuine FIFO eviction of previously delivered sentinel-evicted-00000 and burst-line-00000
                for evicted in ("sentinel-evicted-00000", "burst-line-00000"):
                    _click_text(drv, "Search", region_filter=_in_dock)
                    _replace_focused_input(drv, evicted)
                    drv.wait_ms(300)
                    drv.key("enter")
                    drv.wait_ms(200)
                    self.assertEqual(
                        len(_find_visible_text(drv, evicted, roles=_NON_INPUT_TEXT_ROLES, region_filter=_in_dock)),
                        0,
                        f"Line {evicted!r} must be FIFO-evicted once >10,000 lines are ingested",
                    )
                drv.key("escape")

                # 5. Switch to sidecar and toggle Show previous -> HTTP 400 handled cleanly in pane
                _click_text(drv, "app", region_filter=_in_dock)
                _click_text(drv, "sidecar")
                _click_text(drv, "Show previous terminated container", region_filter=_in_dock)

                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.status_code == 400 and r.query_params().get("previous") == ["true"],
                )
                drv.assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Create Resource Dock tab disables Create/Create & Close on invalid YAML with zero POST requests",
    )
    def test_f33_create_resource_invalid_yaml_disables_submit_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="crbad-ctx", filename="crbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                drv.click(_label_sel("Open Dock"))
                drv.click(_label_sel("New Dock Tab"))
                _click_text(drv, "Create resource")
                srv.clear_requests()

                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, "apiVersion: v1\nkind: ConfigMap\nmetadata: [broken")
                drv.wait_ms(400)

                # NEVER call drv.click on disabled buttons — inspect strictly inside Bottom Dock
                for btn_lbl in ("Create", "Create & Close"):
                    els = [
                        el
                        for el in (drv.find(_label_sel(btn_lbl)).get("elements") or [])
                        if el.get("visible", True) and _in_dock(el)
                    ]
                    self.assertGreaterEqual(len(els), 1, f"Expected visible Dock button {btn_lbl!r}")
                    self.assertTrue(
                        bool(els[0].get("disabled", False)),
                        f"Button {btn_lbl!r} must be disabled on invalid YAML: {els[0]!r}",
                    )
                self.assertEqual(len(srv.get_requests(method="POST", path_contains="/configmaps")), 0)

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Edit Resource Dock tab handles RFC 6902 HTTP 422 patch conflict, disables Save on invalid YAML, and shows Resource not found",
    )
    def test_f33_edit_resource_not_found_and_422_patch_conflict_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="edbad-ctx", filename="edbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _open_row_menu(drv, "app-config")
                _click_text(drv, "Edit")
                _wait_for_text(drv, "app-config", region_filter=_in_dock)
                _wait_for_k8s_request(srv, method="GET", path_contains="/api/v1/namespaces/default/configmaps/app-config")

                stale_cm = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                self.assertIsNotNone(stale_cm)
                assert stale_cm is not None

                # 1. Mutate app-config on MockK8sServer while Edit Resource tab holds stale copy:
                #    bumps resourceVersion (fails RFC 6902 `test` op) AND deletes LOG_LEVEL (fails `replace` op) -> HTTP 422!
                server_cm = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                assert server_cm is not None
                server_cm["data"].pop("LOG_LEVEL", None)
                server_cm["data"]["SERVER_CONCURRENT"] = "preserved"
                srv.put_resource("", "v1", "configmaps", server_cm, namespace="default")

                stale_cm["data"]["LOG_LEVEL"] = "client-stale"
                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, dump_yaml(stale_cm))
                srv.clear_requests()
                _click_text(drv, "Save", region_filter=_in_dock)

                patch_422 = _wait_for_k8s_request(
                    srv,
                    method="PATCH",
                    path_contains="/api/v1/namespaces/default/configmaps/app-config",
                    predicate=lambda r: r.status_code == 422
                    and "application/json-patch+json"
                    in str(r.headers.get("Content-Type") or r.headers.get("content-type") or ""),
                )
                self.assertGreaterEqual(len(patch_422), 1)
                after_422 = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                self.assertIsNotNone(after_422)
                assert after_422 is not None
                self.assertEqual(after_422["data"].get("SERVER_CONCURRENT"), "preserved")
                self.assertNotIn("LOG_LEVEL", after_422["data"])
                _wait_for_any_text(
                    drv,
                    ("422", "Invalid", "invalid", "conflict", "Conflict", "rejected", "failed", "Failed", "Error", "error"),
                    timeout=8.0,
                )

                # 2. Invalid YAML disables Save (strictly inside Bottom Dock)
                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, "apiVersion: v1\nmetadata: [invalid")
                drv.wait_ms(350)
                save_els = [
                    el
                    for el in (drv.find(_label_sel("Save")).get("elements") or [])
                    if el.get("visible", True) and _in_dock(el)
                ]
                self.assertGreaterEqual(len(save_els), 1, "Expected visible Save button in Bottom Dock")
                self.assertTrue(bool(save_els[0].get("disabled", False)))

                # 3. External deletion renders "Resource not found" cleanly
                srv.delete_resource("", "v1", "configmaps", "app-config", "default")
                _wait_for_text(drv, "Resource not found", timeout=10.0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F33"],
        summary="Install Chart enforces 50-char release name cap and Install/Upgrade tabs disable submit on invalid values YAML",
    )
    def test_f33_install_chart_name_max_50_and_upgrade_invalid_values_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(srv, release_name="upg-edge-rel", namespace="default")
            _write_helm_repo_config(env, "local", helm_srv)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hdkbad-ctx", filename="hdkbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Install Chart tab: 60-char release name clamped to 1..50 and invalid values YAML disables Install
                _navigate_section(drv, "Helm", "Charts")
                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Install", region_filter=_in_drawer)
                _wait_for_condition(
                    lambda: drv.find(_label_sel("Close Drawer")).get("count", 0),
                    lambda cnt: cnt == 0,
                    description="HelmChartDetails Drawer closed after Install click",
                )
                _wait_for_text(drv, "Install Chart", region_filter=_in_dock)

                _click_dock_input(drv, 0, multiline=False)
                _replace_focused_input(drv, "a" * 60)
                drv.wait_ms(200)
                name_inputs = _find_dock_inputs(drv, multiline=False)
                self.assertGreaterEqual(len(name_inputs), 1, "Expected single-line release name input in Install Chart Dock tab")
                name_val = str(name_inputs[0].get("value") or "")
                self.assertGreater(len(name_val), 0, "Install Chart release name input must receive typed text")
                self.assertLessEqual(len(name_val), 50, f"Release name must enforce maxLength=50, got len={len(name_val)}")

                _click_dock_input(drv, -1, multiline=True)
                _replace_focused_input(drv, "replicaCount: [unclosed")
                drv.wait_ms(350)
                inst_els = [
                    el
                    for el in (drv.find(_label_sel("Install")).get("elements") or [])
                    if el.get("visible", True) and _in_dock(el)
                ]
                self.assertGreaterEqual(len(inst_els), 1, "Expected visible Install button in Bottom Dock")
                self.assertTrue(
                    bool(inst_els[0].get("disabled", False)),
                    f"Install must be disabled on invalid YAML: {inst_els[0]!r}",
                )

                # 2. Upgrade Chart tab: invalid values YAML disables Upgrade
                _navigate_section(drv, "Helm", "Releases")
                _open_row_menu(drv, "upg-edge-rel", region_filter=lambda el: _el_center(el)[1] < 450.0)
                _click_text(drv, "Upgrade")
                _wait_for_text(drv, "Upgrade Chart", region_filter=_in_dock)
                _click_dock_input(drv, -1, multiline=True)
                _replace_focused_input(drv, "replicaCount: [unclosed")
                drv.wait_ms(350)
                upg_els = [
                    el
                    for el in (drv.find(_label_sel("Upgrade")).get("elements") or [])
                    if el.get("visible", True) and _in_dock(el)
                ]
                self.assertGreaterEqual(len(upg_els), 1, "Expected visible Upgrade button in Bottom Dock")
                self.assertTrue(
                    bool(upg_els[0].get("disabled", False)),
                    f"Upgrade must be disabled on invalid YAML: {upg_els[0]!r}",
                )


# ---------------------------------------------------------------------------
# Feature F34 Edges — Negative CLI, Fail-Loud Binary, ELF Guard & RSS Ceiling
# ---------------------------------------------------------------------------


class TestF34E2EContractEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F34 (strictly non-tautological)."""

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="Unknown CLI flags and flags missing required values exit non-zero with diagnostic stderr",
    )
    def test_f34_invalid_cli_flags_and_missing_flag_values_fail_cleanly(self) -> None:
        for bad_args in (["--unknown-invalid-flag"], ["--config-dir"], ["--open-url"]):
            proc = run_cli(bad_args, timeout=10.0)
            self.assertNotEqual(
                proc.returncode,
                0,
                f"Invalid CLI args {bad_args!r} must exit non-zero, got rc=0 stdout={proc.stdout!r}",
            )
            self.assertTrue(
                bool(proc.stderr.strip()),
                f"Invalid CLI args {bad_args!r} must emit diagnostic text on stderr",
            )

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="Binary resolvers and run_cli raise AssertionError loudly when pointed at nonexistent binaries",
    )
    def test_f34_missing_binary_resolvers_fail_loud_contract(self) -> None:
        # ANTI-TAUTOLOGY PRECONDITION: real ambient binaries MUST resolve FIRST!
        real_driver = resolve_driver_binary()
        real_release = resolve_release_binary()
        self.assertTrue(real_driver.is_file())
        self.assertTrue(real_release.is_file())

        prev_bin = os.environ.get("KUBE_HORIZON_BIN")
        prev_rel = os.environ.get("KUBE_HORIZON_RELEASE_BIN")
        try:
            os.environ["KUBE_HORIZON_BIN"] = "/nonexistent/kube-horizon-missing"
            os.environ["KUBE_HORIZON_RELEASE_BIN"] = "/nonexistent/kube-horizon-release-missing"
            with self.assertRaisesRegex(AssertionError, "not found"):
                resolve_driver_binary()
            with self.assertRaisesRegex(AssertionError, "not found"):
                resolve_release_binary()
            with self.assertRaisesRegex(AssertionError, "not found"):
                run_cli(["--version"])
        finally:
            if prev_bin is None:
                os.environ.pop("KUBE_HORIZON_BIN", None)
            else:
                os.environ["KUBE_HORIZON_BIN"] = prev_bin
            if prev_rel is None:
                os.environ.pop("KUBE_HORIZON_RELEASE_BIN", None)
            else:
                os.environ["KUBE_HORIZON_RELEASE_BIN"] = prev_rel

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="ELF guard rejects driver binary and clean --release binary ignores GPUI_KIT_DRIVER=stdin",
    )
    def test_f34_release_binary_ignores_driver_env_and_elf_guard_rejects_driver_bin(self) -> None:
        drv_bin = resolve_driver_binary()
        rel_bin = resolve_release_binary()

        # (a) Static ELF guard MUST reject the driver/debug binary
        with self.assertRaises(AssertionError):
            verify_clean_release_binary(drv_bin)

        # (b) Clean release binary MUST ignore GPUI_KIT_DRIVER=stdin and emit ZERO driver JSON replies
        with IsolatedTestEnv() as env:
            child_env = os.environ.copy()
            child_env.update(env.app_env())
            child_env["GPUI_KIT_DRIVER"] = "stdin"
            child_env["GPUI_KIT_DRIVER_SIZE"] = "1280x800"
            child_env.setdefault("DISPLAY", DEFAULT_DISPLAY)
            child_env.setdefault("VK_DRIVER_FILES", DEFAULT_VK_DRIVER_FILES)

            proc = subprocess.Popen(
                [
                    str(rel_bin),
                    "--config-dir",
                    str(env.config_dir),
                    "--disable-default-kube-sync",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
            )
            try:
                assert proc.stdin is not None
                proc.stdin.write(b"windows\nquit\n")
                proc.stdin.flush()
                time.sleep(1.5)
                proc.terminate()
                out_bytes, _ = proc.communicate(timeout=5.0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)

            out_text = out_bytes.decode("utf-8", errors="replace")
            for line in out_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("{"):
                    try:
                        parsed = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue
                    self.assertFalse(
                        isinstance(parsed, dict) and parsed.get("ok") is True and "windows" in parsed,
                        f"Clean --release binary must NOT respond to GPUI_KIT_DRIVER=stdin: {stripped!r}",
                    )

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="Launching kube-horizon against an invalid X11 DISPLAY fails loudly without hanging",
    )
    def test_f34_invalid_display_fails_loudly_without_hanging(self) -> None:
        with IsolatedTestEnv() as env:
            env_map = env.app_env()
            env_overrides: dict[str, str | None] = {
                **env_map,
                "DISPLAY": ":254",
                "WAYLAND_DISPLAY": None,
            }
            proc = run_cli(
                ["--config-dir", str(env.config_dir), "--disable-default-kube-sync"],
                env_overrides=env_overrides,
                timeout=10.0,
            )
            self.assertNotEqual(
                proc.returncode,
                0,
                "Invalid DISPLAY=:254 must exit non-zero rather than succeeding",
            )
            self.assertTrue(
                bool(proc.stderr.strip()),
                "Invalid DISPLAY failure must report diagnostic text on stderr",
            )

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="RSS gate enforces strict ceiling violation with Peak VmRSS, Peak VmHWM, and /proc smaps dump",
    )
    def test_f34_rss_gate_strict_ceiling_violation_and_smaps_dump(self) -> None:
        rel_bin = resolve_release_binary()
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="rsscap-ctx", filename="rsscap.yaml")

            with self.assertRaises(AssertionError) as ctx:
                run_release_rss_gate(
                    binary_path=rel_bin,
                    config_dir=env.config_dir,
                    kubeconfig_path=kc,
                    duration_secs=3.0,
                    sample_interval=0.5,
                    max_rss_kb=1024,  # 1 MiB impossible ceiling to prove non-tautological enforcement
                    max_hwm_kb=1024,
                    env_overrides=env.app_env(),
                    open_url=f"lens://app/cluster/{cid}",
                )
            msg = str(ctx.exception)
            self.assertIn("Peak VmRSS", msg)
            self.assertIn("Peak VmHWM", msg)
            self.assertIn("/proc/", msg)
            self.assertIn("smaps", msg)

    @e2e_test(
        tier=2,
        features=["F34"],
        summary="Invalid KUBE_HORIZON_RSS_DURATION_SECS raises ValueError and invalid X11 DISPLAY fails cleanly",
    )
    def test_f34_invalid_rss_duration_env_and_bad_x11_display_capture(self) -> None:
        # ANTI-TAUTOLOGY PRECONDITION: verify real ambient release binary FIRST!
        rel_bin = resolve_release_binary()
        verify_clean_release_binary(rel_bin)

        with IsolatedTestEnv() as env:
            kc = env.write_kubeconfig(
                "dummy.yaml",
                contexts=[{"name": "c", "server": "https://127.0.0.1:6443", "insecure_skip_tls_verify": True}],
            )
            prev_dur = os.environ.get("KUBE_HORIZON_RSS_DURATION_SECS")
            try:
                os.environ["KUBE_HORIZON_RSS_DURATION_SECS"] = "not-a-number"
                with self.assertRaisesRegex(ValueError, "KUBE_HORIZON_RSS_DURATION_SECS"):
                    run_release_rss_gate(
                        binary_path=rel_bin,
                        config_dir=env.config_dir,
                        kubeconfig_path=kc,
                        duration_secs=2.0,
                    )
            finally:
                if prev_dur is None:
                    os.environ.pop("KUBE_HORIZON_RSS_DURATION_SECS", None)
                else:
                    os.environ["KUBE_HORIZON_RSS_DURATION_SECS"] = prev_dur

        with self.assertRaises(Exception) as x_ctx:
            capture_x11_image(display=":254")
        self.assertTrue(str(x_ctx.exception).strip())


if __name__ == "__main__":
    unittest.main()
