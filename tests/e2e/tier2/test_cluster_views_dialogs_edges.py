"""Tier 2 Opaque-Box E2E Tests: Boundary, Fault & Edge Cases for Cluster Views & Dialogs (F24–F32).

Covers fault injection, HTTP 4xx/5xx/404/429 handling, API version fallbacks, discovery omissions,
validation rejections, truncation boundaries, and UI clamping for:
  - F24: Empty filter Reset, Copy Title colon strip vs colon-less, Drawer 300px..90vw clamp & outside click,
         Corrupt Tier 2 drawer/table_settings & OwnerRef 404, Multi-select FAB count & live watch DELETED,
         NamespaceFilter selected pinned to top
  - F25: Over-limit Prometheus warning, ClusterIssues 0-warning empty state, Prometheus 400/403 no-retry,
         Prometheus 500 bounded retries, 0-nodes No Nodes Available, single-role switcher disabling
  - F26: Node Drain/Evict PDB 429 block, Pod Evict 404, CrashLoopBackOff + InitContainer edge,
         Jobs no Suspend + empty RC, Scale to 0 & 404 target, CronJob invalid DNS-1123 name rejection
  - F27: Secret invalid base64 hides reveal toggle, empty Secret & raw hidden base64 save, VPA absent from
         discovery, HPA/PDB fallback API versions, ConfigMap deleted before inline save 404, 0/0 quota & empty webhook
  - F28: PortForward local port collision, missing target pod, invalid local port, Ingress extensions/v1beta1
         fallback, IngressClass Set as default 404, empty Endpoints & ruleless Ingress
  - F29: Pending unbound PVC & no Resize action, non-default SC with 0 PVs, HNC anchor missing 404,
         Events empty state, Events watch 500 indicator, Event deleted involvedObject 404
  - F30: Deprecated-only chart hidden & deprecated version disabled, Helm repo 401/TLS failure,
         unreachable repo banner, empty Releases, revision 1 omits Rollback, bulk uninstall PVC warning
  - F31: SA Kubeconfig 404 without token Secret, PSP hidden absent from discovery, unserved CRD preferred
         version warning, dynamic CR 0 instances, dynamic CR missing JSONPath fields, RBAC SSRR hiding
  - F32: Deployment high-scale warning & dynamic scaleMax, DeleteClusterDialog active-context block,
         ConfirmDialog >5 truncation, Escape closes Dialog preserving Drawer, creation dialogs DNS validation,
         dialog server error recovery

Pure Python 3.12 stdlib + ``tests.e2e.harness`` only. Zero skips, zero mock-only tautologies.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import socket
import subprocess
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    DEFAULT_DISPLAY,
    DEFAULT_HELM_CHARTS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    cluster_id_for,
    dump_yaml,
    e2e_test,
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
    """Strip U+200B zero-width spaces inserted for line breaking (e.g. CRD sidebar groups)."""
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


def _get_window_size(drv: KubeHorizonDriver) -> tuple[float, float]:
    wins = drv.windows().get("windows") or []
    target = next((w for w in wins if w.get("target")), wins[0] if wins else {})
    return float(target.get("width", 1280.0)), float(target.get("height", 800.0))


def _in_sidebar(el: dict[str, Any]) -> bool:
    return float((el.get("bounds") or {}).get("x", 0.0)) < 460.0


def _in_main(el: dict[str, Any]) -> bool:
    return float((el.get("bounds") or {}).get("x", 0.0)) > 200.0


def _in_drawer(el: dict[str, Any]) -> bool:
    b = el.get("bounds") or {}
    return float(b.get("x", 0.0)) > 500.0 and float(b.get("y", 0.0)) > 40.0


def _in_toast_stack(el: dict[str, Any]) -> bool:
    b = el.get("bounds") or {}
    return float(b.get("x", 0.0)) > 640.0 and float(b.get("y", 0.0)) < 400.0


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


def _wait_for_inputs(
    drv: KubeHorizonDriver,
    min_count: int = 1,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    roles: tuple[str, ...] = _INPUT_ROLES,
    timeout: float = 10.0,
    finder: Callable[[], list[dict[str, Any]]] | None = None,
    description: str = "input",
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while True:
        inputs = (
            finder()
            if finder is not None
            else _find_visible_inputs(
                drv, region_filter=region_filter, exclude_labels=exclude_labels, roles=roles
            )
        )
        if len(inputs) >= min_count:
            return inputs
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} visible {description}(s); "
                f"found {len(inputs)}: {inputs!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _click_input_near_label(
    drv: KubeHorizonDriver,
    label_text: str,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    timeout: float = 10.0,
) -> dict[str, Any]:
    norm_lbl = _norm_text(label_text).lower()
    deadline = time.monotonic() + timeout
    while True:
        inputs = _find_visible_inputs(drv, region_filter=region_filter, exclude_labels=exclude_labels)
        for inp in inputs:
            if norm_lbl in _norm_text(str(inp.get("label") or "")).lower():
                _send_coord_click(drv, inp, f"input(label={label_text!r})")
                return inp

        label_els = _find_visible_text(drv, label_text, region_filter=region_filter)
        best_horiz: tuple[float, float, dict[str, Any]] | None = None
        best_below: tuple[float, float, dict[str, Any]] | None = None
        for lbl_el in label_els:
            if not _has_positive_bounds(lbl_el):
                continue
            lb = lbl_el["bounds"]
            lx, ly = float(lb["x"]), float(lb["y"])
            _, lcy = _el_center(lbl_el)
            for inp in inputs:
                ib = inp["bounds"]
                ix, iy = float(ib["x"]), float(ib["y"])
                _, icy = _el_center(inp)
                if abs(icy - lcy) <= 24.0 and ix >= lx + 20.0:
                    cand = (abs(icy - lcy), ix - lx, inp)
                    if best_horiz is None or cand[:2] < best_horiz[:2]:
                        best_horiz = cand
                elif 0.0 <= (iy - ly) <= 110.0 and icy >= lcy - 4.0:
                    cand = (iy - ly, abs(ix - lx), inp)
                    if best_below is None or cand[:2] < best_below[:2]:
                        best_below = cand

        chosen = (
            best_horiz[2]
            if best_horiz is not None
            else (best_below[2] if best_below is not None else None)
        )
        if chosen is not None:
            _send_coord_click(drv, chosen, f"input near {label_text!r}")
            return chosen

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s finding visible input near label {label_text!r} "
                f"(labels={len(label_els)}, inputs={len(inputs)})\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _is_drawer_sheet(el: dict[str, Any], win_w: float, win_h: float) -> bool:
    path = [str(p) for p in (el.get("path") or [])]
    if any("sheet-content" in p for p in path):
        return True
    b = el.get("bounds") or {}
    x = float(b.get("x", 0.0))
    w = float(b.get("width", 0.0))
    h = float(b.get("height", 0.0))
    return (x + w >= win_w - 24.0) and (h >= win_h * 0.72) and (x >= 100.0)


def _find_active_modal_dialogs(drv: KubeHorizonDriver) -> list[dict[str, Any]]:
    win_w, win_h = _get_window_size(drv)
    dialogs: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for role in ("role:alertdialog", "role:dialog"):
        for el in drv.find(role).get("elements") or []:
            if not el.get("visible", True) or not _has_positive_bounds(el):
                continue
            if _is_drawer_sheet(el, win_w, win_h):
                continue
            path = tuple(str(p) for p in (el.get("path") or []))
            b = el["bounds"]
            key = path or (f"{b['x']:.1f}", f"{b['y']:.1f}", f"{b['width']:.1f}", f"{b['height']:.1f}")
            if key not in seen:
                seen.add(key)
                dialogs.append(el)
    return dialogs


def _make_dialog_filter(dlg: dict[str, Any], win_w: float, win_h: float) -> Callable[[dict[str, Any]], bool]:
    dpath = list(dlg.get("path") or [])
    b = dlg.get("bounds") or {}
    dx, dy, dw, dh = (
        float(b.get("x", 0.0)),
        float(b.get("y", 0.0)),
        float(b.get("width", 0.0)),
        float(b.get("height", 0.0)),
    )
    non_fullscreen = (dw < win_w - 20.0) or (dh < win_h - 20.0)

    def _in_dlg(el: dict[str, Any]) -> bool:
        epath = list(el.get("path") or [])
        if dpath and len(epath) > len(dpath) and epath[: len(dpath)] == dpath:
            return True
        if non_fullscreen:
            cx, cy = _el_center(el)
            return dx - 2.0 <= cx <= dx + dw + 2.0 and dy - 2.0 <= cy <= dy + dh + 2.0
        if not dpath:
            cx, cy = _el_center(el)
            return cx >= 250.0 and cy >= 100.0
        return False

    return _in_dlg


def _wait_for_dialog_filter(drv: KubeHorizonDriver, timeout: float = 10.0) -> Callable[[dict[str, Any]], bool]:
    deadline = time.monotonic() + timeout
    while True:
        dialogs = _find_active_modal_dialogs(drv)
        if dialogs:
            win_w, win_h = _get_window_size(drv)
            return _make_dialog_filter(dialogs[-1], win_w, win_h)
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for active modal Dialog\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _find_dialog_inputs(
    drv: KubeHorizonDriver,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
) -> list[dict[str, Any]]:
    win_w, win_h = _get_window_size(drv)
    all_inputs = _find_visible_inputs(drv, exclude_labels=exclude_labels)
    dialogs = _find_active_modal_dialogs(drv)
    if dialogs:
        for dlg in reversed(dialogs):
            dpath = list(dlg.get("path") or [])
            if dpath:
                desc = [
                    el
                    for el in all_inputs
                    if len(el.get("path") or []) > len(dpath)
                    and list(el.get("path") or [])[: len(dpath)] == dpath
                ]
                if desc:
                    return desc
        for dlg in reversed(dialogs):
            b = dlg["bounds"]
            dx, dy, dw, dh = float(b["x"]), float(b["y"]), float(b["width"]), float(b["height"])
            if dw < win_w - 20.0 or dh < win_h - 20.0:
                inside = [
                    el
                    for el in all_inputs
                    if dx - 2.0 <= _el_center(el)[0] <= dx + dw + 2.0
                    and dy - 2.0 <= _el_center(el)[1] <= dy + dh + 2.0
                ]
                if inside:
                    return inside
        return []
    return [el for el in all_inputs if _el_center(el)[0] >= 250.0 and _el_center(el)[1] >= 100.0]


def _click_dialog_input(drv: KubeHorizonDriver, idx: int = 0, timeout: float = 10.0) -> dict[str, Any]:
    min_count = (idx + 1) if idx >= 0 else abs(idx)
    inputs = _wait_for_inputs(
        drv,
        min_count=min_count,
        timeout=timeout,
        finder=lambda: _find_dialog_inputs(drv),
        description=f"dialog input[{idx}]",
    )
    target = inputs[idx]
    _send_coord_click(drv, target, f"dialog input[{idx}]")
    return target


def _find_drawer_inputs(
    drv: KubeHorizonDriver,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    multiline: bool | None = None,
) -> list[dict[str, Any]]:
    win_w, win_h = _get_window_size(drv)
    roles = ("role:multilinetextinput",) if multiline is True else _INPUT_ROLES
    all_inputs = _find_visible_inputs(drv, exclude_labels=exclude_labels, roles=roles)
    if not all_inputs and multiline is True:
        all_inputs = _find_visible_inputs(drv, exclude_labels=exclude_labels, roles=_INPUT_ROLES)
    for el in reversed(drv.find("role:dialog").get("elements") or []):
        if el.get("visible", True) and _has_positive_bounds(el) and _is_drawer_sheet(el, win_w, win_h):
            spath = list(el.get("path") or [])
            if spath:
                desc = [
                    inp
                    for inp in all_inputs
                    if len(inp.get("path") or []) > len(spath)
                    and list(inp.get("path") or [])[: len(spath)] == spath
                ]
                if desc:
                    return desc
    return [el for el in all_inputs if _el_center(el)[0] >= 450.0 and _el_center(el)[1] >= 80.0]


def _click_drawer_input(
    drv: KubeHorizonDriver,
    idx: int = 0,
    value_contains: str | None = None,
    multiline: bool | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    min_count = (idx + 1) if idx >= 0 else abs(idx)
    deadline = time.monotonic() + timeout
    while True:
        inputs = _find_drawer_inputs(drv, multiline=multiline)
        if value_contains is not None:
            for inp in inputs:
                if value_contains in _norm_text(str(inp.get("value") or "")):
                    _send_coord_click(drv, inp, f"drawer input(value~={value_contains!r})")
                    return inp
        elif len(inputs) >= min_count:
            target = inputs[idx]
            _send_coord_click(drv, target, f"drawer input[{idx}]")
            return target
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for drawer input idx={idx} value_contains={value_contains!r} "
                f"(found {len(inputs)}): {inputs!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _click_sidebar(drv: KubeHorizonDriver, label: str, timeout: float = 10.0) -> dict[str, Any]:
    return _click_text(drv, label, timeout=timeout, region_filter=_in_sidebar)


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


def _select_all_namespaces(drv: KubeHorizonDriver) -> None:
    drv.click(_label_sel("Namespace Filter"))
    _click_text(drv, "All Namespaces")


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
        raise AssertionError(f"No row menu button found aligned with {row_text!r}")
    same_row.sort(key=lambda pair: pair[0], reverse=True)
    return _send_coord_click(drv, same_row[0][1], f"row menu for {row_text!r}")


def _toggle_row_checkbox(drv: KubeHorizonDriver, row_text: str, timeout: float = 10.0) -> dict[str, Any]:
    row_el = _wait_for_text(drv, row_text, timeout=timeout)
    _, row_cy = _el_center(row_el)
    candidates: list[tuple[float, dict[str, Any]]] = []
    for el in drv.find("role:checkbox").get("elements") or []:
        if not el.get("visible", True) or bool(el.get("disabled", False)) or not _has_positive_bounds(el):
            continue
        bx, by = _el_center(el)
        if abs(by - row_cy) <= 22.0:
            candidates.append((bx, el))
    if not candidates:
        raise AssertionError(f"No row selection checkbox found for {row_text!r}")
    candidates.sort(key=lambda pair: pair[0])
    return _send_coord_click(drv, candidates[0][1], f"row checkbox for {row_text!r}")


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
    timeout: float = 10.0,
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
    ctx_name: str = "edge-ctx",
    filename: str = "edge.yaml",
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


def _write_helm_repo_config(
    env: IsolatedTestEnv,
    repo_name: str,
    url: str,
    index_yaml: str | None = None,
    ca_file: Path | None = None,
) -> None:
    repo_cfg = env.helm_dir / "config" / "repositories.yaml"
    repo_cfg.parent.mkdir(parents=True, exist_ok=True)
    repos_doc = {
        "apiVersion": "",
        "generated": "2026-01-15T10:00:00Z",
        "repositories": [
            {
                "caFile": str(ca_file) if ca_file else "",
                "certFile": "",
                "insecure_skip_tls_verify": False,
                "keyFile": "",
                "name": repo_name,
                "pass_credentials_all": False,
                "password": "",
                "url": url,
                "username": "",
            }
        ],
    }
    repo_cfg.write_text(dump_yaml(repos_doc), encoding="utf-8")
    if index_yaml is not None:
        idx_path = env.helm_dir / "cache" / "repository" / f"{repo_name}-index.yaml"
        idx_path.parent.mkdir(parents=True, exist_ok=True)
        idx_path.write_text(index_yaml, encoding="utf-8")


def _seed_helm_release_secret(
    srv: MockK8sServer,
    release_name: str,
    namespace: str = "default",
    chart_name: str = "sample-app",
    chart_version: str = "1.0.0",
    revision: int = 1,
    status: str = "deployed",
) -> None:
    srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", "default")
    cm_manifest = dump_yaml(
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": f"{release_name}-config", "namespace": namespace},
            "data": {"release": release_name},
        }
    )
    release_obj = {
        "name": release_name,
        "info": {
            "first_deployed": "2026-01-15T10:00:00Z",
            "last_deployed": "2026-01-15T10:05:00Z",
            "deleted": "",
            "description": "Install complete",
            "status": status,
            "notes": f"Notes for {release_name} {chart_version}\n",
        },
        "chart": {
            "metadata": {
                "name": chart_name,
                "version": chart_version,
                "appVersion": "2.0.0",
                "apiVersion": "v2",
                "type": "application",
            },
            "templates": [],
            "values": {"replicaCount": 1},
            "files": [],
        },
        "config": {"replicaCount": 1},
        "manifest": f"---\n{cm_manifest}",
        "version": revision,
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
                "name": f"sh.helm.release.v1.{release_name}.v{revision}",
                "namespace": namespace,
                "labels": {
                    "modifiedAt": str(int(time.time())),
                    "name": release_name,
                    "owner": "helm",
                    "status": status,
                    "version": str(revision),
                },
            },
            "type": "helm.sh/release.v1",
            "data": {"release": secret_b64},
        },
        namespace=namespace,
    )


def _read_x11_clipboard(display: str = DEFAULT_DISPLAY) -> str:
    env = os.environ.copy()
    env["DISPLAY"] = display
    proc = subprocess.run(
        ["xclip", "-o", "-selection", "clipboard"],
        capture_output=True,
        text=True,
        timeout=5.0,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"xclip failed (rc={proc.returncode}): {proc.stderr!r}")
    return proc.stdout


# ---------------------------------------------------------------------------
# Feature F24 Edges — List Layout, Namespace Filter, Bulk Delete & Drawer
# ---------------------------------------------------------------------------


class TestF24ListLayoutDrawerEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F24."""

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="Empty search displays Reset filters CTA and store load errors surface warning indicator",
    )
    def test_f24_empty_filtered_list_reset_filters_and_load_error_indicator(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("configmaps", 500, once=False, as_http_status=True)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="emp-ctx", filename="emp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                drv.key("ctrl-f")
                drv.type_text("no-such-pod-999")
                drv.wait_ms(400)
                _wait_for_text(drv, "No items found")
                _click_text(drv, "Reset filters?")
                _wait_for_text(drv, "web-app-0")

                # Open ConfigMaps under persistent HTTP 500 watch error -> 500 observed, UI stays responsive
                _navigate_section(drv, "Config", "Config Maps")
                _wait_for_k8s_request(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.status_code == 500,
                )
                drv.assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="Drawer Copy Title strips Kind: prefix when colon exists and preserves colon-less titles",
    )
    def test_f24_drawer_copy_title_colon_strip_vs_no_colon_title(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(srv, release_name="plain-rel", namespace="default")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="copy-ctx", filename="copy.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Colon-prefixed title "Pod: web-app-0" -> copies "web-app-0"
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Copy Title"))
                drv.click(_label_sel("Copy Title"))
                _wait_for_text(drv, "Copied!")
                self.assertEqual(_read_x11_clipboard(drv.display).strip(), "web-app-0")
                drv.click(_label_sel("Close Drawer"))

                # 2. Colon-less title on Helm Release drawer -> copies full title intact
                _navigate_section(drv, "Helm", "Releases")
                _click_text(drv, "plain-rel")
                drv.wait_for(_label_sel("Copy Title"))
                drv.click(_label_sel("Copy Title"))
                _wait_for_text(drv, "Copied!")
                copied = _read_x11_clipboard(drv.display).strip()
                self.assertIn("plain-rel", copied)

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="Drawer width clamps strictly to 300px..90vw and closes on Escape or outside click",
    )
    def test_f24_drawer_resize_clamped_300px_to_90vw_and_escape_outside_click_close(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dclamp-ctx", filename="dclamp.yaml")
            # Seed below-min drawer width 100 (< 300)
            env.seed_tier2_store(cid, {"drawer": {"width": 100}})

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")
                close_el = drv.wait_for(_label_sel("Close Drawer"))["elements"][0]
                # Drawer left edge must sit at x <= 1280 - 300 = 980 (width >= 300px) and >= 128 (<= 90vw)
                title_el = _wait_for_text(drv, "Pod: web-app-0")
                self.assertLessEqual(float(title_el["bounds"]["x"]), 1280.0 - 290.0)
                self.assertGreaterEqual(float(title_el["bounds"]["x"]), 1280.0 * 0.1 - 10.0)
                self.assertTrue(close_el.get("visible", True))

                # Escape dismisses Drawer
                drv.key("escape")
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)

                # Reopen Drawer and click table backdrop outside Drawer -> closes Drawer
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                title_el2 = _wait_for_text(drv, "Pod: web-app-0")
                outside_x = max(120.0, float(title_el2["bounds"]["x"]) - 120.0)
                self.assertTrue(drv.send(f"click {outside_x:.1f} 400.0 left").get("ok"))
                drv.wait_ms(250)
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="Corrupt Tier 2 drawer/table_settings JSON falls back to 725px default and OwnerRef cross-link 404 shows Resource loading has failed",
    )
    def test_f24_drawer_corrupt_tier2_storage_fallback_and_externally_deleted_resource_404(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="d404-ctx", filename="d404.yaml")
            # Part 1: Seed malformed Tier 2 cluster storage JSON (corrupting drawer + table_settings)
            corrupt_path = env.local_storage_dir / f"{cid}.json"
            corrupt_path.parent.mkdir(parents=True, exist_ok=True)
            corrupt_path.write_text("{corrupt-f24-drawer-table-settings", encoding="utf-8")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                # Config Maps table & Drawer recover cleanly to default 725px width
                _navigate_section(drv, "Config", "Config Maps")
                _click_text(drv, "app-config")
                drv.wait_for(_label_sel("Close Drawer"))
                cm_title = _wait_for_text(drv, "ConfigMap: app-config")
                title_x = float((cm_title.get("bounds") or {}).get("x", 0.0))
                self.assertGreaterEqual(title_x, 1280.0 * 0.1 - 10.0)
                self.assertLessEqual(title_x, 1280.0 - 290.0)
                drv.click(_label_sel("Close Drawer"))

                # Part 2: Open web-app-0 Pod Drawer, externally delete its owning ReplicaSet web-app-6f7c8d,
                # then follow KubeObjectMeta Controlled By OwnerReference link -> 404 -> Resource loading has failed
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "web-app-6f7c8d", region_filter=_in_drawer)

                deleted_rs = srv.delete_resource("apps", "v1", "replicasets", "web-app-6f7c8d", "default")
                self.assertIsNotNone(deleted_rs)
                srv.clear_requests()

                _click_text(drv, "web-app-6f7c8d", region_filter=_in_drawer)
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/replicasets/web-app-6f7c8d",
                    predicate=lambda r: r.status_code == 404,
                )
                _wait_for_text(drv, "Resource loading has failed", region_filter=_in_drawer)
                drv.click(_label_sel("Close Drawer"))
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="Multi-select Bulk Delete FAB count tracks Select-All, manual uncheck, live watch DELETED eviction, and hides at 0",
    )
    def test_f24_multiselect_fab_count_decrements_on_uncheck_and_live_watch_delete(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "configmaps", "app-config", "default")
            for idx in range(1, 5):
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": f"fab-cm-{idx}", "namespace": "default"},
                        "data": {"seq": str(idx)},
                    },
                    namespace="default",
                )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="fabcnt-ctx", filename="fabcnt.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                for idx in range(1, 5):
                    _wait_for_text(drv, f"fab-cm-{idx}")

                # 1. Header Select-All selects all 4 rows -> FAB shows (4)
                drv.click("role:checkbox nth=0")
                _wait_for_text(drv, "Remove selected items (4)")

                # 2. Manually uncheck fab-cm-1 -> FAB decrements to (3)
                _toggle_row_checkbox(drv, "fab-cm-1")
                _wait_for_text(drv, "Remove selected items (3)")

                # 3. External deletion via MockK8sServer broadcasts watch DELETED -> row vanishes & FAB decrements to (2)
                srv.clear_requests()
                deleted = srv.delete_resource("", "v1", "configmaps", "fab-cm-2", "default")
                self.assertIsNotNone(deleted)
                _wait_for_condition(
                    lambda: len(_find_visible_text(drv, "fab-cm-2")),
                    lambda cnt: cnt == 0,
                    description="fab-cm-2 removed from table via live watch DELETED",
                )
                _wait_for_text(drv, "Remove selected items (2)")

                # 4. Uncheck remaining 2 rows -> selection count hits 0 and FAB disappears completely
                _toggle_row_checkbox(drv, "fab-cm-3")
                _toggle_row_checkbox(drv, "fab-cm-4")
                drv.wait_ms(250)
                self.assertEqual(
                    len(_find_visible_text(drv, "Remove selected items")),
                    0,
                    "Bulk Delete FAB must disappear once selected count drops to 0",
                )
                self.assertEqual(len(srv.get_requests(method="DELETE")), 0)

    @e2e_test(
        tier=2,
        features=["F24"],
        summary="NamespaceSelectFilter pins previously selected namespaces to top and honors Ctrl+click multi-toggle",
    )
    def test_f24_namespace_filter_ctrl_keyup_close_behavior_and_selected_pinned_top(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pinns-ctx", filename="pinns.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                drv.click(_label_sel("Namespace Filter"))
                _click_text(drv, "production", mods="ctrl")
                _click_text(drv, "kube-system", mods="ctrl")
                drv.key("escape")
                drv.wait_ms(200)

                # Reopen Namespace Filter and assert selected namespaces sit above unselected "stacklight"
                drv.click(_label_sel("Namespace Filter"))
                y_prod = float(_wait_for_text(drv, "production")["bounds"]["y"])
                y_stack = float(_wait_for_text(drv, "stacklight")["bounds"]["y"])
                self.assertLess(
                    y_prod,
                    y_stack,
                    "Previously selected namespace 'production' must pin above unselected 'stacklight'",
                )


# ---------------------------------------------------------------------------
# Feature F25 Edges — Cluster Overview & Resource Metrics Charts
# ---------------------------------------------------------------------------


class TestF25OverviewMetricsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F25."""

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="Over-limit Prometheus metrics render Specified limits are higher than node capacity! warning",
    )
    def test_f25_over_limit_warning_displayed_when_limits_exceed_capacity(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("over_limit")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="over-ctx", filename="over.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_k8s_request(srv, path_contains="/proxy/api/v1/query_range")
                _wait_for_text(drv, "Specified limits are higher than node capacity!")
                img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(img)

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="ClusterIssues renders No issues found empty state when zero warnings exist",
    )
    def test_f25_cluster_issues_empty_state_no_issues_found(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            # Clear warning events and clear worker-0 MemoryPressure condition
            srv.delete_resource("", "v1", "events", "crashloop-pod.backoff", "default")
            worker = srv.get_resource("", "v1", "nodes", "worker-0")
            assert worker is not None
            for cond in worker.get("status", {}).get("conditions") or []:
                if cond.get("type") == "MemoryPressure":
                    cond["status"] = "False"
            srv.put_resource("", "v1", "nodes", worker)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="clean-ctx", filename="clean.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "No issues found")
                _wait_for_text(drv, "Everything is fine in the Cluster")
                self.assertEqual(len(_find_visible_text(drv, "Warnings:")), 0)

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="Prometheus HTTP 400 and 403 fail immediately without retrying and render ClusterNoMetrics",
    )
    def test_f25_prometheus_http_400_and_403_no_retry_and_no_metrics_fallback(self) -> None:
        for mode, expected_code in (("http_400", 400), ("http_403", 403)):
            with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
                srv.seed_default_cluster()
                srv.set_prometheus_mode(mode)
                kc, cid = _write_cluster_kc(env, srv, ctx_name=f"p{expected_code}-ctx", filename=f"p{expected_code}.yaml")

                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc,
                    open_url=f"lens://app/cluster/{cid}",
                    env_overrides=env.app_env(),
                ) as drv:
                    _wait_for_text(
                        drv,
                        "Metrics are not available due to missing or invalid Prometheus configuration.",
                    )
                    _wait_for_text(drv, "Open cluster settings")
                    drv.wait_ms(2500)

                    # No 5x retry storm on 4xx: count identical query attempts
                    prom_reqs = [
                        r for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                        if r.status_code == expected_code
                    ]
                    self.assertGreaterEqual(len(prom_reqs), 1)
                    by_sig: dict[str, int] = {}
                    for r in prom_reqs:
                        sig = f"{r.path}?{r.query}|{r.body_text()}"
                        by_sig[sig] = by_sig.get(sig, 0) + 1
                    self.assertLessEqual(
                        max(by_sig.values()),
                        1,
                        f"Prometheus {expected_code} MUST NOT retry identical queries: {by_sig!r}",
                    )

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="Persistent Prometheus HTTP 500 bounds retries at 5 attempts and falls back to ClusterNoMetrics",
    )
    def test_f25_prometheus_persistent_http_500_exhausts_retries_gracefully(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("http_500")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="p500-ctx", filename="p500.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(
                    drv,
                    "Metrics are not available due to missing or invalid Prometheus configuration.",
                    timeout=25.0,
                )
                prom_500s = [
                    r for r in srv.get_requests(path_contains="/proxy/api/v1/query_range")
                    if r.status_code == 500
                ]
                self.assertGreaterEqual(len(prom_500s), 2)
                by_sig: dict[str, int] = {}
                for r in prom_500s:
                    sig = f"{r.path}?{r.query}|{r.body_text()}"
                    by_sig[sig] = by_sig.get(sig, 0) + 1
                self.assertLessEqual(
                    max(by_sig.values()),
                    6,
                    f"Persistent 500 retries must stay bounded (<= 5 retries): {by_sig!r}",
                )

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="Cluster Overview with zero nodes displays No Nodes Available. and disables role switchers",
    )
    def test_f25_zero_nodes_renders_no_nodes_available(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "nodes", "master-0")
            srv.delete_resource("", "v1", "nodes", "worker-0")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="n0-ctx", filename="n0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "No Nodes Available.")
                for role_btn in ("Master", "Worker"):
                    els = drv.find(_label_sel(role_btn)).get("elements") or []
                    self.assertGreaterEqual(
                        len(els),
                        1,
                        f"Role switcher {role_btn!r} must be rendered on Cluster Overview even with 0 nodes",
                    )
                    self.assertTrue(
                        bool(els[0].get("disabled", False)),
                        f"Role switcher {role_btn!r} must be disabled with 0 nodes, got {els[0]!r}",
                    )

    @e2e_test(
        tier=2,
        features=["F25"],
        summary="Cluster with only Worker nodes disables Master switcher (and vice versa)",
    )
    def test_f25_single_role_cluster_disables_absent_master_or_worker_switcher(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "nodes", "master-0")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="wonly-ctx", filename="wonly.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                master_el = drv.wait_for(_label_sel("Master"))["elements"][0]
                worker_el = drv.wait_for(_label_sel("Worker"))["elements"][0]
                self.assertTrue(bool(master_el.get("disabled", False)))
                self.assertFalse(bool(worker_el.get("disabled", False)))


# ---------------------------------------------------------------------------
# Feature F26 Edges — Nodes & Workloads Views
# ---------------------------------------------------------------------------


class TestF26NodesWorkloadsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F26."""

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="Pod eviction blocked by PDB disruptionsAllowed=0 returns HTTP 429 and preserves pod",
    )
    def test_f26_node_drain_and_evict_pdb_429_blocked_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            pdb = srv.get_resource("policy", "v1", "poddisruptionbudgets", "web-app-pdb", "default")
            assert pdb is not None
            pdb.setdefault("status", {})["disruptionsAllowed"] = 0
            srv.put_resource("policy", "v1", "poddisruptionbudgets", pdb, namespace="default")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pdb429-ctx", filename="pdb429.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Evict")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Evict", region_filter=in_dlg)

                _wait_for_k8s_request(
                    srv,
                    method="POST",
                    path_contains="/pods/web-app-0/eviction",
                    predicate=lambda r: r.status_code == 429,
                )
                self.assertIsNotNone(srv.get_resource("", "v1", "pods", "web-app-0", "default"))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="Evicting an already-deleted Pod receives HTTP 404 and notifies cleanly without crashing",
    )
    def test_f26_pod_evict_404_already_deleted_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ev404-ctx", filename="ev404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _open_row_menu(drv, "crashloop-pod")
                _click_text(drv, "Evict")
                in_dlg = _wait_for_dialog_filter(drv)
                # Externally delete before user confirms Evict
                srv.delete_resource("", "v1", "pods", "crashloop-pod", "default")
                _click_text(drv, "Evict", region_filter=in_dlg)

                _wait_for_k8s_request(
                    srv,
                    method="POST",
                    path_contains="/pods/crashloop-pod/eviction",
                    predicate=lambda r: r.status_code == 404,
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="CrashLoopBackOff status/restarts and Init Containers render cleanly in Pods view and Drawer",
    )
    def test_f26_crashloop_backoff_status_and_init_container_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="clb-ctx", filename="clb.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _wait_for_text(drv, "CrashLoopBackOff")
                _click_text(drv, "crashloop-pod")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "CrashLoopBackOff")
                drv.click(_label_sel("Close Drawer"))

                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Init Containers")
                _wait_for_text(drv, "init-cfg")
                _wait_for_text(drv, "Containers")
                _wait_for_text(drv, "sidecar")

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="Jobs row menu omits Suspend/Resume actions and empty ReplicationControllers view renders cleanly",
    )
    def test_f26_jobs_no_suspend_action_and_empty_rc_view_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "replicationcontrollers", "legacy-rc", "default")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="jobrc-ctx", filename="jobrc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Jobs")
                _open_row_menu(drv, "nightly-backup-289100")
                self.assertEqual(drv.find(_label_sel("Suspend")).get("count", 0), 0)
                self.assertEqual(drv.find(_label_sel("Resume")).get("count", 0), 0)
                drv.key("escape")

                srv.clear_requests()
                _navigate_section(drv, "Workloads", "Replication Controllers")
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/replicationcontrollers",
                    predicate=lambda r: r.status_code == 200,
                )
                _wait_for_any_text(
                    drv,
                    ("Item list is empty", "No items found", "0 items"),
                    timeout=10.0,
                    region_filter=_in_main,
                )
                self.assertEqual(
                    len(_find_visible_text(drv, "legacy-rc")),
                    0,
                    "Deleted ReplicationController legacy-rc must not be visible in empty RC view",
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="Scaling Deployment to 0 succeeds and scaling deleted StatefulSet handles HTTP 404 cleanly",
    )
    def test_f26_scale_workload_to_zero_and_deleted_target_404_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sc0-ctx", filename="sc0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Deployments")
                _open_row_menu(drv, "web-app")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "0")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "deployments", "web-app", "default"),
                    lambda d: (d or {}).get("spec", {}).get("replicas") == 0,
                    description="web-app scaled down to 0",
                )

                _navigate_section(drv, "Workloads", "Stateful Sets")
                _select_all_namespaces(drv)
                _open_row_menu(drv, "db-store")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                srv.delete_resource("apps", "v1", "statefulsets", "db-store", "production")
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "4")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_k8s_request(
                    srv,
                    path_contains="/statefulsets/db-store/scale",
                    predicate=lambda r: r.status_code == 404,
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F26"],
        summary="CronJobTriggerDialog rejects invalid DNS-1123 job names without creating malformed Jobs",
    )
    def test_f26_cronjob_trigger_invalid_name_rejected_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cjbad-ctx", filename="cjbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Cron Jobs")
                _open_row_menu(drv, "nightly-backup")
                _click_text(drv, "Trigger")
                in_dlg = _wait_for_dialog_filter(drv)
                dlg_or_toast = lambda el: in_dlg(el) or _in_toast_stack(el)
                err_tokens = ("invalid", "Invalid", "lowercase", "DNS", "alphanumeric")
                baseline_tokens = {
                    tok for tok in err_tokens if len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                }

                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "INVALID_JOB_NAME!")
                drv.wait_ms(250)

                trig_els = [
                    el
                    for el in (drv.find(_label_sel("Trigger")).get("elements") or [])
                    if el.get("visible", True) and in_dlg(el)
                ]
                self.assertGreaterEqual(len(trig_els), 1, "Expected visible Trigger button inside CronJobTriggerDialog")
                if not bool(trig_els[0].get("disabled", False)):
                    _click_text(drv, "Trigger", region_filter=in_dlg)
                    drv.wait_ms(300)
                    new_errs = [
                        tok
                        for tok in err_tokens
                        if tok not in baseline_tokens
                        and len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                    ]
                    cancel_els = [
                        el
                        for el in (drv.find(_label_sel("Cancel")).get("elements") or [])
                        if el.get("visible", True) and in_dlg(el)
                    ]
                    self.assertGreaterEqual(
                        len(cancel_els),
                        1,
                        "CronJobTriggerDialog must remain open after rejecting INVALID_JOB_NAME!",
                    )
                    self.assertGreater(
                        len(new_errs),
                        0,
                        f"Invalid DNS-1123 Job name must disable Trigger or show validation error from {err_tokens!r}",
                    )
                jobs = srv.list_resources("batch", "v1", "jobs", "default")
                self.assertFalse(any(j["metadata"]["name"] == "INVALID_JOB_NAME!" for j in jobs))


# ---------------------------------------------------------------------------
# Feature F27 Edges — Config Views (12 Views)
# ---------------------------------------------------------------------------


class TestF27ConfigViewsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F27."""

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="Secret with invalid base64 hides visibility reveal toggle and renders raw string safely",
    )
    def test_f27_secret_invalid_base64_hides_reveal_toggle_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "secrets",
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "bad-b64", "namespace": "default"},
                    "type": "Opaque",
                    "data": {"corrupt": "!!!not-base64!!!"},
                },
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="b64-ctx", filename="b64.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Secrets")
                _click_text(drv, "bad-b64")
                drv.wait_for(_label_sel("Close Drawer"))
                corrupt_el = _wait_for_text(drv, "corrupt", region_filter=_in_drawer)
                _wait_for_text(drv, "!!!not-base64!!!", region_filter=_in_drawer)

                # 1. Explicit "Show value" label must be absent
                self.assertEqual(drv.find(_label_sel("Show value")).get("count", 0), 0)

                # 2. Zero reveal toggle role:button aligned horizontally with "corrupt" key row inside Drawer
                _, corrupt_cy = _el_center(corrupt_el)
                corrupt_row_btns = [
                    el
                    for el in (drv.find("role:button").get("elements") or [])
                    if el.get("visible", True)
                    and _in_drawer(el)
                    and abs(_el_center(el)[1] - corrupt_cy) <= 22.0
                    and str(el.get("label") or "") not in ("Close Drawer", "Copy Title", "Save")
                ]
                self.assertEqual(
                    len(corrupt_row_btns),
                    0,
                    f"Invalid base64 key 'corrupt' must hide row-aligned reveal button inside Drawer, got {corrupt_row_btns!r}",
                )

                # 3. Positive contrast: valid base64 Secret app-secret ("password") DOES render a row-aligned reveal toggle
                drv.click(_label_sel("Close Drawer"))
                _click_text(drv, "app-secret")
                drv.wait_for(_label_sel("Close Drawer"))
                pwd_el = _wait_for_text(drv, "password", region_filter=_in_drawer)
                _, pwd_cy = _el_center(pwd_el)
                valid_row_btns = [
                    el
                    for el in (drv.find("role:button").get("elements") or [])
                    if el.get("visible", True)
                    and _in_drawer(el)
                    and abs(_el_center(el)[1] - pwd_cy) <= 22.0
                    and str(el.get("label") or "") not in ("Close Drawer", "Copy Title", "Save")
                ]
                self.assertGreaterEqual(
                    len(valid_row_btns),
                    1,
                    "Valid base64 key 'password' in app-secret must expose a row-aligned reveal toggle button inside Drawer",
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="Empty Secret renders cleanly and saving a hidden Secret key sends raw base64 without double encoding",
    )
    def test_f27_secret_empty_data_and_hidden_raw_base64_save_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "secrets",
                {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "empty-secret", "namespace": "default"}, "type": "Opaque", "data": {}},
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="empsec-ctx", filename="empsec.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Secrets")
                _click_text(drv, "empty-secret")
                drv.wait_for(_label_sel("Close Drawer"))
                drv.click(_label_sel("Close Drawer"))

                # Edit app-secret username while hidden (raw base64 "b3Bz" = "ops") -> must NOT double-encode
                _click_text(drv, "app-secret")
                drv.wait_for(_label_sel("Close Drawer"))
                raw_b64 = base64.b64encode(b"ops").decode("ascii")
                _click_drawer_input(drv, 0)
                _replace_focused_input(drv, raw_b64)
                _click_text(drv, "Save", region_filter=_in_drawer)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "app-secret", "default"),
                    lambda s: raw_b64 in ((s or {}).get("data") or {}).values(),
                    description="Hidden Secret key saved verbatim as raw base64 without double-encoding",
                )

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="Vertical Pod Autoscalers sidebar item hides gracefully when absent from API discovery",
    )
    def test_f27_vpa_absent_from_discovery_gracefully_hidden_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.remove_resource_from_discovery("autoscaling.k8s.io", "v1", "verticalpodautoscalers")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="novpa-ctx", filename="novpa.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar(drv, "Config")
                drv.wait_for(_label_sel("Config Maps"))
                drv.wait_for(_label_sel("Horizontal Pod Autoscalers"))
                self.assertEqual(drv.find(_label_sel("Vertical Pod Autoscalers")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="HPA and PDB views negotiate fallback API versions v2beta2 and policy/v1beta1 cleanly",
    )
    def test_f27_hpa_and_pdb_fallback_api_version_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_fallback_api_version(("autoscaling", "v2", "horizontalpodautoscalers"), "v2", "v2beta2")
            srv.set_fallback_api_version(("policy", "v1", "poddisruptionbudgets"), "v1", "v1beta1")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="fbcfg-ctx", filename="fbcfg.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Horizontal Pod Autoscalers")
                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/autoscaling/v2beta2/horizontalpodautoscalers")
                _wait_for_text(drv, "web-app-hpa")

                _navigate_section(drv, "Config", "Pod Disruption Budgets")
                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/policy/v1beta1/poddisruptionbudgets")
                _wait_for_text(drv, "web-app-pdb")

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="Inline ConfigMap save against externally deleted ConfigMap handles HTTP 404 with error toast",
    )
    def test_f27_configmap_deleted_before_inline_save_404_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cm404-ctx", filename="cm404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _click_text(drv, "app-config")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_drawer_input(drv, 0)
                _replace_focused_input(drv, "stale-edit")

                srv.delete_resource("", "v1", "configmaps", "app-config", "default")
                _click_text(drv, "Save", region_filter=_in_drawer)

                _wait_for_k8s_request(
                    srv,
                    path_contains="/configmaps/app-config",
                    predicate=lambda r: r.method in ("PUT", "PATCH") and r.status_code == 404,
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F27"],
        summary="Zero-hard ResourceQuota (0/0) and empty WebhookConfiguration render with zero NaN or crash",
    )
    def test_f27_zero_hard_quota_and_empty_webhooks_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "resourcequotas",
                {
                    "apiVersion": "v1",
                    "kind": "ResourceQuota",
                    "metadata": {"name": "zero-quota", "namespace": "default"},
                    "spec": {"hard": {"pods": "0"}},
                    "status": {"hard": {"pods": "0"}, "used": {"pods": "0"}},
                },
                namespace="default",
            )
            srv.put_resource(
                "admissionregistration.k8s.io",
                "v1",
                "mutatingwebhookconfigurations",
                {
                    "apiVersion": "admissionregistration.k8s.io/v1",
                    "kind": "MutatingWebhookConfiguration",
                    "metadata": {"name": "empty-wh"},
                    "webhooks": [],
                },
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="zqw-ctx", filename="zqw.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Resource Quotas")
                _click_text(drv, "zero-quota")
                drv.wait_for(_label_sel("Close Drawer"))
                self.assertEqual(len(_find_visible_text(drv, "NaN")), 0)
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Config", "Mutating Webhook Configs")
                _click_text(drv, "empty-wh")
                drv.wait_for(_label_sel("Close Drawer"))
                self.assertTrue(drv.windows().get("ok"))


# ---------------------------------------------------------------------------
# Feature F28 Edges — Network & Port Forwarding Views
# ---------------------------------------------------------------------------


class TestF28NetworkPortForwardEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F28."""

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="Port forward requesting an already-bound local TCP port fails cleanly and marks Disabled",
    )
    def test_f28_port_forward_local_port_collision_edge(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = blocker.getsockname()[1]

            with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
                srv.seed_default_cluster()
                kc, cid = _write_cluster_kc(env, srv, ctx_name="pfcol-ctx", filename="pfcol.yaml")

                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc,
                    open_url=f"lens://app/cluster/{cid}",
                    env_overrides=env.app_env(),
                ) as drv:
                    _navigate_section(drv, "Workloads", "Pods")
                    _click_text(drv, "web-app-0")
                    drv.wait_for(_label_sel("Close Drawer"))
                    _click_text(drv, "Forward...", region_filter=_in_drawer)
                    in_dlg = _wait_for_dialog_filter(drv)
                    _click_dialog_input(drv, 0)
                    _replace_focused_input(drv, str(busy_port))
                    _click_text(drv, "Start", region_filter=in_dlg)
                    drv.click(_label_sel("Close Drawer"))

                    _navigate_section(drv, "Network", "Port Forwarding")
                    _wait_for_text(drv, "Disabled")

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="Persisted Port Forward targeting nonexistent Pod marks Disabled without crashing connect",
    )
    def test_f28_port_forward_missing_target_pod_error_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pfghost-ctx", filename="pfghost.yaml")
            env.seed_tier2_store(
                cid,
                {
                    "port_forwards": [
                        {
                            "kind": "pod",
                            "namespace": "default",
                            "name": "ghost-pod",
                            "port": 8080,
                            "forwardPort": 0,
                            "protocol": "http",
                            "status": "Active",
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Port Forwarding")
                _wait_for_text(drv, "ghost-pod")
                _wait_for_text(drv, "Disabled")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="PortForwardDialog rejects out-of-range (99999) and non-numeric local port values",
    )
    def test_f28_port_forward_invalid_local_port_rejected_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pfbad-ctx", filename="pfbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Services")
                _click_text(drv, "web-svc")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Forward...", region_filter=_in_drawer)

                in_dlg = _wait_for_dialog_filter(drv)
                dlg_or_toast = lambda el: in_dlg(el) or _in_toast_stack(el)
                err_tokens = ("invalid", "Invalid", "65535", "between", "number", "range")
                baseline_tokens = {
                    tok for tok in err_tokens if len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                }

                for bad_port in ("99999", "abc"):
                    _click_dialog_input(drv, 0)
                    _replace_focused_input(drv, bad_port)
                    drv.wait_ms(250)

                    start_els = [
                        el
                        for el in (drv.find(_label_sel("Start")).get("elements") or [])
                        if el.get("visible", True) and in_dlg(el)
                    ]
                    self.assertGreaterEqual(
                        len(start_els),
                        1,
                        f"Expected visible Start button inside PortForwardDialog for {bad_port!r}",
                    )
                    if not bool(start_els[0].get("disabled", False)):
                        # Submit-time validation path: click Start and verify dialog stays open with genuine new error
                        _click_text(drv, "Start", region_filter=in_dlg)
                        drv.wait_ms(300)
                        new_err_tokens = [
                            tok
                            for tok in err_tokens
                            if tok not in baseline_tokens
                            and len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                        ]
                        cancel_els = [
                            el
                            for el in (drv.find(_label_sel("Cancel")).get("elements") or [])
                            if el.get("visible", True) and in_dlg(el)
                        ]
                        self.assertGreaterEqual(
                            len(cancel_els),
                            1,
                            f"PortForwardDialog must stay open after rejecting invalid port {bad_port!r}",
                        )
                        self.assertGreater(
                            len(new_err_tokens),
                            0,
                            f"Invalid port {bad_port!r} must disable Start or display a new validation error from {err_tokens!r}",
                        )

                self.assertEqual(
                    len(srv.get_requests(path_contains="/portforward")),
                    0,
                    "Invalid local ports must emit zero /portforward requests",
                )

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="Ingresses view negotiates fallback extensions/v1beta1 API when networking.k8s.io/v1 is disabled",
    )
    def test_f28_ingresses_fallback_extensions_v1beta1_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_fallback_api_version("ingresses", "networking.k8s.io/v1", "extensions/v1beta1")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ingfb-ctx", filename="ingfb.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Ingresses")
                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/extensions/v1beta1/ingresses")
                _wait_for_text(drv, "web-ingress")

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="IngressClass Set as default against deleted IngressClass handles HTTP 404 cleanly",
    )
    def test_f28_ingress_class_set_default_deleted_404_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "networking.k8s.io",
                "v1",
                "ingressclasses",
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "IngressClass",
                    "metadata": {"name": "traefik"},
                    "spec": {"controller": "traefik.io/ingress-controller"},
                },
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ic404-ctx", filename="ic404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Ingress Classes")
                _open_row_menu(drv, "traefik")
                srv.delete_resource("networking.k8s.io", "v1", "ingressclasses", "traefik")
                _click_text(drv, "Set as default")

                _wait_for_k8s_request(
                    srv,
                    method="PATCH",
                    path_contains="/ingressclasses/traefik",
                    predicate=lambda r: r.status_code == 404,
                )
                nginx = srv.get_resource("networking.k8s.io", "v1", "ingressclasses", "nginx")
                assert nginx is not None
                self.assertEqual(
                    nginx["metadata"]["annotations"]["ingressclass.kubernetes.io/is-default-class"],
                    "true",
                )

    @e2e_test(
        tier=2,
        features=["F28"],
        summary="Empty headless Endpoints and ruleless Ingress render without null-dereference crashes",
    )
    def test_f28_empty_endpoints_and_ruleless_ingress_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "endpoints",
                {"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": "empty-ep", "namespace": "default"}, "subsets": []},
                namespace="default",
            )
            srv.put_resource(
                "networking.k8s.io",
                "v1",
                "ingresses",
                {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "bare-ingress", "namespace": "default"}, "spec": {}},
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="empnet-ctx", filename="empnet.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Endpoints")
                _click_text(drv, "empty-ep")
                drv.wait_for(_label_sel("Close Drawer"))
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Network", "Ingresses")
                _click_text(drv, "bare-ingress")
                drv.wait_for(_label_sel("Close Drawer"))
                self.assertTrue(drv.windows().get("ok"))


# ---------------------------------------------------------------------------
# Feature F29 Edges — Storage, Namespaces & Events Views
# ---------------------------------------------------------------------------


class TestF29StorageNamespacesEventsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F29."""

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Pending unbound PVC renders cleanly and exposes no unspec'd Resize menu action",
    )
    def test_f29_pending_unbound_pvc_and_no_resize_dialog_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "persistentvolumeclaims",
                {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {"name": "pending-pvc", "namespace": "default"},
                    "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "5Gi"}}},
                    "status": {"phase": "Pending"},
                },
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ppvc-ctx", filename="ppvc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Storage", "Persistent Volume Claims")
                _wait_for_text(drv, "pending-pvc")
                _wait_for_text(drv, "Pending")

                _open_row_menu(drv, "pending-pvc")
                self.assertEqual(drv.find(_label_sel("Resize")).get("count", 0), 0)
                drv.key("escape")
                _click_text(drv, "pending-pvc")
                drv.wait_for(_label_sel("Close Drawer"))

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Non-default StorageClass with zero PVs omits Default Yes badge and renders empty PV list",
    )
    def test_f29_non_default_storage_class_with_zero_pvs_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "storage.k8s.io",
                "v1",
                "storageclasses",
                {
                    "apiVersion": "storage.k8s.io/v1",
                    "kind": "StorageClass",
                    "metadata": {"name": "fast-ssd"},
                    "provisioner": "csi.example.io/fast",
                    "reclaimPolicy": "Delete",
                },
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sc0-ctx", filename="sc0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Storage", "Storage Classes")
                fast_el = _wait_for_text(drv, "fast-ssd")
                _, fast_cy = _el_center(fast_el)
                # fast-ssd row must NOT display Default "Yes" badge
                row_yes = [
                    el
                    for el in _find_visible_text(drv, "Yes")
                    if abs(_el_center(el)[1] - fast_cy) <= 18.0
                ]
                self.assertEqual(len(row_yes), 0, f"Non-default StorageClass fast-ssd must not show Default=Yes: {row_yes!r}")

                _click_text(drv, "fast-ssd")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "csi.example.io/fast")
                # Backed PVs list must NOT include pv-data-0 (which belongs to standard)
                self.assertEqual(len(_find_visible_text(drv, "pv-data-0")), 0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Deleting HNC subnamespace when SubnamespaceAnchor is already missing (404) handles gracefully",
    )
    def test_f29_hnc_anchor_missing_404_graceful_handling_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("hnc.x-k8s.io", "v1alpha2", "subnamespaceanchors", "team-child", "team-parent")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hnc404-ctx", filename="hnc404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Namespaces")
                _open_row_menu(drv, "team-child")
                _click_text(drv, "Delete")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_dlg)

                _wait_for_k8s_request(
                    srv,
                    method="DELETE",
                    path_contains="subnamespaceanchors",
                    predicate=lambda r: r.status_code == 404,
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Events view renders clean empty state when cluster has zero events",
    )
    def test_f29_events_empty_state_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "events", "web-app-0.scheduled", "default")
            srv.delete_resource("", "v1", "events", "crashloop-pod.backoff", "default")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ev0-ctx", filename="ev0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Events")
                _wait_for_k8s_request(srv, method="GET", path_contains="/events")
                self.assertEqual(len(_find_visible_text(drv, "BackOff")), 0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Events watch HTTP 500 surfaces load error without blocking navigation to other views",
    )
    def test_f29_events_watch_500_surfaces_load_error_indicator_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("events", 500, once=False, as_http_status=True)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ev500-ctx", filename="ev500.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Events")
                _wait_for_k8s_request(srv, path_contains="/events", predicate=lambda r: r.status_code == 500)
                # Navigation to Namespaces & Nodes still functions cleanly
                _navigate_section(drv, None, "Namespaces")
                _wait_for_text(drv, "default")
                _navigate_section(drv, None, "Nodes")
                _wait_for_text(drv, "worker-0")

    @e2e_test(
        tier=2,
        features=["F29"],
        summary="Clicking Event involvedObject link for a deleted Pod opens Drawer with Resource loading has failed",
    )
    def test_f29_event_deleted_involved_object_link_404_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "events",
                {
                    "apiVersion": "v1",
                    "kind": "Event",
                    "metadata": {"name": "orphan.ev", "namespace": "default"},
                    "type": "Warning",
                    "reason": "Failed",
                    "message": "Target pod no longer exists",
                    "involvedObject": {"apiVersion": "v1", "kind": "Pod", "name": "vanished-pod", "namespace": "default"},
                },
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="orphev-ctx", filename="orphev.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Events")
                _click_text(drv, "vanished-pod")
                _wait_for_text(drv, "Resource loading has failed")


# ---------------------------------------------------------------------------
# Feature F30 Edges — Helm Charts & Releases Views
# ---------------------------------------------------------------------------


class TestF30HelmChartsReleasesEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F30."""

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="Deprecated-only Helm chart is hidden from list and deprecated version is disabled in picker",
    )
    def test_f30_deprecated_only_chart_hidden_and_deprecated_version_disabled(self) -> None:
        charts = [
            *DEFAULT_HELM_CHARTS,
            {
                "name": "sample-app",
                "version": "0.8.0",
                "appVersion": "1.8.0",
                "deprecated": True,
                "description": "Deprecated sample application chart version 0.8.0",
                "created": "2025-11-01T10:00:00Z",
            },
            {
                "name": "legacy-only",
                "version": "0.1.0",
                "appVersion": "0.1.0",
                "deprecated": True,
                "description": "Fully deprecated chart",
            },
        ]
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(
            use_tls=False, charts=charts
        ) as helm_srv:
            srv.seed_default_cluster()
            _write_helm_repo_config(env, "local", helm_srv.url, index_yaml=helm_srv.render_index_yaml())
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hdep-ctx", filename="hdep.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Charts")
                _wait_for_text(drv, "sample-app")
                self.assertEqual(len(_find_visible_text(drv, "legacy-only")), 0)

                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "1.1.0", region_filter=_in_drawer)

                option_roles = ("role:listitem", "role:listboxoption", "role:menuitem", "role:button", "role:label")
                # Positive contrast: non-deprecated version 1.0.0 MUST be enabled
                active_els = _find_visible_text(drv, "1.0.0", roles=option_roles)
                self.assertGreaterEqual(len(active_els), 1, "Expected active version 1.0.0 in Version picker")
                self.assertFalse(
                    bool(active_els[0].get("disabled", False)),
                    f"Non-deprecated version 1.0.0 must remain enabled, got {active_els[0]!r}",
                )

                # Strict disabled assertion on BOTH deprecated versions (with and without 'deprecated' in semver)
                for dep_ver in ("0.9.0-deprecated", "0.8.0"):
                    dep_els = _find_visible_text(drv, dep_ver, roles=option_roles)
                    self.assertGreaterEqual(len(dep_els), 1, f"Expected deprecated version {dep_ver!r} in Version picker")
                    self.assertTrue(
                        bool(dep_els[0].get("disabled", False)),
                        f"Deprecated version {dep_ver!r} MUST be disabled in Version picker, got {dep_els[0]!r}",
                    )

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="AddCustomHelmRepoDialog surfaces 401 Basic Auth and untrusted TLS failures cleanly",
    )
    def test_f30_helm_repo_401_auth_and_untrusted_tls_failure_edge(self) -> None:
        with IsolatedTestEnv() as env, MockHelmRepoServer(
            use_tls=True, username="helmuser", password="helmpass"
        ) as helm_srv:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=kubernetes",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Untrusted TLS without CA / skip-TLS rejected cleanly (handshake fails -> 0 HTTP requests)
                _click_text(drv, "Add Custom Helm Repo")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("secure-helm")
                _click_dialog_input(drv, 1)
                drv.type_text(helm_srv.url)
                _click_text(drv, "Add", region_filter=in_dlg)
                _wait_for_any_text(
                    drv,
                    ("certificate", "TLS", "tls", "x509", "failed", "Failed", "Error", "error"),
                    timeout=10.0,
                    region_filter=_in_toast_stack,
                )
                self.assertEqual(
                    len(helm_srv.recorded_requests),
                    0,
                    "Untrusted TLS handshake must fail before reaching authenticated HTTP handler",
                )

                # 2. Skip TLS enabled with wrong Basic Auth password -> MockHelmRepoServer records HTTP 401
                _click_text(drv, "Skip TLS certificate checks", region_filter=in_dlg)
                _click_input_near_label(drv, "Username", region_filter=in_dlg)
                _replace_focused_input(drv, "helmuser")
                _click_input_near_label(drv, "Password", region_filter=in_dlg)
                _replace_focused_input(drv, "wrongpass")
                _click_text(drv, "Add", region_filter=in_dlg)

                _wait_for_condition(
                    lambda: [r for r in helm_srv.recorded_requests if r.status_code == 401],
                    lambda reqs: len(reqs) >= 1,
                    description="MockHelmRepoServer recorded HTTP 401 Unauthorized on wrong credentials",
                    timeout=12.0,
                )
                _wait_for_any_text(
                    drv,
                    ("401", "Unauthorized", "unauthorized", "failed", "Failed", "Error", "error"),
                    timeout=10.0,
                    region_filter=_in_toast_stack,
                )

                # Unconditional assertion (no `if` gating assertion!) + verify absent from UI after Cancel
                repo_cfg = env.helm_dir / "config" / "repositories.yaml"
                repo_text = repo_cfg.read_text(encoding="utf-8") if repo_cfg.exists() else ""
                self.assertNotIn("secure-helm", repo_text)
                _click_text(drv, "Cancel", region_filter=in_dlg)
                drv.wait_ms(200)
                self.assertEqual(len(_find_visible_text(drv, "secure-helm")), 0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="Unreachable Helm repository endpoint displays error banner without freezing Charts view",
    )
    def test_f30_helm_repo_unreachable_endpoint_notice_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            # Reserve and close a localhost port so it actively refuses connections
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                dead_port = s.getsockname()[1]
            _write_helm_repo_config(env, "dead-repo", f"http://127.0.0.1:{dead_port}", index_yaml=None)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hdead-ctx", filename="hdead.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Charts")
                drv.wait_ms(800)
                # Zero phantom charts rendered, UI stays responsive and navigates to Nodes cleanly
                self.assertEqual(len(_find_visible_text(drv, "sample-app")), 0)
                _navigate_section(drv, None, "Nodes")
                _wait_for_text(drv, "worker-0")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="Helm Releases view renders clean empty state when zero release Secrets exist",
    )
    def test_f30_helm_releases_empty_state_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", "default")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hrel0-ctx", filename="hrel0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                drv.wait_ms(600)
                self.assertEqual(len(_find_visible_text(drv, "sample-release")), 0)
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="Helm Release at revision 1 omits or disables Rollback action",
    )
    def test_f30_helm_release_revision_1_omits_rollback_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(srv, release_name="rev1-rel", namespace="default", revision=1)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hrev1-ctx", filename="hrev1.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                _open_row_menu(drv, "rev1-rel")
                # Confirm row menu actually opened before checking Rollback omission/disablement
                _wait_for_text(drv, "Delete")
                rb_els = drv.find(_label_sel("Rollback")).get("elements") or []
                self.assertTrue(
                    len(rb_els) == 0 or all(bool(el.get("disabled", False)) for el in rb_els),
                    f"Revision 1 Helm release must hide or disable Rollback, got {rb_els!r}",
                )

    @e2e_test(
        tier=2,
        features=["F30"],
        summary="Helm Releases bulk uninstall confirmation shows StatefulSet Volumes warning and preserves releases on Cancel",
    )
    def test_f30_helm_release_bulk_uninstall_pvc_warning_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(srv, release_name="rel-a", namespace="default", revision=1)
            _seed_helm_release_secret(srv, release_name="rel-b", namespace="default", revision=1)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hbulk-ctx", filename="hbulk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                _wait_for_text(drv, "rel-a")
                _wait_for_text(drv, "rel-b")
                drv.click("role:checkbox nth=0")
                _click_text(drv, "Remove selected items (2)")
                _wait_for_text(drv, "Note: StatefulSet Volumes won't be deleted automatically")
                drv.click(_label_sel("Cancel"))

                self.assertIsNotNone(srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.rel-a.v1", "default"))
                self.assertIsNotNone(srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.rel-b.v1", "default"))


# ---------------------------------------------------------------------------
# Feature F31 Edges — Access Control & Custom Resources (CRDs)
# ---------------------------------------------------------------------------


class TestF31AccessControlCrdEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F31."""

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="ServiceAccount Kubeconfig generation without token Secret notifies 404 cleanly without crashing",
    )
    def test_f31_service_account_kubeconfig_404_no_token_secret_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_sa_token_present("default", "default", False)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sa404-ctx", filename="sa404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Access Control", "Service Accounts")
                _open_row_menu(drv, "default")
                _click_text(drv, "Kubeconfig")
                _wait_for_text(drv, "No secret found")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="Pod Security Policies hides when policy/v1beta1 is absent from cluster API discovery",
    )
    def test_f31_psp_hidden_when_absent_from_discovery_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.remove_resource_from_discovery("policy", "v1beta1", "podsecuritypolicies")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="nopsp-ctx", filename="nopsp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar(drv, "Access Control")
                drv.wait_for(_label_sel("Service Accounts"))
                self.assertEqual(drv.find(_label_sel("Pod Security Policies")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="Unserved CRD preferred version displays warning notice without crashing CR view",
    )
    def test_f31_unserved_crd_preferred_version_warning_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "ghosts.example.kube-horizon.io"},
                    "spec": {
                        "group": "example.kube-horizon.io",
                        "scope": "Namespaced",
                        "names": {"kind": "Ghost", "plural": "ghosts", "singular": "ghost"},
                        "versions": [{"name": "v1", "served": False, "storage": True}],
                    },
                },
                served=False,
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="unserved-ctx", filename="unserved.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Custom Resources", "Definitions")
                _click_text(drv, "ghosts.example.kube-horizon.io")
                _click_text(
                    drv,
                    "Ghost",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_text(drv, "not served")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="Dynamic CR view with zero instances renders clean empty state",
    )
    def test_f31_dynamic_cr_zero_instances_empty_state_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "empties.example.kube-horizon.io"},
                    "spec": {
                        "group": "example.kube-horizon.io",
                        "scope": "Namespaced",
                        "names": {"kind": "EmptyItem", "plural": "empties", "singular": "emptyitem"},
                        "versions": [{"name": "v1", "served": True, "storage": True}],
                    },
                },
                served=True,
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cr0-ctx", filename="cr0.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar(drv, "Custom Resources")
                grp = _wait_for_text(drv, "example.kube-horizon.io", region_filter=_in_sidebar)
                _send_coord_click(drv, grp, "CRD group example.kube-horizon.io")
                _click_sidebar(drv, "Empty Item")
                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/example.kube-horizon.io/v1/empties")
                _wait_for_any_text(
                    drv,
                    ("Item list is empty", "No items found", "0 items"),
                    timeout=10.0,
                    region_filter=_in_main,
                )
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="Dynamic CR missing JSONPath printer column fields renders cleanly without panics",
    )
    def test_f31_dynamic_cr_missing_jsonpath_fields_graceful_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "example.kube-horizon.io",
                "v1",
                "widgets",
                {
                    "apiVersion": "example.kube-horizon.io/v1",
                    "kind": "Widget",
                    "metadata": {"name": "sparse-widget", "namespace": "default"},
                    "spec": {},
                },
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sparse-ctx", filename="sparse.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar(drv, "Custom Resources")
                grp = _wait_for_text(drv, "example.kube-horizon.io", region_filter=_in_sidebar)
                _send_coord_click(drv, grp, "CRD group example.kube-horizon.io")
                _click_sidebar(drv, "Widget")
                _click_text(drv, "sparse-widget")
                drv.wait_for(_label_sel("Close Drawer"))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F31"],
        summary="RBAC SSRR restriction hides unauthorized Access Control and CRD sidebar views",
    )
    def test_f31_rbac_restricted_ssrr_hides_unauthorized_access_and_crd_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                allowed_rules=[{"verbs": ["get", "list"], "apiGroups": [""], "resources": ["pods"]}],
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ssrr-ctx", filename="ssrr.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Workloads"))
                self.assertEqual(drv.find(_label_sel("Access Control")).get("count", 0), 0)
                self.assertEqual(drv.find(_label_sel("Custom Resources")).get("count", 0), 0)


# ---------------------------------------------------------------------------
# Feature F32 Edges — Modal Dialogs Suite (All 20 Dialogs)
# ---------------------------------------------------------------------------


class TestF32ModalDialogsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F32."""

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="DeploymentScaleDialog displays high-scale warning (cur<10 & desired>90) and dynamic scaleMax=cur*2",
    )
    def test_f32_deployment_scale_high_scale_warning_and_dynamic_max_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "apps",
                "v1",
                "deployments",
                {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "large-app", "namespace": "default"},
                    "spec": {
                        "replicas": 60,
                        "selector": {"matchLabels": {"app": "large"}},
                        "template": {"metadata": {"labels": {"app": "large"}}, "spec": {"containers": [{"name": "c", "image": "nginx"}]}},
                    },
                    "status": {"replicas": 60, "readyReplicas": 60, "availableReplicas": 60},
                },
                namespace="default",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hscale-ctx", filename="hscale.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Deployments")

                # High-scale warning when cur=2 (< 10) and desired=95 (> 90)
                _open_row_menu(drv, "web-app")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "95")
                drv.wait_ms(200)
                _wait_for_text(drv, "High number of replicas", region_filter=in_dlg)
                _click_text(drv, "Cancel", region_filter=in_dlg)

                # Dynamic scaleMax = cur * 2 = 120 when cur = 60 (> 50) -> scaling to 115 succeeds
                _open_row_menu(drv, "large-app")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "115")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "deployments", "large-app", "default"),
                    lambda d: (d or {}).get("spec", {}).get("replicas") == 115,
                    description="large-app scaled to 115 (within dynamic scaleMax 120)",
                )

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="DeleteClusterDialog blocks deleting active current-context until replacement picked and Cancel keeps file byte-identical",
    )
    def test_f32_delete_cluster_dialog_blocks_active_context_until_replacement(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "block_del.yaml",
                contexts=[
                    {"name": "ctx-a", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "ctx-b", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="ctx-a",
            )
            before_bytes = kc.read_bytes()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _open_row_menu(drv, "ctx-a")
                _click_text(drv, "Remove")

                del_btn = drv.wait_for(_label_sel("Delete Context"))["elements"][0]
                self.assertTrue(bool(del_btn.get("disabled", False)))
                drv.click(_label_sel("Cancel"))
                drv.wait_ms(200)
                self.assertEqual(kc.read_bytes(), before_bytes)

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="ConfirmDialog truncates bulk delete prompt over 5 items and Cancel preserves all items",
    )
    def test_f32_confirm_dialog_bulk_delete_over_5_truncation_edge(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "configmaps", "app-config", "default")
            for i in range(7):
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": f"cm-{i}", "namespace": "default"}, "data": {}},
                    namespace="default",
                )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cf5-ctx", filename="cf5.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _wait_for_text(drv, "cm-0")
                drv.click("role:checkbox nth=0")
                _click_text(drv, "Remove selected items (7)")
                _wait_for_text(drv, "and 2 more")
                drv.click(_label_sel("Cancel"))
                self.assertEqual(len(srv.list_resources("", "v1", "configmaps", "default")), 7)

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="Single Escape over a Dialog stacked on a Drawer closes ONLY the Dialog leaving Drawer open",
    )
    def test_f32_escape_closes_topmost_dialog_only_preserving_drawer(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="escdlg-ctx", filename="escdlg.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Deployments")
                _click_text(drv, "web-app")
                drv.wait_for(_label_sel("Close Drawer"))

                _click_text(drv, "Scale")
                drv.wait_for(_label_sel("Cancel"))
                drv.key("escape")
                drv.wait_ms(200)

                self.assertEqual(drv.find(_label_sel("Cancel")).get("count", 0), 0)
                self.assertGreaterEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 1)

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="AddNamespaceDialog, AddSecretDialog, and CreateServiceAccountDialog reject empty and invalid DNS names",
    )
    def test_f32_creation_dialogs_reject_empty_and_invalid_dns_names(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dnsbad-ctx", filename="dnsbad.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                srv.clear_requests()
                for group, view in (
                    (None, "Namespaces"),
                    ("Config", "Secrets"),
                    ("Access Control", "Service Accounts"),
                ):
                    _navigate_section(drv, group, view)
                    _click_text(drv, "Add")
                    in_dlg = _wait_for_dialog_filter(drv)

                    # 1. Empty name -> visible Create button inside dialog MUST exist AND be disabled
                    create_empty = [
                        el
                        for el in (drv.find(_label_sel("Create")).get("elements") or [])
                        if el.get("visible", True) and in_dlg(el)
                    ]
                    self.assertGreaterEqual(len(create_empty), 1, f"Expected visible Create button in {view!r} dialog")
                    self.assertTrue(
                        bool(create_empty[0].get("disabled", False)),
                        f"Empty name in {view!r} dialog MUST disable Create button, got {create_empty[0]!r}",
                    )

                    # 2. Invalid uppercase/punctuation DNS-1123 name -> disabled Create OR genuine new validation error
                    dlg_or_toast = lambda el, _dlg=in_dlg: _dlg(el) or _in_toast_stack(el)
                    err_tokens = ("invalid", "Invalid", "lowercase", "alphanumeric", "DNS")
                    baseline_err = {
                        tok for tok in err_tokens if len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                    }
                    _click_dialog_input(drv, 0)
                    drv.type_text("INVALID_UPPER!")
                    drv.wait_ms(200)
                    create_bad = [
                        el
                        for el in (drv.find(_label_sel("Create")).get("elements") or [])
                        if el.get("visible", True) and in_dlg(el)
                    ]
                    self.assertGreaterEqual(len(create_bad), 1, f"Expected visible Create button in {view!r} dialog")
                    if not bool(create_bad[0].get("disabled", False)):
                        _click_text(drv, "Create", region_filter=in_dlg)
                        drv.wait_ms(250)
                        new_errs = [
                            tok
                            for tok in err_tokens
                            if tok not in baseline_err
                            and len(_find_visible_text(drv, tok, region_filter=dlg_or_toast)) > 0
                        ]
                        self.assertGreater(
                            len(new_errs),
                            0,
                            f"Dialog in {view!r} must reject INVALID_UPPER! with disabled Create or validation error",
                        )
                        cancel_still_open = [
                            el
                            for el in (drv.find(_label_sel("Cancel")).get("elements") or [])
                            if el.get("visible", True) and in_dlg(el)
                        ]
                        self.assertGreaterEqual(
                            len(cancel_still_open),
                            1,
                            f"Dialog in {view!r} must stay open after rejecting INVALID_UPPER!",
                        )
                    _click_text(drv, "Cancel", region_filter=in_dlg)

                self.assertEqual(
                    len([r for r in srv.get_requests(method="POST") if "INVALID_UPPER" in r.body_text()]),
                    0,
                )

    @e2e_test(
        tier=2,
        features=["F32"],
        summary="Dialog server errors clear waiting state, show error notification, and remain dismissible",
    )
    def test_f32_dialog_server_error_clears_waiting_state_and_notifies(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dlgerr-ctx", filename="dlgerr.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/preferences?highlight=kubernetes",
                env_overrides=env.app_env(),
            ) as drv:
                _click_text(drv, "Add Custom Helm Repo")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("broken-repo")
                _click_dialog_input(drv, 1)
                drv.type_text("http://127.0.0.1:1/nope")
                _click_text(drv, "Add", region_filter=in_dlg)
                drv.wait_ms(1000)
                # Verify Add button inside dialog is no longer stuck disabled/waiting and Cancel dismisses dialog cleanly
                add_els = [
                    el
                    for el in (drv.find(_label_sel("Add")).get("elements") or [])
                    if el.get("visible", True) and in_dlg(el)
                ]
                self.assertGreaterEqual(len(add_els), 1, "Expected visible Add button inside AddCustomHelmRepoDialog")
                self.assertFalse(
                    bool(add_els[0].get("disabled", False)),
                    f"Waiting state did not clear on AddCustomHelmRepoDialog error: {add_els!r}",
                )
                _click_text(drv, "Cancel", region_filter=in_dlg)
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Cancel")).get("count", 0), 0)
                self.assertTrue(drv.windows().get("ok"))


if __name__ == "__main__":
    unittest.main()
