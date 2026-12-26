"""Tier 1 Opaque-Box E2E Tests: Cluster Views, Overview/Metrics, Drawers & All 20 Dialogs (F24–F32).

Covers happy-path external contracts for:
  - F24: KubeObjectListLayout, NamespaceSelectFilter (Ctrl+Click), Search, Sort, Column Visibility,
         Bulk Delete FAB & Resizable Details Drawer (725px, Copy Title, Cross-Links, Events)
  - F25: Cluster Overview (Master/Worker + CPU/Mem BarChart, 3 Donut Charts, ClusterIssues) & 12 Metrics Types
  - F26: Nodes & Workloads Views (10 Views) + Cordon/Uncordon/Drain/NodeShell/Scale/Restart/Trigger/Suspend/Evict
  - F27: Config Views (All 12 Views incl. ConfigMap inline save, Secret base64 reveal/edit/save, Quotas, VPA)
  - F28: Network & Port Forwarding Views (All 6 Views incl. Service PF, IngressClass Default, Auto-Restart)
  - F29: Storage, Namespaces & Events Views (All 5 Views incl. HNC Tree & Anchor-First Delete Order)
  - F30: Helm Charts & Releases Views + HelmChartDetails & ReleaseDetailsDrawer (README, Values, Notes, Rollback)
  - F31: Access Control (All 6 Views incl. SA Kubeconfig & PSP) & Custom Resources (CRDs + JSONPath Columns)
  - F32: Modal Dialogs Suite (All 20 Built-In Dialogs)

Pure Python 3.12 stdlib + ``tests.e2e.harness`` only. Zero skips, zero mock-only tautologies.
"""

from __future__ import annotations

import base64
import gzip
import json
import time
import unittest
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    cluster_id_for,
    dump_yaml,
    e2e_test,
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Helpers (Non-TestCase Module Functions)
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


def _dialog_element_filter(drv: KubeHorizonDriver) -> Callable[[dict[str, Any]], bool]:
    """Return a path-ancestry-aware predicate matching elements strictly inside the active Modal Dialog."""
    win_w, win_h = _get_window_size(drv)
    dialogs = _find_active_modal_dialogs(drv)
    if dialogs:
        return _make_dialog_filter(dialogs[-1], win_w, win_h)
    return lambda el: _el_center(el)[0] >= 250.0 and _el_center(el)[1] >= 100.0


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


def _click_dialog_input_near_label(
    drv: KubeHorizonDriver,
    in_dlg: Callable[[dict[str, Any]], bool],
    label_text: str,
    fallback_idx: int = 1,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Focus the text input inside a Modal Dialog matching or directly below ``label_text`` (e.g. 'Users')."""
    norm_lbl = _norm_text(label_text).lower()
    deadline = time.monotonic() + timeout
    while True:
        inputs = _find_dialog_inputs(drv)
        for inp in inputs:
            if norm_lbl in _norm_text(str(inp.get("label") or "")).lower():
                _send_coord_click(drv, inp, f"dialog input(label={label_text!r})")
                return inp
        lbl_hits = _find_visible_text(drv, label_text, region_filter=in_dlg)
        if lbl_hits and inputs:
            _, ly = _el_center(lbl_hits[0])
            below_or_same = [el for el in inputs if _el_center(el)[1] >= ly - 16.0]
            target = min(below_or_same or inputs, key=lambda el: abs(_el_center(el)[1] - ly))
            _send_coord_click(drv, target, f"dialog input near {label_text!r}")
            return target
        if inputs and time.monotonic() >= deadline - 2.0:
            chosen = inputs[fallback_idx] if len(inputs) > fallback_idx else inputs[-1]
            _send_coord_click(drv, chosen, f"dialog fallback input near {label_text!r}")
            return chosen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out waiting for dialog input near {label_text!r}\nstderr:\n{drv.stderr_text()}"
            )
        time.sleep(0.15)


def _select_dialog_dropdown_option(
    drv: KubeHorizonDriver,
    in_dlg: Callable[[dict[str, Any]], bool],
    trigger_hints: tuple[str, ...],
    option_text: str,
    combo_idx: int = 0,
    timeout: float = 10.0,
) -> None:
    """Open a Role/Subject dropdown strictly inside the Modal Dialog and select ``option_text`` from the popup."""
    popup_roles = ("role:listboxoption", "role:listitem", "role:menuitem", "role:menuitemcheckbox")
    opened = False
    for hint in trigger_hints:
        hits = [
            el
            for el in _find_visible_text(
                drv,
                hint,
                roles=("role:combobox", "role:editablecombobox", "role:button"),
                region_filter=in_dlg,
            )
            if not bool(el.get("disabled", False)) and _has_positive_bounds(el)
        ]
        if hits:
            _send_coord_click(drv, hits[0], f"dialog dropdown trigger {hint!r}")
            opened = True
            break
    if not opened:
        combos: list[dict[str, Any]] = []
        seen_bounds: set[tuple[float, float, float, float]] = set()
        for role in ("role:combobox", "role:editablecombobox"):
            for el in drv.find(role).get("elements") or []:
                if not el.get("visible", True) or bool(el.get("disabled", False)) or not _has_positive_bounds(el):
                    continue
                if not in_dlg(el):
                    continue
                b = el["bounds"]
                key = (round(float(b["x"]), 1), round(float(b["y"]), 1), round(float(b["width"]), 1), round(float(b["height"]), 1))
                if key not in seen_bounds:
                    seen_bounds.add(key)
                    combos.append(el)
        combos.sort(key=lambda el: (round(float(el["bounds"]["y"]) / 6.0), round(float(el["bounds"]["x"]), 1)))
        if len(combos) <= combo_idx:
            raise AssertionError(
                f"No dropdown trigger matching {trigger_hints!r} or combobox[{combo_idx}] inside active modal dialog"
            )
        _send_coord_click(drv, combos[combo_idx], f"dialog combobox[{combo_idx}]")

    opt_el = _wait_for_text(
        drv,
        option_text,
        timeout=timeout,
        roles=popup_roles,
        region_filter=lambda el: _el_center(el)[0] > 200.0,
    )
    _send_coord_click(drv, opt_el, f"dropdown option {option_text!r}")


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
    """Open a sidebar item, expanding its parent category first if not already visible."""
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
        raise AssertionError(f"No trailing 3-dot row action button found for {row_text!r}")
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
    ctx_name: str = "test-ctx",
    filename: str = "cluster.yaml",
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
    helm_srv: MockHelmRepoServer,
    username: str | None = None,
    password: str | None = None,
    insecure: bool = False,
) -> None:
    """Seed isolated Helm v3 repositories.yaml and local index cache via pure stdlib."""
    repo_cfg_path = env.helm_dir / "config" / "repositories.yaml"
    repo_cfg_path.parent.mkdir(parents=True, exist_ok=True)
    repos_doc = {
        "apiVersion": "",
        "generated": "2026-01-15T10:00:00Z",
        "repositories": [
            {
                "caFile": str(helm_srv.ca_cert_path) if helm_srv.ca_cert_path else "",
                "certFile": "",
                "insecure_skip_tls_verify": bool(insecure),
                "keyFile": "",
                "name": repo_name,
                "pass_credentials_all": False,
                "password": password or "",
                "url": helm_srv.url,
                "username": username or "",
            }
        ],
    }
    repo_cfg_path.write_text(dump_yaml(repos_doc), encoding="utf-8")
    index_cache = env.helm_dir / "cache" / "repository" / f"{repo_name}-index.yaml"
    index_cache.parent.mkdir(parents=True, exist_ok=True)
    index_cache.write_text(helm_srv.render_index_yaml(), encoding="utf-8")


def _seed_helm_release_secret(
    srv: MockK8sServer,
    release_name: str,
    namespace: str = "default",
    chart_name: str = "sample-app",
    chart_version: str = "1.0.0",
    app_version: str = "2.0.0",
    revision: int = 1,
    replica_count: int = 1,
    status: str = "deployed",
    user_config: dict[str, Any] | None = None,
    seed_workloads: bool = True,
) -> dict[str, Any]:
    """Seed an authentic Helm v3 gzip+double-base64 release Secret and matching K8s workloads."""
    # Remove default mock placeholder so `helm ls` decodes cleanly
    srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", "default")

    default_values: dict[str, Any] = {
        "replicaCount": 1,
        "image": {"repository": "nginx", "tag": "1.27-alpine", "pullPolicy": "IfNotPresent"},
        "service": {"type": "ClusterIP", "port": 80},
        "config": {"greeting": f"hello-from-{chart_name}-{chart_version}"},
    }
    cfg = dict(user_config) if user_config is not None else {"replicaCount": replica_count}
    cm_name = f"{release_name}-config"
    dep_name = f"{release_name}-{chart_name}"
    svc_name = f"{release_name}-{chart_name}"

    cm_obj = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": cm_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "app.kubernetes.io/instance": release_name,
                "app.kubernetes.io/name": chart_name,
            },
            "annotations": {
                "meta.helm.sh/release-name": release_name,
                "meta.helm.sh/release-namespace": namespace,
            },
        },
        "data": {"greeting": f"hello-from-{chart_name}-{chart_version}"},
    }
    dep_obj = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": dep_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "app.kubernetes.io/instance": release_name,
                "app.kubernetes.io/name": chart_name,
            },
            "annotations": {
                "meta.helm.sh/release-name": release_name,
                "meta.helm.sh/release-namespace": namespace,
            },
        },
        "spec": {
            "replicas": replica_count,
            "selector": {"matchLabels": {"app.kubernetes.io/instance": release_name}},
            "template": {
                "metadata": {"labels": {"app.kubernetes.io/instance": release_name, "app.kubernetes.io/name": chart_name}},
                "spec": {"containers": [{"name": "app", "image": "nginx:1.27-alpine", "ports": [{"containerPort": 80}]}]},
            },
        },
        "status": {"replicas": replica_count, "readyReplicas": replica_count, "availableReplicas": replica_count},
    }
    svc_obj = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": svc_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "app.kubernetes.io/instance": release_name,
            },
            "annotations": {
                "meta.helm.sh/release-name": release_name,
                "meta.helm.sh/release-namespace": namespace,
            },
        },
        "spec": {
            "type": "ClusterIP",
            "clusterIP": "10.96.42.10",
            "selector": {"app.kubernetes.io/instance": release_name},
            "ports": [{"port": 80, "targetPort": 80, "protocol": "TCP"}],
        },
    }

    manifest_yaml = (
        f"---\n# Source: {chart_name}/templates/configmap.yaml\n{dump_yaml(cm_obj)}"
        f"---\n# Source: {chart_name}/templates/service.yaml\n{dump_yaml(svc_obj)}"
        f"---\n# Source: {chart_name}/templates/deployment.yaml\n{dump_yaml(dep_obj)}"
    )

    def _b64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    cm_tpl = (
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-config\n"
        "data:\n  greeting: {{ .Values.config.greeting | quote }}\n"
    )
    dep_tpl = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}-{{ .Chart.Name }}\n"
        "spec:\n  replicas: {{ .Values.replicaCount }}\n"
        "  selector:\n    matchLabels:\n      app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "  template:\n    metadata:\n      labels:\n        app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "    spec:\n      containers:\n        - name: app\n          image: nginx:1.27-alpine\n"
    )
    svc_tpl = (
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Release.Name }}-{{ .Chart.Name }}\n"
        "spec:\n  type: ClusterIP\n  ports:\n    - port: 80\n      targetPort: 80\n"
        "  selector:\n    app.kubernetes.io/instance: {{ .Release.Name }}\n"
    )
    notes_tpl = (
        "Thank you for installing {{ .Chart.Name }} {{ .Chart.Version }}.\n"
        "Your release is named {{ .Release.Name }} in namespace {{ .Release.Namespace }}.\n"
    )

    release_obj = {
        "name": release_name,
        "info": {
            "first_deployed": "2026-01-15T10:00:00Z",
            "last_deployed": "2026-01-15T10:05:00Z",
            "deleted": "",
            "description": "Install complete" if revision == 1 else f"Upgrade complete (rev {revision})",
            "status": status,
            "notes": (
                f"Thank you for installing {chart_name} {chart_version}.\n"
                f"Your release is named {release_name} in namespace {namespace}.\n"
            ),
        },
        "chart": {
            "metadata": {
                "name": chart_name,
                "version": chart_version,
                "appVersion": app_version,
                "apiVersion": "v2",
                "description": f"Sample application chart v{chart_version}",
                "type": "application",
            },
            "templates": [
                {"name": "templates/configmap.yaml", "data": _b64(cm_tpl)},
                {"name": "templates/deployment.yaml", "data": _b64(dep_tpl)},
                {"name": "templates/service.yaml", "data": _b64(svc_tpl)},
                {"name": "templates/NOTES.txt", "data": _b64(notes_tpl)},
            ],
            "values": default_values,
            "files": [],
        },
        "config": cfg,
        "manifest": manifest_yaml,
        "version": revision,
        "namespace": namespace,
    }

    raw_json = json.dumps(release_obj, separators=(",", ":")).encode("utf-8")
    helm_encoded = base64.b64encode(gzip.compress(raw_json))
    secret_b64 = base64.b64encode(helm_encoded).decode("ascii")

    secret_obj = {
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
    }
    stored_secret = srv.put_resource("", "v1", "secrets", secret_obj, namespace=namespace)
    if seed_workloads:
        srv.put_resource("", "v1", "configmaps", cm_obj, namespace=namespace)
        srv.put_resource("apps", "v1", "deployments", dep_obj, namespace=namespace)
        srv.put_resource("", "v1", "services", svc_obj, namespace=namespace)
    return stored_secret


# ---------------------------------------------------------------------------
# Feature F24 — KubeObjectListLayout, NamespaceSelectFilter, Table & Drawer
# ---------------------------------------------------------------------------


class TestF24ListLayoutDrawerTier1(unittest.TestCase):
    """Tier 1 feature tests for F24 (Shared List Layout, Namespace Filter, Table & Drawer)."""

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="NamespaceSelectFilter supports single click, Ctrl+click multi-select, and Tier 2 persistence",
    )
    def test_f24_namespace_select_filter_single_and_ctrl_click_multiselect_persistence(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="nsfilt-ctx", filename="nsfilt.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                drv.wait_for(_label_sel("Namespace Filter"))

                # Single select "default" -> shows default pods, hides kube-system coredns-0
                drv.click(_label_sel("Namespace Filter"))
                _click_text(drv, "default")
                _wait_for_text(drv, "web-app-0")
                _wait_for_text(drv, "crashloop-pod")
                self.assertEqual(len(_find_visible_text(drv, "coredns-0")), 0)

                # Ctrl+click adds "kube-system" multi-select -> all 3 pods appear & persisted
                drv.click(_label_sel("Namespace Filter"))
                _click_text(drv, "kube-system", mods="ctrl")
                drv.key("escape")
                _wait_for_text(drv, "coredns-0")
                _wait_for_text(drv, "web-app-0")

                selected_ns = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("selected_namespaces"),
                    lambda ns: isinstance(ns, list) and "default" in ns and "kube-system" in ns,
                    description="selected_namespaces persisted with default and kube-system",
                )
                self.assertIn("default", selected_ns)
                self.assertIn("kube-system", selected_ns)

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="Ctrl+F focuses Search, debounced query filters with pill counter, and Escape clears",
    )
    def test_f24_search_input_ctrl_f_filter_pills_and_escape_clear(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="srch-ctx", filename="srch.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _select_all_namespaces(drv)
                _wait_for_text(drv, "coredns-0")

                drv.key("ctrl-f")
                drv.type_text("crashloop")
                drv.wait_ms(400)

                _wait_for_text(drv, "crashloop-pod")
                _wait_for_text(drv, "Filtered: 1 / 3")
                self.assertEqual(len(_find_visible_text(drv, "web-app-0")), 0)

                # Escape clears search and restores all 3 seeded pods
                drv.key("escape")
                drv.wait_ms(300)
                _wait_for_text(drv, "web-app-0")
                _wait_for_text(drv, "coredns-0")

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="Table column sort toggles asc/desc and column visibility persists across Tier 1/Tier 2 stores",
    )
    def test_f24_table_column_sorting_and_column_visibility_persistence(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sort-ctx", filename="sort.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _select_all_namespaces(drv)
                _wait_for_text(drv, "coredns-0")
                _wait_for_text(drv, "web-app-0")

                # Click Name header to sort asc then again to reverse to desc
                _click_text(drv, "Name")
                drv.wait_ms(200)
                y_core_1 = float(_wait_for_text(drv, "coredns-0")["bounds"]["y"])
                y_web_1 = float(_wait_for_text(drv, "web-app-0")["bounds"]["y"])

                _click_text(drv, "Name")
                drv.wait_ms(200)
                y_core_2 = float(_wait_for_text(drv, "coredns-0")["bounds"]["y"])
                y_web_2 = float(_wait_for_text(drv, "web-app-0")["bounds"]["y"])
                self.assertNotEqual(
                    y_core_1 < y_web_1,
                    y_core_2 < y_web_2,
                    "Clicking Name column header twice must reverse sort direction",
                )

                # Verify sort persisted in Tier 2 table_settings
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("table_settings"),
                    lambda ts: isinstance(ts, dict) and bool(ts.get("sortParams")),
                    description="table_settings.sortParams persisted",
                )

                # Toggle off QoS column via table header column visibility dropdown (NOT the QoS column header!)
                name_hdr = _wait_for_text(drv, "Name")
                header_y = float((name_hdr.get("bounds") or {}).get("y", 0.0))
                _open_row_menu(drv, "Name")
                drv.wait_ms(200)

                menu_roles = ("role:menuitem", "role:menuitemcheckbox", "role:checkbox", "role:switch", "role:listitem")
                below_header = lambda e: _el_center(e)[1] > header_y + 20.0
                dropdown_hits = [
                    el
                    for el in _find_visible_text(drv, "QoS", roles=menu_roles, region_filter=below_header)
                    if not bool(el.get("disabled", False)) and _has_positive_bounds(el)
                ]
                if dropdown_hits:
                    _send_coord_click(drv, dropdown_hits[0], "QoS column visibility menu item")
                else:
                    _click_text(drv, "QoS", region_filter=below_header)
                drv.key("escape")
                drv.wait_ms(250)

                qos_hdr_after = _find_visible_text(
                    drv,
                    "QoS",
                    region_filter=lambda e: abs(float((e.get("bounds") or {}).get("y", 0.0)) - header_y) <= 20.0,
                )
                self.assertEqual(
                    len(qos_hdr_after),
                    0,
                    f"QoS table column header must hide after toggling off: {qos_hdr_after!r}",
                )

                _wait_for_condition(
                    lambda: (env.read_tier1_store("lens-user-store.json") or {}).get("hiddenTableColumns"),
                    lambda hc: isinstance(hc, dict)
                    and any("qos" in str(col).lower() for cols in hc.values() for col in (cols or [])),
                    description="QoS column persisted in hiddenTableColumns",
                )

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="Multi-select checkboxes reveal Bulk Delete FAB and delete selected objects after confirmation",
    )
    def test_f24_multiselect_checkboxes_and_bulk_delete_fab(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            for cm_name in ("bulk-cm-1", "bulk-cm-2"):
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": cm_name, "namespace": "default"}, "data": {"k": "v"}},
                    namespace="default",
                )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="bulk-ctx", filename="bulk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _wait_for_text(drv, "bulk-cm-1")
                _wait_for_text(drv, "bulk-cm-2")

                _toggle_row_checkbox(drv, "bulk-cm-1")
                _toggle_row_checkbox(drv, "bulk-cm-2")

                # Floating bottom-right Bulk Delete FAB appears with selected item count
                _click_text(drv, "Remove selected items (2)")
                _wait_for_text(drv, "bulk-cm-1")
                _wait_for_text(drv, "bulk-cm-2")
                _click_text(drv, "Remove")

                _wait_for_condition(
                    lambda: (
                        srv.get_resource("", "v1", "configmaps", "bulk-cm-1", "default"),
                        srv.get_resource("", "v1", "configmaps", "bulk-cm-2", "default"),
                    ),
                    lambda pair: pair == (None, None),
                    description="bulk-cm-1 and bulk-cm-2 deleted from MockK8sServer",
                )

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="Details Drawer shows KubeObjectMeta, Events, cross-resource links, and Copy Title",
    )
    def test_f24_details_drawer_open_meta_cross_links_events_and_copy_title(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="drw-ctx", filename="drw.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")

                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Pod: web-app-0")
                _wait_for_text(drv, "web-app-6f7c8d")
                _wait_for_text(drv, "Scheduled")

                # Copy Title flips feedback to "Copied!"
                drv.click(_label_sel("Copy Title"))
                _wait_for_text(drv, "Copied!")

                # Cross-resource link to Node worker-0 transitions Drawer
                _click_text(
                    drv,
                    "worker-0",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_text(drv, "Node: worker-0")

    @e2e_test(
        tier=1,
        features=["F24"],
        summary="Details Drawer resizes persistently within bounds and resets to 725px on double-click",
    )
    def test_f24_details_drawer_resize_and_double_click_reset_725px(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="drwsize-ctx", filename="drwsize.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))

                # Default Drawer width = 725px on 1280px window -> left resize anchor at x ~= 555px
                anchor_x = 1280 - 725
                self.assertTrue(drv.send(f"drag {anchor_x} 400 to {1280 - 520} 400 steps=10 duration=150").get("ok"))

                drw_resized = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("drawer"),
                    lambda d: isinstance(d, dict) and 480.0 <= float(d.get("width", 0)) <= 560.0,
                    description="drawer width persisted around 520px",
                )

                # Double-click resize anchor resets width to 725px
                new_anchor_x = 1280 - int(round(float(drw_resized["width"])))
                self.assertTrue(drv.send(f"click {new_anchor_x} 400 left count=2").get("ok"))
                drw_reset = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("drawer"),
                    lambda d: isinstance(d, dict) and abs(float(d.get("width", 0)) - 725.0) <= 2.0,
                    description="drawer width reset to 725px",
                )
                self.assertAlmostEqual(float(drw_reset["width"]), 725.0, delta=2.0)

                drv.click(_label_sel("Close Drawer"))
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)


# ---------------------------------------------------------------------------
# Feature F25 — Cluster Overview & Resource Metrics Charts UI (12 Types)
# ---------------------------------------------------------------------------


class TestF25OverviewMetricsTier1(unittest.TestCase):
    """Tier 1 feature tests for F25 (Cluster Overview & Prometheus Metrics Charts)."""

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="Cluster Overview Master/Worker and CPU/Memory switchers query Prometheus and persist selection",
    )
    def test_f25_cluster_overview_bar_chart_master_worker_and_cpu_mem_switchers(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ovw-ctx", filename="ovw.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Cluster"))
                _wait_for_k8s_request(srv, path_contains="/proxy/api/v1/query_range")

                _click_text(drv, "Master")
                _click_text(drv, "Memory")

                ovw = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("cluster_overview"),
                    lambda d: isinstance(d, dict)
                    and d.get("metricNodeRole") == "master"
                    and d.get("metricType") == "memory",
                    description="cluster_overview persisted master + memory",
                )
                self.assertEqual(ovw["metricNodeRole"], "master")
                self.assertEqual(ovw["metricType"], "memory")

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="Cluster Overview renders CPU, Memory, and Pods donut charts with legend metrics",
    )
    def test_f25_cluster_overview_three_donut_charts_cpu_memory_pods(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("ok")
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pie-ctx", filename="pie.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                reqs = _wait_for_k8s_request(
                    srv,
                    path_contains="/proxy/api/v1/query_range",
                    predicate=lambda r: r.status_code == 200,
                )
                self.assertGreaterEqual(len(reqs), 1)
                for lbl in ("CPU", "Memory", "Pods", "Usage", "Capacity"):
                    _wait_for_text(drv, lbl)
                self.assertEqual(
                    len(_find_visible_text(drv, "Specified limits are higher than node capacity!")),
                    0,
                )
                img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(img)

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="ClusterIssues aggregates Node warning conditions and Warning Events and opens Details Drawer on click",
    )
    def test_f25_cluster_issues_aggregates_node_warnings_and_events_with_drawer_click(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="iss-ctx", filename="iss.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Warnings:")
                _wait_for_text(drv, "memory pressure detected on worker-0")
                _wait_for_text(drv, "crashloop-pod")

                # Clicking crashloop-pod issue row opens its Details Drawer
                _click_text(drv, "crashloop-pod")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Pod: crashloop-pod")

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="All 12 ClusterMetricsResourceType views render metric tabs and send PromQL proxy queries",
    )
    def test_f25_all_12_metric_resource_types_queries_and_tabs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="m12-ctx", filename="m12.yaml")

            # (sidebar_group, sidebar_item, object_name, expected_metric_tabs)
            drawer_checks: tuple[tuple[str | None, str, str, tuple[str, ...]], ...] = (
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

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Cluster overview metrics
                _wait_for_k8s_request(srv, path_contains="/proxy/api/v1/query_range")

                # 2..12. All remaining 11 metric resource types (Pod drawer includes Container metrics)
                for group, item, obj_name, tabs in drawer_checks:
                    srv.clear_requests()
                    _navigate_section(drv, group, item)
                    if group in ("Workloads", "Storage", "Network"):
                        _select_all_namespaces(drv)
                    _click_text(drv, obj_name)
                    drv.wait_for(_label_sel("Close Drawer"))
                    _wait_for_k8s_request(srv, path_contains="/proxy/api/v1/query_range")
                    for tab_lbl in tabs:
                        _wait_for_text(drv, tab_lbl)
                    if item == "Pods":
                        # 12. Explicitly verify Container metrics (12th ClusterMetricsResourceType) on web-app-0
                        win_w, win_h = _get_window_size(drv)

                        def _find_container_entries_below_heading() -> list[dict[str, Any]]:
                            heading_hits = _find_visible_text(drv, "Containers", region_filter=_in_drawer)
                            if not heading_hits:
                                return []
                            containers_y = float((heading_hits[0].get("bounds") or {}).get("y", 0.0))
                            below_containers = (
                                lambda el: _in_drawer(el)
                                and float((el.get("bounds") or {}).get("y", 0.0)) > containers_y - 4.0
                            )
                            app_hits = [
                                el
                                for el in _find_visible_text(drv, "app", region_filter=below_containers)
                                if _norm_text(str(el.get("label") or "")).strip() == "app"
                                or all(
                                    excl
                                    not in (
                                        f"{_norm_text(str(el.get('label') or ''))} "
                                        f"{_norm_text(str(el.get('value') or ''))}"
                                    )
                                    for excl in ("web-app-0", "app-config", "app-secret", "/etc/app")
                                )
                            ]
                            return app_hits or _find_visible_text(drv, "sidecar", region_filter=below_containers)

                        for _ in range(3):
                            if _find_container_entries_below_heading():
                                break
                            scroll_res = drv.send(f"scroll {win_w * 0.72:.1f} {win_h * 0.52:.1f} 0 -360 pixel")
                            self.assertTrue(scroll_res.get("ok"), f"Pod Drawer scroll failed: {scroll_res!r}")
                            drv.wait_ms(200)
                        _wait_for_text(drv, "Containers", region_filter=_in_drawer)
                        _wait_for_condition(
                            _find_container_entries_below_heading,
                            lambda hits: len(hits) >= 1,
                            description="Container entry ('app' or 'sidecar') visible strictly below 'Containers' heading in Pod Drawer",
                        )

                        def _is_container_metric_query(req: Any) -> bool:
                            decoded = (
                                urllib.parse.unquote_plus(f"{req.query}&{req.body_text()}")
                                .replace('\\"', '"')
                                .lower()
                            )
                            return (
                                "by (container)" in decoded
                                or "by(container)" in decoded
                                or 'container="app"' in decoded
                                or 'container=~"app' in decoded
                                or 'container="sidecar"' in decoded
                            )

                        container_reqs = _wait_for_k8s_request(
                            srv,
                            path_contains="/proxy/api/v1/query_range",
                            predicate=_is_container_metric_query,
                            timeout=10.0,
                        )
                        self.assertGreaterEqual(
                            len(container_reqs),
                            1,
                            "Pod Drawer must emit distinct Container-scoped Prometheus query_range requests (by (container) / container='app')",
                        )
                        for c_tab in ("CPU", "Memory", "Filesystem"):
                            _wait_for_text(drv, c_tab, region_filter=_in_drawer)
                    drv.click(_label_sel("Close Drawer"))

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="Entity Settings hiddenMetrics suppresses selected Cluster, Pod, and Container metric charts while keeping Node metrics active",
    )
    def test_f25_hidden_metrics_entity_setting_hides_overview_and_drawer_charts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hid-ctx", filename="hid.yaml")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "hid-ctx",
                            "preferences": {"hiddenMetrics": ["Cluster", "Pod", "Container"]},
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
                # Overview hides Cluster Bar/Pie charts while keeping ClusterIssues visible
                _wait_for_text(drv, "Warnings:")
                self.assertEqual(drv.find(_label_sel("Master")).get("count", 0), 0)

                # Pod drawer hides Pod & Container metrics, while Node drawer still shows Node metrics
                _navigate_section(drv, "Workloads", "Pods")
                srv.clear_requests()
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                drv.wait_ms(400)
                self.assertEqual(
                    len(srv.get_requests(path_contains="/proxy/api/v1/query_range")),
                    0,
                    "Hidden Pod and Container metrics must not issue Prometheus queries",
                )
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, None, "Nodes")
                _click_text(drv, "worker-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_k8s_request(srv, path_contains="/proxy/api/v1/query_range")
                _wait_for_text(drv, "Disk")

    @e2e_test(
        tier=1,
        features=["F25"],
        summary="Prometheus flaky_500 retries within 5-attempt budget and renders Overview charts on recovery",
    )
    def test_f25_prometheus_flaky_500_retries_and_recovers_charts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("flaky_500", fail_count=2)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="flaky-ctx", filename="flaky.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_k8s_request(
                    srv,
                    path_contains="/proxy/api/v1/query_range",
                    predicate=lambda r: r.status_code == 200,
                    timeout=20.0,
                )
                prom_reqs = srv.get_requests(path_contains="/proxy/api/v1/query_range")
                self.assertTrue(any(r.status_code == 500 for r in prom_reqs))
                self.assertTrue(any(r.status_code == 200 for r in prom_reqs))
                _wait_for_text(drv, "CPU")
                _wait_for_text(drv, "Memory")


# ---------------------------------------------------------------------------
# Feature F26 — Nodes & Workloads Views (10 Views) + Operational Actions
# ---------------------------------------------------------------------------


class TestF26NodesWorkloadsTier1(unittest.TestCase):
    """Tier 1 feature tests for F26 (Nodes & Workloads Views + Actions)."""

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="Nodes view renders details and executes Cordon/Uncordon patches on worker-0",
    )
    def test_f26_nodes_view_details_and_cordon_uncordon(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="nodes-ctx", filename="nodes.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Nodes")
                _wait_for_k8s_request(srv, method="GET", path_contains="/api/v1/nodes")
                _wait_for_text(drv, "master-0")
                _wait_for_text(drv, "worker-0")

                _click_text(drv, "worker-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "10.0.0.11")
                _wait_for_text(drv, "containerd://1.7.13")

                _click_text(drv, "Cordon")
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "nodes", "worker-0"),
                    lambda n: bool((n or {}).get("spec", {}).get("unschedulable")),
                    description="worker-0 cordoned (spec.unschedulable=True)",
                )

                _click_text(drv, "Uncordon")
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "nodes", "worker-0"),
                    lambda n: not bool((n or {}).get("spec", {}).get("unschedulable")),
                    description="worker-0 uncordoned (spec.unschedulable=False)",
                )

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="Node Drain cordons/evicts worker-0 pods and Node Shell spawns privileged nsenter pod",
    )
    def test_f26_node_drain_and_node_shell_actions(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="drain-ctx", filename="drain.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_text(drv, "Drain")
                in_drain_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Drain", region_filter=in_drain_dlg)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "nodes", "worker-0"),
                    lambda n: bool((n or {}).get("spec", {}).get("unschedulable")),
                    description="worker-0 cordoned during Drain",
                )
                _wait_for_k8s_request(srv, method="POST", path_contains="/eviction")

                # Trigger Node Shell on master-0 -> POST /api/v1/namespaces/kube-system/pods
                _open_row_menu(drv, "master-0")
                _click_text(drv, "Shell")
                shell_reqs = _wait_for_k8s_request(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/kube-system/pods",
                )
                shell_pod = shell_reqs[-1].body_json()
                self.assertTrue(str(shell_pod["metadata"]["name"]).startswith("node-shell-"))
                self.assertTrue(shell_pod["spec"].get("hostPID"))

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="Workloads Overview renders 7 workload donuts + Events and Pods drawer shows multi-container specs",
    )
    def test_f26_workloads_overview_and_pods_multi_container_view(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="wl-ctx", filename="wl.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Overview")
                for section in ("Pods", "Deployments", "DaemonSets", "StatefulSets", "ReplicaSets", "Jobs", "CronJobs"):
                    _wait_for_text(drv, section)
                _wait_for_k8s_request(srv, method="GET", path_contains="/events")

                _navigate_section(drv, "Workloads", "Pods")
                _wait_for_text(drv, "web-app-0")
                _wait_for_text(drv, "crashloop-pod")

                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                for detail in ("init-cfg", "app", "sidecar", "10.244.0.12", "Burstable", "app-config", "data-pvc"):
                    _wait_for_text(drv, detail)

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="Pod actions open Logs tab, Shell (/exec), Attach (/attach), and Evict removes pod via /eviction",
    )
    def test_f26_pod_actions_logs_shell_attach_and_evict(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="podact-ctx", filename="podact.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                in_table = lambda el: (
                    float((el.get("bounds") or {}).get("y", 0.0)) < 450.0
                    and float((el.get("bounds") or {}).get("x", 0.0)) > 200.0
                )
                _navigate_section(drv, "Workloads", "Pods")

                # 1. Logs
                _open_row_menu(drv, "web-app-0", region_filter=in_table)
                _click_text(drv, "Logs")
                _wait_for_k8s_request(srv, method="GET", path_contains="/pods/web-app-0/log")
                drv.wait_for(_label_sel("Close Dock"), timeout=10.0)

                # 2. Shell (/pods/web-app-0/exec)
                _open_row_menu(drv, "web-app-0", region_filter=in_table)
                _click_text(drv, "Shell")
                exec_reqs = _wait_for_k8s_request(
                    srv,
                    path_contains="/pods/web-app-0/exec",
                    predicate=lambda r: r.status_code in (101, 200),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(exec_reqs), 1)
                self.assertGreaterEqual(drv.find(_label_sel("Close Dock")).get("count", 0), 1)

                # 3. Attach (/pods/web-app-0/attach)
                _open_row_menu(drv, "web-app-0", region_filter=in_table)
                _click_text(drv, "Attach")
                attach_reqs = _wait_for_k8s_request(
                    srv,
                    path_contains="/pods/web-app-0/attach",
                    predicate=lambda r: r.status_code in (101, 200),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(attach_reqs), 1)

                # 4. Evict (collapse Dock so crashloop-pod has full visibility)
                drv.click(_label_sel("Close Dock"))
                _open_row_menu(drv, "crashloop-pod")
                _click_text(drv, "Evict")
                in_evict_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Evict", region_filter=in_evict_dlg)
                _wait_for_k8s_request(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/pods/crashloop-pod/eviction",
                    predicate=lambda r: r.status_code in (200, 201),
                )
                self.assertIsNone(srv.get_resource("", "v1", "pods", "crashloop-pod", "default"))

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="Deployments, DaemonSets, StatefulSets, and ReplicaSets support Scale and Restart mutations",
    )
    def test_f26_deployments_daemonsets_statefulsets_replicasets_scale_restart(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="scale-ctx", filename="scale.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # Deployment web-app: Scale -> 4 & Restart
                _navigate_section(drv, "Workloads", "Deployments")
                _select_all_namespaces(drv)
                _open_row_menu(drv, "web-app")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "4")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "deployments", "web-app", "default"),
                    lambda d: (d or {}).get("spec", {}).get("replicas") == 4,
                    description="Deployment web-app scaled to 4",
                )
                _open_row_menu(drv, "web-app")
                _click_text(drv, "Restart")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Restart", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "deployments", "web-app", "default"),
                    lambda d: "kubectl.kubernetes.io/restartedAt"
                    in ((d or {}).get("spec", {}).get("template", {}).get("metadata", {}).get("annotations") or {}),
                    description="Deployment web-app restartedAt annotation patched",
                )

                # DaemonSet node-agent: Restart
                _navigate_section(drv, "Workloads", "Daemon Sets")
                _open_row_menu(drv, "node-agent")
                _click_text(drv, "Restart")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Restart", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "daemonsets", "node-agent", "kube-system"),
                    lambda d: "kubectl.kubernetes.io/restartedAt"
                    in ((d or {}).get("spec", {}).get("template", {}).get("metadata", {}).get("annotations") or {}),
                    description="DaemonSet node-agent restartedAt patched",
                )

                # StatefulSet db-store: Scale -> 3 & Restart
                _navigate_section(drv, "Workloads", "Stateful Sets")
                _open_row_menu(drv, "db-store")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "3")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "statefulsets", "db-store", "production"),
                    lambda d: (d or {}).get("spec", {}).get("replicas") == 3,
                    description="StatefulSet db-store scaled to 3",
                )
                _open_row_menu(drv, "db-store")
                _click_text(drv, "Restart")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Restart", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "statefulsets", "db-store", "production"),
                    lambda d: "kubectl.kubernetes.io/restartedAt"
                    in ((d or {}).get("spec", {}).get("template", {}).get("metadata", {}).get("annotations") or {}),
                    description="StatefulSet db-store restartedAt patched",
                )

                # ReplicaSet web-app-6f7c8d: Scale -> 3
                _navigate_section(drv, "Workloads", "Replica Sets")
                _open_row_menu(drv, "web-app-6f7c8d")
                _click_text(drv, "Scale")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "3")
                _click_text(drv, "Scale", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("apps", "v1", "replicasets", "web-app-6f7c8d", "default"),
                    lambda d: (d or {}).get("spec", {}).get("replicas") == 3,
                    description="ReplicaSet web-app-6f7c8d scaled to 3",
                )

    @e2e_test(
        tier=1,
        features=["F26"],
        summary="ReplicationControllers, Jobs, and CronJobs views support Trigger, Suspend, and Resume",
    )
    def test_f26_rc_jobs_and_cronjobs_trigger_suspend_resume(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cron-ctx", filename="cron.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Workloads", "Replication Controllers")
                _wait_for_text(drv, "legacy-rc")

                _navigate_section(drv, "Workloads", "Jobs")
                _wait_for_text(drv, "nightly-backup-289100")

                _navigate_section(drv, "Workloads", "Cron Jobs")
                _wait_for_text(drv, "nightly-backup")

                # Trigger manual job
                _open_row_menu(drv, "nightly-backup")
                _click_text(drv, "Trigger")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "manual-backup-e2e")
                _click_text(drv, "Trigger", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("batch", "v1", "jobs", "manual-backup-e2e", "default"),
                    lambda j: j is not None,
                    description="manual-backup-e2e Job created by CronJob Trigger",
                )

                # Suspend then Resume
                _open_row_menu(drv, "nightly-backup")
                _click_text(drv, "Suspend")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Suspend", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("batch", "v1", "cronjobs", "nightly-backup", "default"),
                    lambda cj: bool((cj or {}).get("spec", {}).get("suspend")),
                    description="CronJob suspended",
                )

                _open_row_menu(drv, "nightly-backup")
                _click_text(drv, "Resume")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Resume", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("batch", "v1", "cronjobs", "nightly-backup", "default"),
                    lambda cj: not bool((cj or {}).get("spec", {}).get("suspend")),
                    description="CronJob resumed",
                )


# ---------------------------------------------------------------------------
# Feature F27 — Config Views (All 12 Views incl. VPA)
# ---------------------------------------------------------------------------


class TestF27ConfigViewsTier1(unittest.TestCase):
    """Tier 1 feature tests for F27 (All 12 Config Views)."""

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="ConfigMaps view renders entries and inline edit persists updated data via API",
    )
    def test_f27_configmaps_view_and_inline_edit_save(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cm-ctx", filename="cm.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _wait_for_k8s_request(srv, method="GET", path_contains="/configmaps")
                _click_text(drv, "app-config")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "app.yaml")
                _wait_for_text(drv, "LOG_LEVEL")

                # Locate Drawer input holding LOG_LEVEL ("info") and update to "debug"
                _click_drawer_input(drv, value_contains="info")
                _replace_focused_input(drv, "debug")
                _click_text(drv, "Save", region_filter=_in_drawer)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "configmaps", "app-config", "default"),
                    lambda cm: (cm or {}).get("data", {}).get("LOG_LEVEL") == "debug",
                    description="ConfigMap app-config LOG_LEVEL updated to debug",
                )

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="Secrets view masks values, toggles per-key base64 reveal/hide, and saves encoded update",
    )
    def test_f27_secrets_view_base64_reveal_hide_and_inline_save(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sec-ctx", filename="sec.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Secrets")
                _click_text(drv, "app-secret")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "password", region_filter=_in_drawer)

                # Initially masked: decoded plaintext "s3cr3t-pass" must NOT be exposed yet
                self.assertEqual(len(_find_visible_text(drv, "s3cr3t-pass")), 0)

                # Reveal password key via visibility toggle on password row inside Drawer
                _open_row_menu(drv, "password", region_filter=_in_drawer)
                _wait_for_text(drv, "s3cr3t-pass", region_filter=_in_drawer)

                # Edit revealed plaintext -> "n3w-s3cr3t" and Save
                _click_drawer_input(drv, value_contains="s3cr3t-pass")
                _replace_focused_input(drv, "n3w-s3cr3t")
                _click_text(drv, "Save", region_filter=_in_drawer)

                expected_b64 = base64.b64encode(b"n3w-s3cr3t").decode("ascii")
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "app-secret", "default"),
                    lambda s: (s or {}).get("data", {}).get("password") == expected_b64,
                    description="Secret app-secret password saved as base64('n3w-s3cr3t')",
                )

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="ResourceQuotas and LimitRanges views show usage bars and support creating new ResourceQuota",
    )
    def test_f27_resource_quotas_and_limit_ranges_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="rq-ctx", filename="rq.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Resource Quotas")
                _click_text(drv, "default-quota")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "1500m")
                drv.click(_label_sel("Close Drawer"))

                # Create new ResourceQuota qa-quota via + FAB
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("qa-quota")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "resourcequotas", "qa-quota", "default"),
                    lambda rq: rq is not None,
                    description="ResourceQuota qa-quota created",
                )

                _navigate_section(drv, "Config", "Limit Ranges")
                _click_text(drv, "default-limits")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Container")

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="HPA, VPA, and PDB views fetch respective APIs and render targets and recommendations",
    )
    def test_f27_hpa_vpa_and_pdb_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hvp-ctx", filename="hvp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Horizontal Pod Autoscalers")
                _wait_for_k8s_request(srv, method="GET", path_contains="horizontalpodautoscalers")
                _click_text(drv, "web-app-hpa")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "75%")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Config", "Vertical Pod Autoscalers")
                _wait_for_k8s_request(srv, method="GET", path_contains="verticalpodautoscalers")
                _click_text(drv, "web-app-vpa")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Auto")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Config", "Pod Disruption Budgets")
                _wait_for_k8s_request(srv, method="GET", path_contains="poddisruptionbudgets")
                _click_text(drv, "web-app-pdb")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "web-app-pdb")

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="PriorityClasses, RuntimeClasses, and Leases views list resources and render Details Drawers",
    )
    def test_f27_priority_classes_runtime_classes_and_leases_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="prl-ctx", filename="prl.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Priority Classes")
                _wait_for_k8s_request(srv, method="GET", path_contains="priorityclasses")
                _wait_for_text(drv, "high-priority")
                _wait_for_text(drv, "1000000")

                _navigate_section(drv, "Config", "Runtime Classes")
                _wait_for_k8s_request(srv, method="GET", path_contains="runtimeclasses")
                _click_text(drv, "runc")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "runc")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Config", "Leases")
                _select_all_namespaces(drv)
                _wait_for_k8s_request(srv, method="GET", path_contains="leases")
                _click_text(drv, "kube-controller-manager")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "kube-controller-manager-master-0")

    @e2e_test(
        tier=1,
        features=["F27"],
        summary="Mutating and Validating Webhook Configs views query admissionregistration API and render webhooks",
    )
    def test_f27_mutating_and_validating_webhook_configs_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="wh-ctx", filename="wh.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Mutating Webhook Configs")
                _wait_for_k8s_request(srv, method="GET", path_contains="mutatingwebhookconfigurations")
                _click_text(drv, "sidecar-injector")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "sidecar-injector.example.io")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Config", "Validating Webhook Configs")
                _wait_for_k8s_request(srv, method="GET", path_contains="validatingwebhookconfigurations")
                _click_text(drv, "policy-validator")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "policy-validator.example.io")


# ---------------------------------------------------------------------------
# Feature F28 — Network & Port Forwarding Views (All 6 Views)
# ---------------------------------------------------------------------------


class TestF28NetworkPortForwardTier1(unittest.TestCase):
    """Tier 1 feature tests for F28 (Network & Port Forwarding Views)."""

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="Services view renders ClusterIP/ports and starts inline Port Forward with random port 0",
    )
    def test_f28_services_view_and_inline_port_forward(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="svc-ctx", filename="svc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Services")
                _wait_for_k8s_request(srv, method="GET", path_contains="/services")
                _click_text(drv, "web-svc")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "10.96.0.10")

                _click_text(drv, "Forward...", region_filter=_in_drawer)
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "0")
                _click_text(drv, "Start", region_filter=in_dlg)

                _wait_for_k8s_request(srv, path_contains="/portforward")
                pfs = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("port_forwards"),
                    lambda rows: isinstance(rows, list) and len(rows) >= 1,
                    description="Service port forward persisted in Tier 2 port_forwards",
                )
                self.assertGreaterEqual(len(pfs), 1)

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="Endpoints and NetworkPolicies views render details and follow Endpoint targetRef cross-links",
    )
    def test_f28_endpoints_and_network_policies_views(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="epnp-ctx", filename="epnp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Endpoints")
                _wait_for_k8s_request(srv, method="GET", path_contains="/endpoints")
                _click_text(drv, "web-svc")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "10.244.0.12")
                _click_text(
                    drv,
                    "web-app-0",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_text(drv, "Pod: web-app-0")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Network", "Network Policies")
                _wait_for_k8s_request(srv, method="GET", path_contains="/networkpolicies")
                _click_text(drv, "web-netpol")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "10.0.0.0/8")

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="Ingresses view lists routes/LB IPs and displays TLS and backend services in Drawer",
    )
    def test_f28_ingresses_view_routes_and_details(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ing-ctx", filename="ing.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Ingresses")
                _wait_for_k8s_request(srv, method="GET", path_contains="/ingresses")
                _wait_for_text(drv, "app.example.com")
                _wait_for_text(drv, "198.51.100.10")

                _click_text(drv, "web-ingress")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "app-tls")
                _wait_for_text(drv, "web-svc")

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="IngressClasses Set as default patches ingressclass.kubernetes.io/is-default-class annotation",
    )
    def test_f28_ingress_classes_set_as_default_annotation_patch(self) -> None:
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
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ic-ctx", filename="ic.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Network", "Ingress Classes")
                _wait_for_text(drv, "traefik")
                _open_row_menu(drv, "traefik")
                _click_text(drv, "Set as default")

                _wait_for_condition(
                    lambda: srv.get_resource("networking.k8s.io", "v1", "ingressclasses", "traefik"),
                    lambda ic: ((ic or {}).get("metadata", {}).get("annotations") or {}).get(
                        "ingressclass.kubernetes.io/is-default-class"
                    )
                    == "true",
                    description="traefik IngressClass marked as default via PATCH",
                )

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="Port Forwarding view supports full Stop, Edit (HTTPS), Start, and Remove lifecycle",
    )
    def test_f28_port_forwarding_view_stop_edit_start_remove(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pf-ctx", filename="pf.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # Start forward from Pod web-app-0 drawer
                _navigate_section(drv, "Workloads", "Pods")
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Forward...", region_filter=_in_drawer)
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "0")
                _click_text(drv, "Start", region_filter=in_dlg)
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Network", "Port Forwarding")
                _wait_for_text(drv, "web-app-0")
                _wait_for_text(drv, "Active")

                # Stop -> Disabled
                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Stop")
                _wait_for_text(drv, "Disabled")

                # Edit -> enable HTTPS -> Save/Modify
                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Edit")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Use HTTPS", region_filter=in_dlg)
                _click_text(drv, "Modify", region_filter=in_dlg)

                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("port_forwards"),
                    lambda rows: any(r.get("protocol") == "https" for r in (rows or [])),
                    description="port_forwards updated to https",
                )

                # Start -> Active, then Remove
                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Start")
                _wait_for_text(drv, "Active")

                _open_row_menu(drv, "web-app-0")
                _click_text(drv, "Remove")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("port_forwards"),
                    lambda rows: isinstance(rows, list) and len(rows) == 0,
                    description="port_forwards empty after Remove",
                )

    @e2e_test(
        tier=1,
        features=["F28"],
        summary="Persisted active port forward auto-restarts on cluster reconnect",
    )
    def test_f28_port_forward_persists_and_autorestarts_on_reload(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pfauto-ctx", filename="pfauto.yaml")
            env.seed_tier2_store(
                cid,
                {
                    "port_forwards": [
                        {
                            "kind": "pod",
                            "namespace": "default",
                            "name": "web-app-0",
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
                _wait_for_k8s_request(srv, path_contains="/pods/web-app-0/portforward")
                _navigate_section(drv, "Network", "Port Forwarding")
                _wait_for_text(drv, "web-app-0")
                _wait_for_text(drv, "Active")


# ---------------------------------------------------------------------------
# Feature F29 — Storage, Namespaces & Events Views (All 5 Views)
# ---------------------------------------------------------------------------


class TestF29StorageNamespacesEventsTier1(unittest.TestCase):
    """Tier 1 feature tests for F29 (Storage, Namespaces & Events Views)."""

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="PVC and PV views display bound claims and navigate cross-resource links",
    )
    def test_f29_pvc_and_pv_views_with_cross_resource_links(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="stor-ctx", filename="stor.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Storage", "Persistent Volume Claims")
                _wait_for_k8s_request(srv, method="GET", path_contains="/persistentvolumeclaims")
                _click_text(drv, "data-pvc")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "10Gi")
                _wait_for_text(drv, "web-app-0")
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Storage", "Persistent Volumes")
                _wait_for_k8s_request(srv, method="GET", path_contains="/persistentvolumes")
                _click_text(drv, "pv-data-0")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Retain")
                _click_text(
                    drv,
                    "data-pvc",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_text(drv, "PersistentVolumeClaim: data-pvc")

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="StorageClasses view displays Default badge and backed PersistentVolumes in Drawer",
    )
    def test_f29_storage_classes_default_badge_and_backed_pvs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sc-ctx", filename="sc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Storage", "Storage Classes")
                _wait_for_k8s_request(srv, method="GET", path_contains="/storageclasses")
                _wait_for_text(drv, "rancher.io/local-path")
                _wait_for_text(drv, "Yes")

                _click_text(drv, "standard")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "WaitForFirstConsumer")
                _wait_for_text(drv, "pv-data-0")

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="Namespaces view renders HNC Tree View and creates new namespace via AddNamespaceDialog",
    )
    def test_f29_namespaces_view_add_and_hnc_tree_view(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ns-ctx", filename="ns.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Namespaces")
                _wait_for_k8s_request(srv, method="GET", path_contains="/api/v1/namespaces")

                _click_text(drv, "team-parent")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "team-child")
                drv.click(_label_sel("Close Drawer"))

                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("qa-team")
                _click_text(drv, "Create", region_filter=in_dlg)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "namespaces", "qa-team"),
                    lambda ns: ns is not None,
                    description="Namespace qa-team created",
                )

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="Deleting an HNC subnamespace deletes SubnamespaceAnchor strictly before Namespace",
    )
    def test_f29_hnc_subnamespace_anchor_first_delete_order(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hnc-ctx", filename="hnc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Namespaces")
                srv.clear_requests()
                _open_row_menu(drv, "team-child")
                _click_text(drv, "Delete")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_dlg)

                _wait_for_condition(
                    lambda: (
                        srv.get_resource("hnc.x-k8s.io", "v1alpha2", "subnamespaceanchors", "team-child", "team-parent"),
                        srv.get_resource("", "v1", "namespaces", "team-child"),
                    ),
                    lambda pair: pair == (None, None),
                    description="HNC SubnamespaceAnchor and team-child namespace deleted",
                )

                deletes = srv.get_requests(method="DELETE")
                anchor_idx = next(
                    (i for i, r in enumerate(deletes) if "subnamespaceanchors" in r.path and "team-child" in r.path),
                    None,
                )
                ns_idx = next(
                    (i for i, r in enumerate(deletes) if r.path.endswith("/namespaces/team-child")),
                    None,
                )
                self.assertIsNotNone(anchor_idx, f"Expected DELETE subnamespaceanchors in {deletes!r}")
                self.assertIsNotNone(ns_idx, f"Expected DELETE /namespaces/team-child in {deletes!r}")
                assert anchor_idx is not None and ns_idx is not None
                self.assertLess(
                    anchor_idx,
                    ns_idx,
                    "HNC SubnamespaceAnchor MUST be deleted strictly BEFORE the Namespace",
                )

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="Deleting a regular non-HNC namespace deletes directly without calling subnamespaceanchors",
    )
    def test_f29_regular_namespace_delete_without_hnc_anchor_call(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="regns-ctx", filename="regns.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Namespaces")
                srv.clear_requests()
                _open_row_menu(drv, "production")
                _click_text(drv, "Delete")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_dlg)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "namespaces", "production"),
                    lambda ns: ns is None,
                    description="production namespace deleted",
                )
                self.assertEqual(
                    len(srv.get_requests(method="DELETE", path_contains="subnamespaceanchors")),
                    0,
                    "Non-HNC namespace delete must NOT issue subnamespaceanchors DELETE",
                )

    @e2e_test(
        tier=1,
        features=["F29"],
        summary="Events view searches BackOff warning and navigates to involved object Details Drawer",
    )
    def test_f29_events_view_search_sort_and_involved_object_link(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ev-ctx", filename="ev.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, None, "Events")
                _wait_for_k8s_request(srv, method="GET", path_contains="/events")
                _wait_for_text(drv, "Scheduled")
                _wait_for_text(drv, "BackOff")

                drv.key("ctrl-f")
                drv.type_text("BackOff")
                drv.wait_ms(350)
                _wait_for_text(drv, "crashloop-pod")

                _click_text(drv, "crashloop-pod")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Pod: crashloop-pod")


# ---------------------------------------------------------------------------
# Feature F30 — Helm Charts & Releases Views + Drawers
# ---------------------------------------------------------------------------


class TestF30HelmChartsReleasesTier1(unittest.TestCase):
    """Tier 1 feature tests for F30 (Helm Charts & Releases Views + Drawers)."""

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="Helm Charts view fetches configured MockHelmRepoServer index and filters by keyword search",
    )
    def test_f30_helm_charts_list_and_keyword_search(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            _write_helm_repo_config(env, "local", helm_srv)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hc-ctx", filename="hc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Charts")
                _wait_for_text(drv, "sample-app")
                _wait_for_text(drv, "1.1.0")
                _wait_for_text(drv, "2.1.0")
                _wait_for_text(drv, "local")

                drv.key("ctrl-f")
                drv.type_text("sample-app")
                drv.wait_ms(350)
                _wait_for_text(drv, "sample-app")

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="HelmChartDetails drawer displays Markdown README, maintainers, and switches chart versions",
    )
    def test_f30_helm_chart_details_drawer_readme_and_version_picker(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            _write_helm_repo_config(env, "local", helm_srv)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hcd-ctx", filename="hcd.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Charts")
                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Kube Horizon QA")
                _wait_for_text(drv, "replicaCount")

                # Switch Version dropdown from 1.1.0 to 1.0.0
                _click_text(
                    drv,
                    "1.1.0",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _click_text(drv, "1.0.0")
                _wait_for_text(drv, "v1.0.0")

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="HelmChartDetails Install button closes Drawer and opens Install Chart Dock tab",
    )
    def test_f30_helm_chart_install_button_opens_install_tab(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            _write_helm_repo_config(env, "local", helm_srv)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hci-ctx", filename="hci.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Charts")
                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Install", region_filter=_in_drawer)

                # Drawer closes and Install Chart Dock tab opens preloaded with values.yaml
                _wait_for_condition(
                    lambda: drv.find(_label_sel("Close Drawer")).get("count", 0),
                    lambda cnt: cnt == 0,
                    description="HelmChartDetails Drawer closed after Install click",
                )
                _wait_for_text(drv, "Install Chart", region_filter=_in_dock)
                _wait_for_text(drv, "replicaCount", region_filter=_in_dock)

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="Helm Releases list and ReleaseDetailsDrawer display Notes, Values, and clickable K8s Resources",
    )
    def test_f30_helm_releases_list_and_drawer_notes_and_resources(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(srv, release_name="demo-rel", namespace="default", chart_version="1.0.0", revision=1)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hrel-ctx", filename="hrel.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                _wait_for_text(drv, "demo-rel")
                _wait_for_text(drv, "deployed")

                _click_text(drv, "demo-rel")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Thank you for installing sample-app 1.0.0")
                _wait_for_text(drv, "demo-rel-config")
                _wait_for_text(drv, "demo-rel-sample-app")

                # Click managed ConfigMap link inside ReleaseDetailsDrawer -> opens ConfigMap Drawer
                _click_text(
                    drv,
                    "demo-rel-config",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_text(drv, "ConfigMap: demo-rel-config")

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="ReleaseDetailsDrawer inline Values editor upgrades release revision and updates workload",
    )
    def test_f30_helm_release_values_inline_edit_and_save(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(
                srv, release_name="edit-rel", namespace="default", chart_version="1.0.0", revision=1, replica_count=1
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hval-ctx", filename="hval.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                _click_text(drv, "edit-rel")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "User-supplied values only", region_filter=_in_drawer)

                _click_drawer_input(drv, 0, multiline=True)
                _replace_focused_input(drv, "replicaCount: 2\n")
                _click_text(drv, "Save", region_filter=_in_drawer)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.edit-rel.v2", "default"),
                    lambda s: s is not None,
                    description="Helm release edit-rel upgraded to revision 2 Secret",
                    timeout=15.0,
                )
                dep = srv.get_resource("apps", "v1", "deployments", "edit-rel-sample-app", "default")
                self.assertIsNotNone(dep)
                assert dep is not None
                self.assertEqual(dep["spec"]["replicas"], 2)

    @e2e_test(
        tier=1,
        features=["F30"],
        summary="Helm Release Rollback dialog creates revision 3 and Uninstall deletes release Secrets",
    )
    def test_f30_helm_release_rollback_and_uninstall(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(
                srv, release_name="rb-rel", namespace="default", chart_version="1.0.0", revision=1, replica_count=1, status="superseded", seed_workloads=False
            )
            _seed_helm_release_secret(
                srv, release_name="rb-rel", namespace="default", chart_version="1.0.0", revision=2, replica_count=3, status="deployed", seed_workloads=True
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hrb-ctx", filename="hrb.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Helm", "Releases")
                _wait_for_text(drv, "rb-rel")

                # Rollback from rev 2 to rev 1 -> creates rev 3 Secret
                _open_row_menu(drv, "rb-rel")
                _click_text(drv, "Rollback")
                in_rb_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Rollback", region_filter=in_rb_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.rb-rel.v3", "default"),
                    lambda s: s is not None,
                    description="Helm rollback created revision 3 Secret",
                    timeout=15.0,
                )

                # Uninstall removes release Secrets
                _open_row_menu(drv, "rb-rel")
                _click_text(drv, "Delete")
                in_del_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_del_dlg)
                _wait_for_condition(
                    lambda: [
                        s
                        for s in srv.list_resources("", "v1", "secrets", "default")
                        if str(s["metadata"]["name"]).startswith("sh.helm.release.v1.rb-rel.")
                    ],
                    lambda secrets: len(secrets) == 0,
                    description="All rb-rel Helm release Secrets removed on Uninstall",
                    timeout=15.0,
                )


# ---------------------------------------------------------------------------
# Feature F31 — Access Control (6 Views) & Custom Resources (CRDs + CRs)
# ---------------------------------------------------------------------------


class TestF31AccessControlCrdTier1(unittest.TestCase):
    """Tier 1 feature tests for F31 (Access Control & Custom Resources)."""

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="Service Accounts view creates new SA and generates kubeconfig via KubeConfigDialog",
    )
    def test_f31_service_accounts_create_and_kubeconfig_generation(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sa-ctx", filename="sa.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Access Control", "Service Accounts")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("ci-bot")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "serviceaccounts", "ci-bot", "default"),
                    lambda sa: sa is not None,
                    description="ServiceAccount ci-bot created",
                )

                _open_row_menu(drv, "default")
                _click_text(drv, "Kubeconfig")
                _wait_for_text(drv, srv.url)
                _wait_for_text(drv, "Copy")
                _wait_for_text(drv, "Download")

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="ClusterRoles and Roles views inspect rules and create new RBAC roles",
    )
    def test_f31_cluster_roles_and_roles_views_and_creation(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="roles-ctx", filename="roles.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Access Control", "Cluster Roles")
                _click_text(drv, "cluster-reader")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "pods")
                drv.click(_label_sel("Close Drawer"))

                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("cr-audit")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "clusterroles", "cr-audit"),
                    lambda r: r is not None,
                    description="ClusterRole cr-audit created",
                )

                _navigate_section(drv, "Access Control", "Roles")
                _wait_for_text(drv, "ns-editor")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("role-view")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "roles", "role-view", "default"),
                    lambda r: r is not None,
                    description="Role role-view created",
                )

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="ClusterRoleBindings and RoleBindings views display subjects, add subject, and create binding",
    )
    def test_f31_cluster_role_bindings_and_role_bindings_subjects(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="bind-ctx", filename="bind.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Access Control", "Cluster Role Bindings")
                _click_text(drv, "cluster-reader-binding")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "alice@example.com")

                # Add subject bob@example.com via inline Edit dialog
                _click_text(drv, "Edit", region_filter=_in_drawer)
                edit_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input_near_label(drv, edit_dlg, "Users", fallback_idx=1)
                drv.type_text("bob@example.com")
                drv.key("enter")
                _click_text(drv, "Update", region_filter=edit_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "clusterrolebindings", "cluster-reader-binding"),
                    lambda b: any(s.get("name") == "bob@example.com" for s in ((b or {}).get("subjects") or [])),
                    description="bob@example.com added to cluster-reader-binding",
                )
                drv.click(_label_sel("Close Drawer"))

                _navigate_section(drv, "Access Control", "Role Bindings")
                _wait_for_text(drv, "ns-editor-binding")
                _click_text(drv, "Add")
                rb_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("rb-extra")
                _select_dialog_dropdown_option(
                    drv,
                    rb_dlg,
                    trigger_hints=("Select role", "Role", "Role Reference", "Select a role"),
                    option_text="ns-editor",
                    combo_idx=1,
                )
                _select_dialog_dropdown_option(
                    drv,
                    rb_dlg,
                    trigger_hints=("Service Accounts", "Select service accounts", "Service Account"),
                    option_text="default",
                    combo_idx=2,
                )
                _click_text(drv, "Create", region_filter=rb_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "rolebindings", "rb-extra", "default"),
                    lambda b: b is not None,
                    description="RoleBinding rb-extra created",
                )

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="Pod Security Policies view queries policy/v1beta1 and renders restricted PSP details",
    )
    def test_f31_pod_security_policies_view_and_details(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="psp-ctx", filename="psp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Access Control", "Pod Security Policies")
                _wait_for_k8s_request(srv, method="GET", path_contains="podsecuritypolicies")
                _click_text(drv, "restricted")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "MustRunAsNonRoot")

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="CRD Definitions view displays stored versions, printer columns, and navigates to dynamic CR list",
    )
    def test_f31_crd_definitions_view_and_details_link(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="crd-ctx", filename="crd.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Custom Resources", "Definitions")
                _wait_for_k8s_request(srv, method="GET", path_contains="customresourcedefinitions")
                _click_text(drv, "widgets.example.kube-horizon.io")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "Replicas")
                _wait_for_text(drv, "Phase")
                _wait_for_text(drv, "Endpoint")

                # Click Resource link to jump directly to dynamic Widget CR table
                _click_text(
                    drv,
                    "Widget",
                    region_filter=lambda el: float((el.get("bounds") or {}).get("x", 0.0)) > 500.0,
                )
                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/example.kube-horizon.io/v1/widgets")
                _wait_for_text(drv, "alpha-widget")

    @e2e_test(
        tier=1,
        features=["F31"],
        summary="Dynamic CR sidebar group renders priority 0 JSONPath table columns and priority 1 Drawer columns",
    )
    def test_f31_dynamic_cr_sidebar_jsonpath_priority_0_and_1_columns(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cr-ctx", filename="cr.yaml")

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
                _select_all_namespaces(drv)

                _wait_for_k8s_request(srv, method="GET", path_contains="/apis/example.kube-horizon.io/v1/widgets")
                # Table shows priority=0 JSONPath columns (Replicas, Phase) for both widgets
                _wait_for_text(drv, "alpha-widget")
                _wait_for_text(drv, "Ready")
                _wait_for_text(drv, "beta-widget")
                _wait_for_text(drv, "Syncing")

                # Opening alpha-widget Drawer ALSO renders priority=1 Endpoint column
                _click_text(drv, "alpha-widget")
                drv.wait_for(_label_sel("Close Drawer"))
                _wait_for_text(drv, "https://alpha.widgets.local")


# ---------------------------------------------------------------------------
# Feature F32 — Modal Dialogs Suite (All 20 Built-In Dialogs)
# ---------------------------------------------------------------------------


class TestF32ModalDialogsTier1(unittest.TestCase):
    """Tier 1 feature tests for F32 (All 20 Built-In Modal Dialogs)."""

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="ConfirmDialog deletes K8s object and DeleteClusterDialog rewrites multi-context kubeconfig",
    )
    def test_f32_confirm_and_delete_cluster_dialogs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "dlg_multi.yaml",
                contexts=[
                    {"name": "ctx-a", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "ctx-b", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="ctx-a",
            )
            cid_a = cluster_id_for(kc, "ctx-a")
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-1",
                    "hotbars": [
                        {
                            "id": "hb-1",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": cid_a, "name": "ctx-a", "source": "local"}},
                                *([None] * 11),
                            ],
                        }
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid_a}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. ConfirmDialog: delete legacy-rc
                _navigate_section(drv, "Workloads", "Replication Controllers")
                _open_row_menu(drv, "legacy-rc")
                _click_text(drv, "Delete")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Remove", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "replicationcontrollers", "legacy-rc", "default"),
                    lambda r: r is None,
                    description="legacy-rc deleted via ConfirmDialog",
                )

                # 2. DeleteClusterDialog: delete active ctx-a selecting ctx-b replacement
                drv.key("ctrl-shift-c")
                drv.click(_label_sel("Clusters"))
                _open_row_menu(drv, "ctx-a")
                _click_text(drv, "Remove")
                del_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Select new context...", region_filter=del_dlg)
                _click_text(drv, "ctx-b")
                _click_text(drv, "Delete Context", region_filter=del_dlg)

                _wait_for_condition(
                    lambda: kc.read_text(encoding="utf-8"),
                    lambda txt: "current-context: ctx-b" in txt and "ctx-a" not in txt,
                    description="ctx-a removed and current-context set to ctx-b",
                )
                _wait_for_condition(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: not any(
                        isinstance(it, dict) and (it.get("entity") or {}).get("uid") == cid_a
                        for it in ((d or {}).get("hotbars") or [{}])[0].get("items", [])
                    ),
                    description="ctx-a evicted from lens-hotbar-store.json",
                )

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="DeploymentScaleDialog, StatefulSetScaleDialog, and ReplicaSetScaleDialog submit /scale updates",
    )
    def test_f32_three_scale_dialogs_deployment_statefulset_replicaset(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sc3-ctx", filename="sc3.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                for view, name, target_ns, plural, target_replicas in (
                    ("Deployments", "web-app", "default", "deployments", 4),
                    ("Stateful Sets", "db-store", "production", "statefulsets", 3),
                    ("Replica Sets", "web-app-6f7c8d", "default", "replicasets", 3),
                ):
                    _navigate_section(drv, "Workloads", view)
                    _select_all_namespaces(drv)
                    _open_row_menu(drv, name)
                    _click_text(drv, "Scale")
                    in_dlg = _wait_for_dialog_filter(drv)
                    _click_dialog_input(drv, 0)
                    _replace_focused_input(drv, str(target_replicas))
                    _click_text(drv, "Scale", region_filter=in_dlg)
                    _wait_for_condition(
                        lambda p=plural, n=name, ns=target_ns: srv.get_resource("apps", "v1", p, n, ns),
                        lambda obj, r=target_replicas: (obj or {}).get("spec", {}).get("replicas") == r,
                        description=f"{plural}/{name} scaled to {target_replicas}",
                    )

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="CronJobTriggerDialog, PortForwardDialog, and DrainNodeConfirmDialog execute end-to-end",
    )
    def test_f32_cronjob_trigger_port_forward_and_drain_node_dialogs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="ops3-ctx", filename="ops3.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. CronJobTriggerDialog
                _navigate_section(drv, "Workloads", "Cron Jobs")
                _open_row_menu(drv, "nightly-backup")
                _click_text(drv, "Trigger")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "job-from-dialog")
                _click_text(drv, "Trigger", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("batch", "v1", "jobs", "job-from-dialog", "default"),
                    lambda j: j is not None,
                    description="job-from-dialog created",
                )

                # 2. PortForwardDialog (HTTPS + random port 0)
                _navigate_section(drv, "Network", "Services")
                _click_text(drv, "web-svc")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Forward...", region_filter=_in_drawer)
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                _replace_focused_input(drv, "0")
                _click_text(drv, "Use HTTPS", region_filter=in_dlg)
                _click_text(drv, "Start", region_filter=in_dlg)
                _wait_for_k8s_request(srv, path_contains="/portforward")
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("port_forwards"),
                    lambda rows: any(r.get("protocol") == "https" for r in (rows or [])),
                    description="HTTPS port forward persisted",
                )
                drv.click(_label_sel("Close Drawer"))

                # 3. DrainNodeConfirmDialog
                _navigate_section(drv, None, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_text(drv, "Drain")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Drain", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "nodes", "worker-0"),
                    lambda n: bool((n or {}).get("spec", {}).get("unschedulable")),
                    description="worker-0 cordoned via DrainNodeConfirmDialog",
                )
                _wait_for_k8s_request(srv, method="POST", path_contains="/eviction")

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="AddNamespaceDialog, AddResourceQuotaDialog, and AddSecretDialog create K8s objects via POST",
    )
    def test_f32_add_namespace_quota_and_secret_dialogs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="add3-ctx", filename="add3.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. AddNamespaceDialog
                _navigate_section(drv, None, "Namespaces")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-ns")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "namespaces", "dlg-ns"),
                    lambda o: o is not None,
                    description="Namespace dlg-ns created",
                )

                # 2. AddResourceQuotaDialog
                _navigate_section(drv, "Config", "Resource Quotas")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-quota")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "resourcequotas", "dlg-quota", "default"),
                    lambda o: o is not None,
                    description="ResourceQuota dlg-quota created",
                )

                # 3. AddSecretDialog (Opaque key apiKey=topsecret -> base64 encoded)
                _navigate_section(drv, "Config", "Secrets")
                _click_text(drv, "Add")
                sec_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-secret")
                _click_text(drv, "Add field", region_filter=sec_dlg)
                _wait_for_inputs(
                    drv,
                    min_count=3,
                    finder=lambda: _find_dialog_inputs(drv),
                    description="AddSecretDialog Name + key + value inputs",
                )
                _click_dialog_input(drv, -2)
                drv.type_text("apiKey")
                _click_dialog_input(drv, -1)
                drv.type_text("topsecret")
                _click_text(drv, "Create", region_filter=sec_dlg)

                expected_b64 = base64.b64encode(b"topsecret").decode("ascii")
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "dlg-secret", "default"),
                    lambda s: (s or {}).get("data", {}).get("apiKey") == expected_b64,
                    description="Secret dlg-secret created with base64 apiKey",
                )

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="All 5 RBAC dialogs create ServiceAccount, Role, ClusterRole, RoleBinding, and ClusterRoleBinding",
    )
    def test_f32_all_five_rbac_dialogs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="rbac5-ctx", filename="rbac5.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. CreateServiceAccountDialog
                _navigate_section(drv, "Access Control", "Service Accounts")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-sa")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "serviceaccounts", "dlg-sa", "default"),
                    lambda o: o is not None,
                    description="ServiceAccount dlg-sa created",
                )

                # 2. AddRoleDialog
                _navigate_section(drv, "Access Control", "Roles")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-role")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "roles", "dlg-role", "default"),
                    lambda o: o is not None,
                    description="Role dlg-role created",
                )

                # 3. AddClusterRoleDialog
                _navigate_section(drv, "Access Control", "Cluster Roles")
                _click_text(drv, "Add")
                in_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-cr")
                _click_text(drv, "Create", region_filter=in_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "clusterroles", "dlg-cr"),
                    lambda o: o is not None,
                    description="ClusterRole dlg-cr created",
                )

                # 4. RoleBindingDialog
                _navigate_section(drv, "Access Control", "Role Bindings")
                _click_text(drv, "Add")
                rb_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-rb")
                _select_dialog_dropdown_option(
                    drv,
                    rb_dlg,
                    trigger_hints=("Select role", "Role", "Role Reference", "Select a role"),
                    option_text="dlg-role",
                    combo_idx=1,
                )
                _select_dialog_dropdown_option(
                    drv,
                    rb_dlg,
                    trigger_hints=("Service Accounts", "Select service accounts", "Service Account"),
                    option_text="dlg-sa",
                    combo_idx=2,
                )
                _click_text(drv, "Create", region_filter=rb_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "rolebindings", "dlg-rb", "default"),
                    lambda o: o is not None,
                    description="RoleBinding dlg-rb created",
                )

                # 5. ClusterRoleBindingDialog
                _navigate_section(drv, "Access Control", "Cluster Role Bindings")
                _click_text(drv, "Add")
                crb_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("dlg-crb")
                _select_dialog_dropdown_option(
                    drv,
                    crb_dlg,
                    trigger_hints=("Select role", "ClusterRole", "Role", "Role Reference", "Select cluster role"),
                    option_text="dlg-cr",
                    combo_idx=0,
                )
                _click_dialog_input_near_label(drv, crb_dlg, "Users", fallback_idx=1)
                drv.type_text("eve")
                drv.key("enter")
                _click_text(drv, "Create", region_filter=crb_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("rbac.authorization.k8s.io", "v1", "clusterrolebindings", "dlg-crb"),
                    lambda o: o is not None,
                    description="ClusterRoleBinding dlg-crb created",
                )

    @e2e_test(
        tier=1,
        features=["F32"],
        summary="KubeConfigDialog, AddCustomHelmRepoDialog, LogsDialog (Show Notes), and HelmReleaseRollbackDialog work end-to-end",
    )
    def test_f32_kubeconfig_logs_helm_rollback_and_custom_repo_dialogs(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            _seed_helm_release_secret(
                srv, release_name="dlg-rel", namespace="default", chart_version="1.0.0", revision=1, replica_count=1, status="superseded", seed_workloads=False
            )
            _seed_helm_release_secret(
                srv, release_name="dlg-rel", namespace="default", chart_version="1.1.0", revision=2, replica_count=2, status="deployed", seed_workloads=True
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dlg4-ctx", filename="dlg4.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. KubeConfigDialog on default ServiceAccount
                _navigate_section(drv, "Access Control", "Service Accounts")
                _open_row_menu(drv, "default")
                _click_text(drv, "Kubeconfig")
                _wait_for_text(drv, srv.url)
                _wait_for_text(drv, "Copy")
                drv.key("escape")

                # 2. AddCustomHelmRepoDialog via Preferences -> Kubernetes -> Helm Charts
                drv.key("ctrl-,")
                _click_text(drv, "Kubernetes")
                _click_text(drv, "Add Custom Helm Repo")
                repo_dlg = _wait_for_dialog_filter(drv)
                _click_dialog_input(drv, 0)
                drv.type_text("local-dlg")
                _click_dialog_input(drv, 1)
                drv.type_text(helm_srv.url)
                _click_text(drv, "Add", region_filter=repo_dlg)
                _wait_for_condition(
                    lambda: [r for r in helm_srv.recorded_requests if r.path == "/index.yaml"],
                    lambda reqs: len(reqs) >= 1,
                    description="MockHelmRepoServer received GET /index.yaml from AddCustomHelmRepoDialog",
                    timeout=15.0,
                )
                drv.key("escape")

                # 3. LogsDialog via Helm Install Chart -> Show Notes
                _navigate_section(drv, "Helm", "Charts")
                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "Install", region_filter=_in_drawer)
                _wait_for_condition(
                    lambda: drv.find(_label_sel("Close Drawer")).get("count", 0),
                    lambda cnt: cnt == 0,
                    description="HelmChartDetails Drawer closed after clicking Drawer Install",
                )
                _wait_for_text(drv, "Install Chart", region_filter=_in_dock)
                _click_text(drv, "Install", region_filter=_in_dock)
                _wait_for_text(drv, "Installation complete!", timeout=20.0)
                _click_text(drv, "Show Notes", region_filter=_in_dock)
                _wait_for_text(drv, "Thank you for installing sample-app")
                drv.key("escape")

                # 4. HelmReleaseRollbackDialog on dlg-rel (rev 2 -> rev 1)
                _navigate_section(drv, "Helm", "Releases")
                _open_row_menu(drv, "dlg-rel")
                _click_text(drv, "Rollback")
                rb_dlg = _wait_for_dialog_filter(drv)
                _click_text(drv, "Rollback", region_filter=rb_dlg)
                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.dlg-rel.v3", "default"),
                    lambda s: s is not None,
                    description="HelmReleaseRollbackDialog created revision 3 Secret",
                    timeout=15.0,
                )


if __name__ == "__main__":
    unittest.main()
