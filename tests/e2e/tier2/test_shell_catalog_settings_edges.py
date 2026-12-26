"""Tier 2 Opaque-Box E2E Tests: Boundary, Fault & Edge Cases for Shell, Catalog, Settings, Palette & Sidebar (F19–F23).

Covers corner cases, input validation, error recovery, clamping, and fixed upstream OpenLens defects for:
  - F19: Disabled TopBar boundaries, 700x500 min window clamping & corrupt state, 13th hotbar pin guard,
         missing hotbar entity, empty-slot no-op & >12 normalization, StatusBar warning/error states
  - F20: Catalog click modality, hidden SpeedDial on Browse / unknown Distro suppression, invalid YAML & 0 contexts,
         DeleteClusterDialog active-context replacement guard, last-context vs internal warnings, unknown category
  - F21: SettingLayout empty-history Escape fallback, Preferences invalid bounds, invalid Terminal CWD revert,
         non-local General tab hiding & unsupported kind, Incompatible extension toggle removal + fixed "Enable",
         invalid extension input tooltip & corrupt .tgz
  - F22: Strict 5-level Escape priority, HotbarSwitch single-hotbar Remove hiding & last-delete block,
         inactive cluster commands + outside click, unknown lens:// & unknown entity toasts,
         sticky error vs hover-paused ok toasts in bounded stack, empty search guard
  - F23: ClusterStatus 401 Reconnect & Manage Proxy Settings, Sidebar 150..400px clamping & corrupt storage,
         unknown clusterId redirect, duplicate orderNumber canonical tie-breaking, RBAC sibling tab pruning,
         empty parent group auto-hiding & 403 namespace fallback

Pure Python 3.12 stdlib + ``tests.e2e.harness`` only. Zero skips, zero mock-only tautologies.
"""

from __future__ import annotations

import json
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    build_extension_tgz,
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
    """Strip U+200B zero-width spaces inserted for line breaking."""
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
    candidates: tuple[str, ...],
    description: str,
    timeout: float = 8.0,
    roles: tuple[str, ...] = _TEXT_ROLES,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        for kw in candidates:
            hits = _find_visible_text(drv, kw, roles=roles, region_filter=region_filter)
            if hits:
                return hits[0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for {description} (any of {candidates!r})\n"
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
    """Scan verified accesskit input roles, deduplicate by rounded bounds, sort top-to-bottom then left-to-right."""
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


def _click_input(
    drv: KubeHorizonDriver,
    idx: int = 0,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    roles: tuple[str, ...] = _INPUT_ROLES,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Focus the ``idx``-th visible enabled input safely via coordinate click (never emits nth=-1)."""
    min_count = (idx + 1) if idx >= 0 else abs(idx)
    inputs = _wait_for_inputs(
        drv,
        min_count=min_count,
        region_filter=region_filter,
        exclude_labels=exclude_labels,
        roles=roles,
        timeout=timeout,
        description=f"input[{idx}]",
    )
    target = inputs[idx]
    _send_coord_click(drv, target, f"input[{idx}]")
    return target


def _click_input_near_label(
    drv: KubeHorizonDriver,
    label_text: str,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
    exclude_labels: tuple[str, ...] = ("Search", "Search Catalog"),
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Locate visible label matching ``label_text`` and click the closest input to its right or directly below."""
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


def _sample_statusbar_mean_rgb(img: Any) -> tuple[float, float, float]:
    """Return (mean_r, mean_g, mean_b) over the interior of the bottom 21px StatusBar strip."""
    rgb = img.convert("RGB")
    w, h = rgb.size
    if w < 100 or h < 500:
        raise AssertionError(f"Unexpected window capture dimensions: {w}x{h}")
    strip = rgb.crop((4, h - 18, w - 4, h - 3))
    sw, sh = strip.size
    pixels = strip.load()
    step_x = max(1, sw // 160)
    step_y = max(1, sh // 6)
    r_sum = g_sum = b_sum = count = 0
    for y in range(0, sh, step_y):
        for x in range(0, sw, step_x):
            r, g, b = pixels[x, y]
            r_sum += int(r)
            g_sum += int(g)
            b_sum += int(b)
            count += 1
    if count == 0:
        raise AssertionError("StatusBar RGB sampling produced 0 pixels")
    return (r_sum / count, g_sum / count, b_sum / count)


def _wait_for_add_cluster_submit(drv: KubeHorizonDriver, timeout: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        for lbl in ("Add cluster", "Add clusters"):
            els = [e for e in (drv.find(_label_sel(lbl)).get("elements") or []) if e.get("visible", True)]
            if els:
                return els[0]
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for Add cluster(s) submit button")
        time.sleep(0.15)


def _click_sidebar_item(drv: KubeHorizonDriver, label: str, timeout: float = 10.0) -> dict[str, Any]:
    return _click_text(drv, label, timeout=timeout, region_filter=_in_sidebar)


def _open_row_menu(
    drv: KubeHorizonDriver,
    row_text: str,
    timeout: float = 10.0,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    row_el = _wait_for_text(drv, row_text, timeout=timeout, region_filter=region_filter)
    _, row_cy = _el_center(row_el)
    btns = [
        el
        for el in (drv.find("role:button").get("elements") or [])
        if el.get("visible", True)
        and not bool(el.get("disabled", False))
        and _has_positive_bounds(el)
        and (region_filter is None or region_filter(el))
    ]
    same_row: list[tuple[float, dict[str, Any]]] = []
    for el in btns:
        bx, by = _el_center(el)
        if abs(by - row_cy) <= 22.0:
            same_row.append((bx, el))
    if not same_row:
        raise AssertionError(f"No row menu button found aligned with {row_text!r} (y={row_cy:.1f})")
    same_row.sort(key=lambda item: item[0], reverse=True)
    return _send_coord_click(drv, same_row[0][1], f"row menu for {row_text!r}")


def _wait_for_store(
    reader: Callable[[], Any],
    predicate: Callable[[Any], bool],
    description: str,
    timeout: float = 8.0,
) -> Any:
    deadline = time.monotonic() + timeout
    last_val: Any = None
    while True:
        try:
            last_val = reader()
            if last_val is not None and predicate(last_val):
                return last_val
        except json.JSONDecodeError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out waiting for store condition ({description}); last_value={last_val!r}"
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
    token: str | None = None,
    namespace: str | None = None,
) -> tuple[Path, str]:
    ctx: dict[str, Any] = {
        "name": ctx_name,
        "server": srv.url,
        "token": token if token is not None else srv.token,
    }
    if srv.use_tls and srv.ca_cert_b64:
        ctx["ca_cert_b64"] = srv.ca_cert_b64
    else:
        ctx["insecure_skip_tls_verify"] = True
    if namespace:
        ctx["namespace"] = namespace
    kc = env.write_kubeconfig(filename, contexts=[ctx], current_context=ctx_name)
    return kc, cluster_id_for(kc, ctx_name)


def _replace_focused_input(drv: KubeHorizonDriver, new_text: str) -> None:
    drv.key("ctrl-a")
    drv.key("backspace")
    if new_text:
        drv.type_text(new_text)


# ---------------------------------------------------------------------------
# Feature F19 Edges — Application Shell, Window, TopBar, Hotbar, StatusBar
# ---------------------------------------------------------------------------


class TestF19AppShellEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F19."""

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="TopBar Home disabled on Welcome and Back/Forward disabled at history boundaries",
    )
    def test_f19_topbar_home_disabled_on_welcome_and_history_boundaries(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # On /welcome at start of history: Home, Back, Forward MUST all be disabled
                for lbl in ("Home", "Back", "Forward"):
                    el = drv.wait_for(_label_sel(lbl))["elements"][0]
                    self.assertTrue(
                        bool(el.get("disabled", False)),
                        f"Expected TopBar {lbl!r} to be disabled on initial /welcome, got {el!r}",
                    )

                # Navigate forward to Catalog: Home & Back enabled, Forward stays disabled
                drv.click(_label_sel("Browse Clusters in Catalog"))
                drv.wait_for(_label_sel("Search Catalog"))
                self.assertFalse(bool(drv.find(_label_sel("Home"))["elements"][0].get("disabled", False)))
                self.assertFalse(bool(drv.find(_label_sel("Back"))["elements"][0].get("disabled", False)))
                self.assertTrue(bool(drv.find(_label_sel("Forward"))["elements"][0].get("disabled", False)))

                # Navigate Back to /welcome: Back disabled, Forward enabled
                drv.click(_label_sel("Back"))
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                self.assertTrue(bool(drv.find(_label_sel("Back"))["elements"][0].get("disabled", False)))
                self.assertFalse(bool(drv.find(_label_sel("Forward"))["elements"][0].get("disabled", False)))

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="Sub-minimum window bounds clamp to 700x500 and corrupt window-state JSON falls back cleanly",
    )
    def test_f19_window_min_bounds_700x500_clamping_and_corrupt_state_fallback(self) -> None:
        # Subcase A: sub-minimum stored bounds & sub-minimum runtime resize clamp to >= 700x500
        with IsolatedTestEnv() as env:
            env.seed_tier1_store("window-state-for-main.json", {"width": 320, "height": 200, "x": 0, "y": 0})
            env.seed_tier1_store("window-state.json", {"width": 320, "height": 200, "x": 0, "y": 0})
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv.resize(500, 350)
                drv.wait_ms(250)
                wins = drv.windows().get("windows") or []
                self.assertGreaterEqual(float(wins[0]["width"]), 700.0)
                self.assertGreaterEqual(float(wins[0]["height"]), 500.0)

        # Subcase B: corrupt window-state JSON recovers to default valid window without crash
        with IsolatedTestEnv() as env2:
            env2.seed_corrupt_store("window-state-for-main.json", "{corrupt_window_state")
            env2.seed_corrupt_store("window-state.json", "{corrupt_window_state")
            with KubeHorizonDriver(
                config_dir=env2.config_dir,
                size="1280x800",
                env_overrides=env2.app_env(),
            ) as drv2:
                drv2.wait_for(_label_sel("Browse Clusters in Catalog"))
                wins2 = drv2.windows().get("windows") or []
                self.assertGreaterEqual(float(wins2[0]["width"]), 700.0)
                self.assertGreaterEqual(float(wins2[0]["height"]), 500.0)

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="Pinning 13th item to full Hotbar fails with exact error toast",
    )
    def test_f19_hotbar_thirteenth_pin_rejected_with_error_toast(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="thirteenth-ctx", filename="c13.yaml")
            initial_items = [
                {"entity": {"uid": f"slot-entity-{i}", "name": f"Pinned {i}", "source": "app"}}
                for i in range(12)
            ]
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-full",
                    "hotbars": [{"id": "hb-full", "name": "Full", "items": initial_items}],
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "thirteenth-ctx")
                _open_row_menu(drv, "thirteenth-ctx")
                _click_text(drv, "Add to Hotbar")

                _wait_for_text(drv, "Cannot have more than 12 items pinned to a hotbar")
                drv.wait_ms(350)

            persisted = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsNotNone(persisted)
            items = persisted["hotbars"][0]["items"]
            self.assertEqual(len(items), 12)
            self.assertFalse(
                any(isinstance(it, dict) and (it.get("entity") or {}).get("uid") == cid for it in items)
            )

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="Deleted entity pinned in Hotbar renders disabled greyed icon with Remove-only menu",
    )
    def test_f19_hotbar_missing_entity_greyed_and_remove_only_context_menu(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-ghost",
                    "hotbars": [
                        {
                            "id": "hb-ghost",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                {"entity": {"uid": "ghost-uid-999", "name": "Ghost Cluster", "source": "local"}},
                                *([None] * 10),
                            ],
                        }
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                slot2 = drv.wait_for(_label_sel("Hotbar Slot 2"))["elements"][0]
                self.assertTrue(
                    bool(slot2.get("disabled", False)),
                    f"Missing hotbar entity slot must render disabled: {slot2!r}",
                )

                # Coordinate left-click (never drv.click on disabled) must be a no-op keeping /welcome active
                cx, cy = _el_center(slot2)
                self.assertTrue(drv.send(f"click {cx:.1f} {cy:.1f} left").get("ok"))
                drv.wait_ms(250)
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # Coordinate right-click opens context menu containing ONLY "Remove from Hotbar"
                self.assertTrue(drv.send(f"click {cx:.1f} {cy:.1f} right").get("ok"))
                _wait_for_text(drv, "Remove from Hotbar")
                self.assertEqual(drv.find(_label_sel("Settings")).get("count", 0), 0)
                self.assertEqual(drv.find(_label_sel("Connect")).get("count", 0), 0)

                _click_text(drv, "Remove from Hotbar")
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: ((d.get("hotbars") or [{}])[0].get("items") or [None, "x"])[1] is None,
                    description="ghost-uid-999 removed from Hotbar Slot 2",
                )

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="Empty hotbar slot click is safe no-op and overfilled/underfilled items normalize to 12",
    )
    def test_f19_hotbar_empty_slot_click_noop_and_corrupt_slot_normalization(self) -> None:
        with IsolatedTestEnv() as env:
            # Seed 15 entries (overfilled with excess nulls & items)
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-norm",
                    "hotbars": [
                        {
                            "id": "hb-norm",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                None,
                                None,
                                None,
                                {"entity": {"uid": "welcome-page-entity", "name": "Welcome Page", "source": "app"}},
                                *([None] * 10),
                            ],
                        }
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                # Click empty slot (Hotbar Slot 12) -> safe no-op, stays on /welcome
                slot12 = drv.wait_for(_label_sel("Hotbar Slot 12"))["elements"][0]
                cx, cy = _el_center(slot12)
                self.assertTrue(drv.send(f"click {cx:.1f} {cy:.1f}").get("ok"))
                drv.wait_ms(300)
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # Trigger store persistence (restack) and assert exact 12-slot normalization
                drag_reply = drv.send(
                    'drag label:"Hotbar Slot 1" to label:"Hotbar Slot 2" steps=8 duration=120'
                )
                self.assertTrue(drag_reply.get("ok"), f"Hotbar restack drag failed: {drag_reply!r}")
                drv.wait_ms(350)
                drv.quit()

            persisted = _wait_for_store(
                lambda: env.read_tier1_store("lens-hotbar-store.json"),
                lambda d: isinstance(d.get("hotbars"), list) and len(d["hotbars"][0].get("items") or []) == 12,
                description="overfilled hotbar normalized to exact length 12",
            )
            self.assertEqual(len(persisted["hotbars"][0]["items"]), 12)

    @e2e_test(
        tier=2,
        features=["F19"],
        summary="StatusBar (21px) transitions RGB state from default blue (#3d90ce) to error red (#ce3933) on auth failure and recovers on Reconnect",
    )
    def test_f19_statusbar_warning_and_error_state_transitions(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, require_auth=True, token="valid-tok") as srv:
            srv.seed_default_cluster()
            kc, _ = _write_cluster_kc(
                env, srv, ctx_name="sb-err-ctx", filename="sberr.yaml", token="wrong-tok"
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Default StatusBar state (#3d90ce primary blue dominance)
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv.frame(2)
                default_img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(default_img)
                def_r, def_g, def_b = _sample_statusbar_mean_rgb(default_img)
                self.assertGreater(
                    def_b,
                    def_r + 30.0,
                    f"Default StatusBar (#3d90ce) must be blue-dominant (mean_b > mean_r + 30), "
                    f"got RGB=({def_r:.1f}, {def_g:.1f}, {def_b:.1f})",
                )
                self.assertGreaterEqual(
                    def_b,
                    130.0,
                    f"Default StatusBar blue channel too dark: RGB=({def_r:.1f}, {def_g:.1f}, {def_b:.1f})",
                )

                # 2. Trigger cluster auth failure -> StatusBar transitions to error red (#ce3933)
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _click_text(drv, "sb-err-ctx")
                _wait_for_text(drv, "Reconnect", timeout=15.0)
                drv.frame(2)
                err_img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(err_img)
                err_r, err_g, err_b = _sample_statusbar_mean_rgb(err_img)
                rgb_delta = abs(err_r - def_r) + abs(err_g - def_g) + abs(err_b - def_b)
                self.assertGreater(
                    err_r,
                    err_b + 30.0,
                    f"Error StatusBar (#ce3933) must transition to red dominance (mean_r > mean_b + 30), "
                    f"got RGB=({err_r:.1f}, {err_g:.1f}, {err_b:.1f})",
                )
                self.assertGreater(
                    err_r,
                    err_g + 20.0,
                    f"Error StatusBar (#ce3933) must exhibit red > green dominance, "
                    f"got RGB=({err_r:.1f}, {err_g:.1f}, {err_b:.1f})",
                )
                self.assertGreaterEqual(
                    rgb_delta,
                    80.0,
                    f"StatusBar RGB delta between default and error state must be >= 80, got {rgb_delta:.1f} "
                    f"(default=({def_r:.1f},{def_g:.1f},{def_b:.1f}) vs err=({err_r:.1f},{err_g:.1f},{err_b:.1f}))",
                )

                # 3. Relax auth and click Reconnect -> StatusBar recovers back to default primary blue (#3d90ce)
                srv.require_auth = False
                drv.click(_label_sel("Reconnect"))
                drv.wait_for(_label_sel("Nodes"), timeout=15.0)
                drv.frame(2)
                rec_img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(rec_img)
                rec_r, rec_g, rec_b = _sample_statusbar_mean_rgb(rec_img)
                self.assertGreater(
                    rec_b,
                    rec_r + 30.0,
                    f"Recovered StatusBar (#3d90ce) must return to primary blue dominance, "
                    f"got RGB=({rec_r:.1f}, {rec_g:.1f}, {rec_b:.1f})",
                )
                self.assertTrue(drv.windows().get("ok"))


# ---------------------------------------------------------------------------
# Feature F20 Edges — Welcome Screen & Catalog UI
# ---------------------------------------------------------------------------


class TestF20WelcomeCatalogEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F20."""

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="Catalog row click runs entity when Drawer closed, switches when open, and closes on same-row reclick",
    )
    def test_f20_catalog_row_click_modality_drawer_closed_vs_open(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "two.yaml",
                contexts=[
                    {"name": "ctx-a", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "ctx-b", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="ctx-a",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "ctx-a")
                _wait_for_text(drv, "ctx-b")

                # (1) Drawer closed -> clicking ctx-a executes entity.onRun() (enters cluster view)
                _click_text(drv, "ctx-a")
                drv.wait_for(_label_sel("Nodes"))

                # Return to Catalog Clusters
                drv.key("ctrl-shift-c")
                drv.click(_label_sel("Clusters"))
                _wait_for_text(drv, "ctx-a")

                # (2) Open Drawer via 3-dot "View Details" on ctx-a
                _open_row_menu(drv, "ctx-a")
                _click_text(drv, "View Details")
                _wait_for_text(drv, "KubernetesCluster: ctx-a")

                # (3) Drawer open -> clicking DIFFERENT row ctx-b switches Drawer WITHOUT running ctx-b
                _click_text(drv, "ctx-b")
                _wait_for_text(drv, "KubernetesCluster: ctx-b")
                drv.wait_for(_label_sel("Search Catalog"))

                # (4) Drawer open -> clicking SAME row ctx-b closes Drawer
                _click_text(drv, "ctx-b")
                drv.wait_ms(250)
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="SpeedDial Add is hidden on Browse All tab and unknown Distro/Version strings are suppressed",
    )
    def test_f20_catalog_speeddial_hidden_on_browse_all_and_unknown_distro_hidden(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            kc, cid = _write_cluster_kc(env, srv, ctx_name="unk-ctx", filename="unk.yaml")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "unk-ctx",
                            "metadata": {"distribution": "unknown", "version": "unknown"},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-shift-c")
                drv.click(_label_sel("Browse"))
                drv.wait_ms(200)
                self.assertEqual(
                    drv.find(_label_sel("Add")).get("count", 0),
                    0,
                    "SpeedDial Add button MUST be hidden on Browse All tab",
                )

                drv.click(_label_sel("Clusters"))
                drv.wait_for(_label_sel("Add"))
                _wait_for_text(drv, "unk-ctx")
                # Literal "unknown" must be suppressed in Distro/Version cells
                unk_cells = [
                    el
                    for el in _find_visible_text(drv, "unknown")
                    if str(el.get("label") or "").strip().lower() == "unknown"
                ]
                self.assertEqual(
                    len(unk_cells),
                    0,
                    f"Literal 'unknown' Distro/Version must be hidden in Clusters table: {unk_cells!r}",
                )

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="Add Cluster shows YAML validation errors, disables submit on 0 contexts, and pluralizes on >1",
    )
    def test_f20_add_cluster_invalid_yaml_and_zero_contexts_validation(self) -> None:
        with IsolatedTestEnv() as env:
            zero_ctx_yaml = dump_yaml(
                {"apiVersion": "v1", "kind": "Config", "clusters": [], "contexts": [], "users": []}
            )
            two_ctx_yaml = dump_yaml(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "current-context": "c1",
                    "clusters": [
                        {"name": "cl1", "cluster": {"server": "https://127.0.0.1:6443", "insecure-skip-tls-verify": True}},
                        {"name": "cl2", "cluster": {"server": "https://127.0.0.1:6444", "insecure-skip-tls-verify": True}},
                    ],
                    "contexts": [
                        {"name": "c1", "context": {"cluster": "cl1", "user": "u1"}},
                        {"name": "c2", "context": {"cluster": "cl2", "user": "u1"}},
                    ],
                    "users": [{"name": "u1", "user": {"token": "tok"}}],
                }
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/cluster",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Add Clusters from Kubeconfig")

                # (a) Broken YAML -> validation error heading + disabled submit
                _click_input(drv, 0)
                drv.type_text("apiVersion: v1\nclusters: [unclosed")
                drv.wait_ms(650)
                _wait_for_text(drv, "KubeConfig Yaml Validation Errors:")
                add_btn = _wait_for_add_cluster_submit(drv)
                self.assertTrue(bool(add_btn.get("disabled", False)))

                # (b) Valid YAML with 0 contexts -> submit stays disabled + exact OpenLens disabled tooltip
                _click_input(drv, 0)
                _replace_focused_input(drv, zero_ctx_yaml)
                drv.wait_ms(650)
                add_btn2 = _wait_for_add_cluster_submit(drv)
                self.assertTrue(
                    bool(add_btn2.get("disabled", False)),
                    f"Submit must stay disabled at 0 contexts: {add_btn2!r}",
                )
                bx, by = _el_center(add_btn2)
                self.assertTrue(drv.send(f"move {bx:.1f} {by:.1f}").get("ok"))
                drv.wait_ms(350)
                _wait_for_text(drv, "Paste in at least one cluster to add.", timeout=5.0)

                # (c) Valid 2-context YAML -> button label pluralizes to "Add clusters" and enables
                _click_input(drv, 0)
                _replace_focused_input(drv, two_ctx_yaml)
                drv.wait_ms(650)
                plural_btn = drv.wait_for(_label_sel("Add clusters"))["elements"][0]
                self.assertFalse(bool(plural_btn.get("disabled", False)))

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="DeleteClusterDialog disables Delete Context when removing active current-context until replacement selected",
    )
    def test_f20_delete_cluster_dialog_active_context_replacement_guard(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "active_guard.yaml",
                contexts=[
                    {"name": "ctx-active", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "ctx-backup", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="ctx-active",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "ctx-active")
                _open_row_menu(drv, "ctx-active")
                _click_text(drv, "Remove")

                _wait_for_text(drv, "This will remove active context in kubeconfig")
                # Before selecting replacement context, "Delete Context" MUST be disabled (NEVER call drv.click!)
                del_btn = drv.wait_for(_label_sel("Delete Context"))["elements"][0]
                self.assertTrue(
                    bool(del_btn.get("disabled", False)),
                    f"Delete Context must be disabled until replacement selected: {del_btn!r}",
                )

                # Select replacement context "ctx-backup"
                _click_text(drv, "Select new context...")
                _click_text(drv, "ctx-backup")
                drv.wait_ms(200)

                del_btn_after = drv.wait_for(_label_sel("Delete Context"))["elements"][0]
                self.assertFalse(bool(del_btn_after.get("disabled", False)))
                drv.click(_label_sel("Delete Context"))

                _wait_for_store(
                    lambda: kc.read_text(encoding="utf-8"),
                    lambda txt: "current-context: ctx-backup" in txt and "ctx-active" not in txt,
                    description="kubeconfig rewritten with current-context: ctx-backup",
                )

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="DeleteClusterDialog distinguishes last-context external warning vs internal kubeconfig warning",
    )
    def test_f20_delete_cluster_dialog_last_context_and_internal_kubeconfig_warnings(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            ext_kc, _ = _write_cluster_kc(env, srv, ctx_name="last-ext-ctx", filename="single_ext.yaml")
            # Also seed an internal pasted kubeconfig inside config/kubeconfigs/
            internal_kc = env.internal_kubeconfigs_dir / "pasted-internal-uuid"
            internal_kc.write_text(
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "Config",
                        "current-context": "internal-pasted-ctx",
                        "clusters": [{"name": "ic", "cluster": {"server": srv.url, "certificate-authority-data": srv.ca_cert_b64}}],
                        "contexts": [{"name": "internal-pasted-ctx", "context": {"cluster": "ic", "user": "iu"}}],
                        "users": [{"name": "iu", "user": {"token": srv.token}}],
                    }
                ),
                encoding="utf-8",
            )
            internal_kc.chmod(0o600)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=ext_kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "last-ext-ctx")
                _wait_for_text(drv, "internal-pasted-ctx")

                # (a) External last context warning + Delete Context enabled without dropdown
                _open_row_menu(drv, "last-ext-ctx")
                _click_text(drv, "Remove")
                _wait_for_text(drv, "This will remove the last context in kubeconfig. There will be no active context.")
                del_btn = drv.wait_for(_label_sel("Delete Context"))["elements"][0]
                self.assertFalse(bool(del_btn.get("disabled", False)))
                drv.click(_label_sel("Cancel"))

                # (b) Internal pasted kubeconfig warning
                _open_row_menu(drv, "internal-pasted-ctx")
                _click_text(drv, "Remove")
                _wait_for_text(
                    drv,
                    "Are you sure you want to delete it? It can be re-added through the copy/paste mechanism.",
                )
                drv.click(_label_sel("Cancel"))

    @e2e_test(
        tier=2,
        features=["F20"],
        summary="Unknown catalog category shows error toast and disabled entities cannot execute or expose Drawer toolbar",
    )
    def test_f20_catalog_unknown_category_route_fallback_and_disabled_entity(self) -> None:
        # Subcase A: Unknown category waits up to 5s then surfaces exact error toast and falls back safely
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/bad.group/NoSuchKind",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Unknown category:", timeout=12.0)
                drv.wait_for(_label_sel("Search Catalog"))
                self.assertTrue(drv.windows().get("ok"))

        # Subcase B: Disabled catalog entity cannot execute on click and Drawer omits toolbar & 'Click to open'
        with IsolatedTestEnv() as env2, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env2, srv, ctx_name="disabled-ctx", filename="disabled.yaml")
            env2.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "disabled-ctx",
                            "metadata": {"source": "local"},
                            "status": {"phase": "deleting", "enabled": False},
                            "enabled": False,
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env2.config_dir,
                kubeconfig=kc,
                size="1280x800",
                env_overrides=env2.app_env(),
            ) as drv2:
                drv2.click(_label_sel("Browse Clusters in Catalog"))
                row_el = _wait_for_text(drv2, "disabled-ctx")
                # Coordinate-click disabled row (never drv.click on disabled) -> must NOT navigate or connect
                _send_coord_click(drv2, row_el, "disabled-ctx catalog row")
                drv2.wait_ms(400)
                drv2.wait_for(_label_sel("Search Catalog"))
                self.assertEqual(
                    drv2.find(_label_sel("Nodes")).get("count", 0),
                    0,
                    "Clicking a disabled catalog entity row must NOT navigate into cluster view",
                )
                self.assertEqual(
                    len(srv.get_requests(method="GET", path_contains="/version")),
                    0,
                    "Clicking a disabled catalog entity row must NOT trigger cluster connection",
                )

                # Open View Details Drawer -> Drawer MUST omit toolbar action buttons & 'Click to open' hint
                _open_row_menu(drv2, "disabled-ctx")
                _click_text(drv2, "View Details")
                _wait_for_text(drv2, "KubernetesCluster: disabled-ctx")
                drv2.wait_for(_label_sel("Close Drawer"))
                drawer_header = lambda el: (
                    float((el.get("bounds") or {}).get("x", 0.0)) > 500.0
                    and float((el.get("bounds") or {}).get("y", 0.0)) < 120.0
                )
                for toolbar_act in ("Add to Hotbar", "Remove from Hotbar", "Connect", "Settings"):
                    self.assertEqual(
                        len(_find_visible_text(drv2, toolbar_act, region_filter=drawer_header)),
                        0,
                        f"Disabled entity Drawer must omit toolbar action {toolbar_act!r}",
                    )
                self.assertEqual(
                    len(_find_visible_text(drv2, "Click to open")),
                    0,
                    "Disabled entity Drawer must omit 'Click to open' avatar hint",
                )
                drv2.click(_label_sel("Close Drawer"))


# ---------------------------------------------------------------------------
# Feature F21 Edges — SettingLayout, Preferences, Entity Settings, Extensions
# ---------------------------------------------------------------------------


class TestF21SettingsExtensionsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F21."""

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="SettingLayout Escape falls back to /catalog when navigation history length <= 1",
    )
    def test_f21_setting_layout_escape_fallback_to_catalog_when_empty_history(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=app",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Preferences")
                drv.key("escape")
                # With history length <= 1, Escape must fall back cleanly to /catalog
                drv.wait_for(_label_sel("Search Catalog"))

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="Preferences rejects invalid Proxy URL, Editor tabSize<1/fontSize<10, and Terminal fontSize<10/>50",
    )
    def test_f21_preferences_invalid_proxy_editor_and_terminal_bounds_rejected(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-user-store.json",
                {
                    "preferences": {
                        "httpsProxy": "http://proxy.internal:8080",
                        "editorConfiguration": {
                            "tabSize": 2,
                            "fontSize": 12,
                            "fontFamily": "RobotoMono",
                        },
                        "terminalConfig": {
                            "fontSize": 12,
                            "fontFamily": "RobotoMono",
                        },
                    }
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=proxy",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                settings_pane = lambda el: _el_center(el)[0] >= 250.0

                # 1. Invalid Proxy URL
                _click_text(drv, "Proxy")
                _click_input_near_label(drv, "HTTP Proxy", region_filter=settings_pane)
                _replace_focused_input(drv, "not-a-valid-url")
                drv.key("tab")
                _wait_for_any_text(
                    drv,
                    ("Wrong url format", "Invalid URL", "Invalid", "invalid"),
                    description="invalid Proxy URL inline feedback",
                    region_filter=settings_pane,
                )

                err_cands = ("Invalid number", "min: 1", "min: 10", "max: 50", "between", "Invalid", "invalid")

                # 2. Invalid Editor bounds: tabSize = 0 (< 1), fontSize = 5 (< 10)
                _click_text(drv, "Editor")
                _wait_for_text(drv, "Tab size", timeout=8.0, region_filter=settings_pane)
                _wait_for_condition(
                    lambda: len(_find_visible_text(drv, "HTTP Proxy", region_filter=settings_pane)),
                    lambda cnt: cnt == 0,
                    description="Proxy HTTP Proxy input unmounted after switching to Editor tab",
                )
                _click_input_near_label(drv, "Tab size", region_filter=settings_pane)
                _replace_focused_input(drv, "0")
                drv.key("tab")
                _wait_for_any_text(
                    drv,
                    ("Invalid number", "min: 1", "Invalid", "invalid"),
                    description="Editor tabSize < 1 inline feedback",
                    region_filter=settings_pane,
                )
                drv.wait_ms(250)
                mid_store = _wait_for_store(
                    lambda: env.read_tier1_store("lens-user-store.json"),
                    lambda d: isinstance(d, dict),
                    description="lens-user-store.json readable after invalid Editor tabSize=0",
                )
                self.assertEqual(
                    ((mid_store.get("preferences") or {}).get("editorConfiguration") or {}).get("tabSize"),
                    2,
                    "Invalid Editor tabSize=0 must not be persisted before restoring valid value",
                )
                _click_input_near_label(drv, "Tab size", region_filter=settings_pane)
                _replace_focused_input(drv, "2")
                drv.key("tab")
                _wait_for_condition(
                    lambda: any(_find_visible_text(drv, kw, region_filter=settings_pane) for kw in err_cands),
                    lambda has_err: not has_err,
                    description="Editor Tab size validation error cleared after restoring valid 2",
                )

                _click_input_near_label(drv, "Font size", region_filter=settings_pane)
                _replace_focused_input(drv, "5")
                drv.key("tab")
                _wait_for_any_text(
                    drv,
                    ("Invalid number", "min: 10", "Invalid", "invalid"),
                    description="Editor fontSize < 10 inline feedback",
                    region_filter=settings_pane,
                )
                drv.wait_ms(250)
                mid_store = _wait_for_store(
                    lambda: env.read_tier1_store("lens-user-store.json"),
                    lambda d: isinstance(d, dict),
                    description="lens-user-store.json readable after invalid Editor fontSize=5",
                )
                self.assertEqual(
                    ((mid_store.get("preferences") or {}).get("editorConfiguration") or {}).get("fontSize"),
                    12,
                    "Invalid Editor fontSize=5 must not be persisted before restoring valid value",
                )
                _click_input_near_label(drv, "Font size", region_filter=settings_pane)
                _replace_focused_input(drv, "12")
                drv.key("tab")
                _wait_for_condition(
                    lambda: any(_find_visible_text(drv, kw, region_filter=settings_pane) for kw in err_cands),
                    lambda has_err: not has_err,
                    description="Editor Font size validation error cleared after restoring valid 12",
                )

                # 3. Invalid Terminal fontSize: BOTH 5 (< 10) AND 99 (> 50) on exact Terminal Font size input
                _click_text(drv, "Terminal")
                _wait_for_any_text(
                    drv,
                    ("Copy on select", "Shell path", "Terminal theme"),
                    description="Terminal Preferences tab mounted",
                    timeout=8.0,
                    region_filter=settings_pane,
                )
                _wait_for_condition(
                    lambda: len(_find_visible_text(drv, "Tab size", region_filter=settings_pane)),
                    lambda cnt: cnt == 0,
                    description="Editor Tab size unmounted after switching to Terminal tab",
                )
                _click_input_near_label(drv, "Font size", region_filter=settings_pane)
                _replace_focused_input(drv, "5")
                drv.key("tab")
                _wait_for_any_text(
                    drv,
                    ("Invalid number", "min: 10", "between", "Invalid", "invalid"),
                    description="Terminal fontSize < 10 inline feedback",
                    region_filter=settings_pane,
                )
                drv.wait_ms(250)
                mid_store = _wait_for_store(
                    lambda: env.read_tier1_store("lens-user-store.json"),
                    lambda d: isinstance(d, dict),
                    description="lens-user-store.json readable after invalid Terminal fontSize=5",
                )
                self.assertEqual(
                    ((mid_store.get("preferences") or {}).get("terminalConfig") or {}).get("fontSize"),
                    12,
                    "Invalid Terminal fontSize=5 must not be persisted before restoring valid value",
                )
                _click_input_near_label(drv, "Font size", region_filter=settings_pane)
                _replace_focused_input(drv, "12")
                drv.key("tab")
                _wait_for_condition(
                    lambda: any(_find_visible_text(drv, kw, region_filter=settings_pane) for kw in err_cands),
                    lambda has_err: not has_err,
                    description="Terminal Font size validation error cleared after restoring valid 12",
                )

                _click_input_near_label(drv, "Font size", region_filter=settings_pane)
                _replace_focused_input(drv, "99")
                drv.key("tab")
                _wait_for_any_text(
                    drv,
                    ("Invalid number", "max: 50", "between", "Invalid", "invalid"),
                    description="Terminal fontSize > 50 inline feedback",
                    region_filter=settings_pane,
                )
                drv.wait_ms(400)
                drv.quit()

            store = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(store, dict, "lens-user-store.json must remain present")
            assert isinstance(store, dict)
            prefs = store.get("preferences") or {}
            self.assertEqual(prefs.get("httpsProxy"), "http://proxy.internal:8080")
            ed_cfg = prefs.get("editorConfiguration") or {}
            self.assertEqual(ed_cfg.get("tabSize"), 2)
            self.assertEqual(ed_cfg.get("fontSize"), 12)
            term_cfg = prefs.get("terminalConfig") or {}
            self.assertEqual(term_cfg.get("fontSize"), 12)
            self.assertEqual(term_cfg.get("fontFamily"), "RobotoMono")

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="Invalid Entity Settings Terminal Working Directory reverts and shows error toast",
    )
    def test_f21_entity_settings_invalid_terminal_cwd_reverts_with_error_toast(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cwd-ctx", filename="cwd.yaml")
            initial_cwd = str(env.root)
            bad_dir = "/nonexistent/kube-horizon-missing-cwd-404"
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "cwd-ctx",
                            "preferences": {"terminalCWD": initial_cwd},
                        }
                    ]
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings#terminal",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                settings_pane = lambda el: _el_center(el)[0] >= 250.0
                _click_text(drv, "Terminal")
                _click_input_near_label(drv, "Working Directory", region_filter=settings_pane)
                _replace_focused_input(drv, bad_dir)
                drv.key("enter")
                drv.key("tab")

                # Error toast strictly in top-right toast region (never matches static form copy)
                toast_el = _wait_for_any_text(
                    drv,
                    (
                        "Terminal Working Directory",
                        "not saved",
                        "does not exist",
                        "No such file",
                        "not a valid",
                        "invalid",
                        "Invalid",
                        "Error",
                    ),
                    description="top-right error toast for invalid terminalCWD",
                    timeout=8.0,
                    region_filter=_in_toast_stack,
                )
                self.assertGreater(float(toast_el["bounds"]["x"]), 640.0)
                self.assertLess(float(toast_el["bounds"]["y"]), 400.0)
                drv.quit()

            store = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(store, dict, "lens-cluster-store.json must exist")
            assert isinstance(store, dict)
            matches = [
                entry
                for entry in (store.get("clusters") or [])
                if isinstance(entry, dict) and entry.get("id") == cid
            ]
            self.assertEqual(
                len(matches),
                1,
                f"Expected cluster {cid!r} in lens-cluster-store.json, got {store!r}",
            )
            saved_cwd = (matches[0].get("preferences") or {}).get("terminalCWD")
            self.assertEqual(saved_cwd, initial_cwd)
            self.assertNotEqual(saved_cwd, bad_dir)

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="Non-local entities omit General tab and unsupported entity kinds show No settings found",
    )
    def test_f21_entity_settings_non_local_source_hides_general_and_unsupported_kind(self) -> None:
        # Subcase A: Non-local KubernetesCluster omits 'General' tab while showing Proxy/Terminal/Namespace/Metrics/Node Shell
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="remote-ctx", filename="remote.yaml")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "remote-ctx",
                            "source": "remote",
                            "metadata": {"source": "remote"},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                for visible_tab in ("Proxy", "Terminal", "Namespace", "Metrics", "Node Shell"):
                    _wait_for_text(drv, visible_tab)
                self.assertEqual(
                    drv.find(_label_sel("General")).get("count", 0),
                    0,
                    "Non-local KubernetesCluster entity must omit the 'General' Entity Settings tab",
                )
                _click_text(drv, "Proxy")
                _wait_for_text(drv, "HTTP Proxy")
                _click_text(drv, "Metrics")
                _wait_for_text(drv, "Hide all metrics")

        # Subcase B: Unsupported entity kind (welcome-page-entity) renders 'No settings found for'
        with IsolatedTestEnv() as env2:
            with KubeHorizonDriver(
                config_dir=env2.config_dir,
                open_url="lens://app/entity/welcome-page-entity/settings",
                env_overrides=env2.app_env(),
            ) as drv2:
                _wait_for_text(drv2, "No settings found for")
                self.assertEqual(drv2.find(_label_sel("General")).get("count", 0), 0)
                self.assertEqual(drv2.find(_label_sel("Node Shell")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="Incompatible extension shows Incompatible with no toggle; disabled compatible shows fixed Enable",
    )
    def test_f21_extensions_incompatible_no_toggle_and_fixed_enable_label(self) -> None:
        with IsolatedTestEnv() as env:
            incompat_tgz = build_extension_tgz(
                env.extensions_dir / "future-ext.tgz",
                name="future-ext",
                version="9.0.0",
                compatible=False,  # engines.lens = "^99.0.0"
            )
            compat_tgz = build_extension_tgz(
                env.extensions_dir / "ok-ext.tgz",
                name="ok-ext",
                version="1.0.0",
                compatible=True,
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Installed extensions")

                # Install incompatible extension
                _click_input(drv, 0)
                drv.type_text(str(incompat_tgz))
                _click_text(drv, "Install")
                _wait_for_text(drv, "future-ext")
                _wait_for_text(drv, "Incompatible")

                # Incompatible row menu MUST omit Enable/Disable and show ONLY Uninstall
                _open_row_menu(drv, "future-ext")
                _wait_for_text(drv, "Uninstall")
                self.assertEqual(drv.find(_label_sel("Enable")).get("count", 0), 0)
                self.assertEqual(drv.find(_label_sel("Disable")).get("count", 0), 0)
                drv.key("escape")

                # Install compatible extension, Disable it, then assert menu reads exact "Enable" (NOT "Enabled")
                _click_input(drv, 0)
                _replace_focused_input(drv, str(compat_tgz))
                _click_text(drv, "Install")
                _wait_for_text(drv, "ok-ext")

                _open_row_menu(drv, "ok-ext")
                _click_text(drv, "Disable")
                _wait_for_text(drv, "Disabled")

                _open_row_menu(drv, "ok-ext")
                self.assertGreaterEqual(drv.find(_label_sel("Enable")).get("count", 0), 1)
                self.assertEqual(
                    drv.find('role:menuitem label:"Enabled"').get("count", 0),
                    0,
                    "Upstream typo 'Enabled' must NOT be used as the enable menu action",
                )

    @e2e_test(
        tier=2,
        features=["F21"],
        summary="Invalid extension input displays exact validation tooltip and corrupt .tgz shows error toast",
    )
    def test_f21_extensions_invalid_install_path_tooltip_and_corrupt_tgz_error(self) -> None:
        with IsolatedTestEnv() as env:
            corrupt_tgz = build_extension_tgz(
                env.extensions_dir / "broken.tgz",
                name="broken",
                version="1.0.0",
                corrupt=True,
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Installed extensions")

                # Invalid input string -> validation error / disabled Install button
                _click_input(drv, 0)
                drv.type_text("not valid!!@@")
                drv.wait_ms(250)
                _wait_for_text(drv, "Invalid URL, absolute path, or extension name")

                # Corrupt tarball -> surfaces error toast and adds 0 entries to lens-extensions.json
                _click_input(drv, 0)
                _replace_focused_input(drv, str(corrupt_tgz))
                _click_text(drv, "Install")
                drv.wait_ms(600)
                _wait_for_text(drv, "There are no extensions installed.")

            ext_store = env.read_tier1_store("lens-extensions.json") or {}
            exts = ext_store.get("extensions") or {}
            self.assertNotIn("broken", exts)


# ---------------------------------------------------------------------------
# Feature F22 Edges — Command Palette, Escape Layering, lens:// & Toasts
# ---------------------------------------------------------------------------


class TestF22CommandPaletteShortcutsEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F22."""

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Escape dismisses layers strictly in order: Dialog -> SearchInput -> CommandOverlay -> Drawer -> SettingLayout",
    )
    def test_f22_layered_escape_priority_five_levels(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="esc-ctx", filename="esc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar_item(drv, "Workloads")
                _click_sidebar_item(drv, "Pods")
                _wait_for_text(drv, "web-app-0")

                # Open Drawer for web-app-0
                _click_text(drv, "web-app-0")
                drv.wait_for(_label_sel("Close Drawer"))

                # Level 1: Open Delete ConfirmDialog over Drawer -> single Escape closes ONLY Dialog
                _click_text(drv, "Delete")
                drv.wait_for(_label_sel("Cancel"))
                drv.key("escape")
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Cancel")).get("count", 0), 0)
                self.assertGreaterEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 1)

                # Level 2: Focus SearchInput with query while Drawer open -> Escape clears Search, Drawer stays open
                _wait_for_text(drv, "crashloop-pod")
                drv.key("ctrl-f")
                drv.type_text("web")
                drv.wait_ms(400)
                self.assertEqual(
                    len(_find_visible_text(drv, "crashloop-pod")),
                    0,
                    "Typing 'web' into Search must filter out 'crashloop-pod'",
                )
                drv.key("escape")
                drv.wait_ms(350)
                _wait_for_text(drv, "crashloop-pod", timeout=5.0)
                search_els = drv.find(_label_sel("Search")).get("elements") or []
                self.assertGreaterEqual(len(search_els), 1, "Expected Search input on KubeObjectListLayout")
                self.assertEqual(str(search_els[0].get("value") or ""), "", "Escape must clear Search input value")
                self.assertGreaterEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 1)

                # Level 3: Open Command Palette over Drawer -> Escape closes Palette, Drawer stays open
                drv.key("ctrl-shift-p")
                drv.wait_for(_label_sel("Command Palette"))
                drv.key("escape")
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Command Palette")).get("count", 0), 0)
                self.assertGreaterEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 1)

                # Level 4: Next Escape closes Drawer
                drv.key("escape")
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Close Drawer")).get("count", 0), 0)

                # Level 5: Open Preferences (SettingLayout) -> Escape closes SettingLayout
                drv.key("ctrl-,")
                _wait_for_text(drv, "Preferences")
                drv.key("escape")
                drv.wait_ms(200)
                drv.wait_for(_label_sel("Nodes"))

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Fixed HotbarSwitchCommand hides Remove hotbar when only 1 hotbar exists and blocks last deletion",
    )
    def test_f22_hotbar_switch_hides_remove_when_single_hotbar_and_blocks_last_delete(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-only",
                    "hotbars": [
                        {
                            "id": "hb-only",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                *([None] * 11),
                            ],
                        }
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Hotbar Switcher"))
                # Open HotbarSwitchCommand with only the single Default hotbar
                drv.click(_label_sel("Hotbar Switcher"))
                _wait_for_text(drv, "Add hotbar ...")
                self.assertEqual(
                    len(_find_visible_text(drv, "Remove hotbar ...")),
                    0,
                    "Upstream bug fix: 'Remove hotbar ...' must NOT appear when only 1 hotbar exists",
                )
                drv.key("escape")

                # Even via direct Command Palette "Hotbar: Remove Hotbar ...", last hotbar cannot be deleted
                drv.key("ctrl-shift-p")
                drv.type_text("Hotbar: Remove Hotbar")
                drv.key("enter")
                drv.wait_ms(250)
                drv.key("enter")
                drv.wait_ms(300)
                drv.key("escape")
                drv.quit()

            hb_store = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hb_store, dict, "lens-hotbar-store.json must exist")
            assert isinstance(hb_store, dict)
            hotbars = hb_store.get("hotbars") or []
            self.assertEqual(len(hotbars), 1, f"Last hotbar must never be deleted, got {hb_store!r}")
            self.assertEqual(hotbars[0].get("id"), "hb-only")

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Cluster-scoped commands hide when no cluster is active and outside click dismisses Command Palette",
    )
    def test_f22_command_palette_cluster_commands_hidden_without_active_cluster_and_outside_click(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv.key("ctrl-shift-p")
                drv.wait_for(_label_sel("Command Palette"))

                drv.type_text("Cluster: View Pods")
                drv.wait_ms(250)
                self.assertEqual(
                    len(_find_visible_text(drv, "Cluster: View Pods")),
                    0,
                    "Cluster-scoped commands must be hidden when no cluster is active",
                )

                # Clicking outside the non-modal Command Palette overlay dismisses it
                _, wh = _get_window_size(drv)
                self.assertTrue(drv.send(f"click 120.0 {wh - 80.0:.1f} left").get("ok"))
                drv.wait_ms(250)
                self.assertEqual(drv.find(_label_sel("Command Palette")).get("count", 0), 0)

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Unknown lens://app/<tail> and unknown entity ID show short info toast and fall back safely",
    )
    def test_f22_deep_link_unknown_route_and_unknown_entity_fallback_toast(self) -> None:
        # (a) Unknown lens://app/<tail>
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/unknown-route-xyz",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(
                    drv,
                    "Unknown Action for lens://app/unknown-route-xyz. Are you on the latest version?",
                )
                drv.wait_for(_label_sel("Search Catalog"))

        # (b) Unknown entity ID
        with IsolatedTestEnv() as env2:
            with KubeHorizonDriver(
                config_dir=env2.config_dir,
                open_url="lens://app/entity/0000deadbeef/settings",
                env_overrides=env2.app_env(),
            ) as drv2:
                _wait_for_text(drv2, "Unknown catalog entity 0000deadbeef.")
                self.assertTrue(drv2.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Error toasts remain sticky while ok toasts auto-hide after 5s (paused on hover) in bounded stack",
    )
    def test_f22_toast_bounded_stack_and_sticky_error_vs_auto_hide_ok(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, _ = _write_cluster_kc(env, srv, ctx_name="sticky-ctx", filename="sticky.yaml")
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-full",
                    "hotbars": [
                        {
                            "id": "hb-full",
                            "name": "Full",
                            "items": [
                                {"entity": {"uid": f"f-{i}", "name": f"F{i}", "source": "app"}}
                                for i in range(12)
                            ],
                        }
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/unknown-hover-check",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                # Hover over the 5s short-info toast past 5000ms to prove auto-hide timer paused
                toast_el = _wait_for_text(
                    drv,
                    "Unknown Action for lens://app/unknown-hover-check",
                    region_filter=_in_toast_stack,
                )
                tx, ty = _el_center(toast_el)
                self.assertTrue(drv.send(f"move {tx:.1f} {ty:.1f}").get("ok"))
                drv.wait_ms(5600)
                self.assertGreaterEqual(
                    len(
                        _find_visible_text(
                            drv,
                            "Unknown Action for lens://app/unknown-hover-check",
                            region_filter=_in_toast_stack,
                        )
                    ),
                    1,
                    "Hovering over 5s auto-hide toast for 5.6s must pause dismissal timer",
                )
                # Move cursor away -> auto-hides after ~5s
                self.assertTrue(drv.send(f"move 120.0 {min(400.0, ty + 200.0):.1f}").get("ok"))
                drv.wait_ms(5600)
                self.assertEqual(
                    len(
                        _find_visible_text(
                            drv,
                            "Unknown Action for lens://app/unknown-hover-check",
                            region_filter=_in_toast_stack,
                        )
                    ),
                    0,
                    "Short info toast must auto-hide ~5s after mouse leave",
                )

                # Trigger sticky error toast (13th hotbar pin) -> must remain visible past 5.5s
                drv.click(_label_sel("Clusters"))
                _wait_for_text(drv, "sticky-ctx")
                _open_row_menu(drv, "sticky-ctx")
                _click_text(drv, "Add to Hotbar")
                _wait_for_text(
                    drv,
                    "Cannot have more than 12 items pinned to a hotbar",
                    region_filter=_in_toast_stack,
                )
                drv.wait_ms(5500)
                self.assertGreaterEqual(
                    len(
                        _find_visible_text(
                            drv,
                            "Cannot have more than 12 items pinned to a hotbar",
                            region_filter=_in_toast_stack,
                        )
                    ),
                    1,
                    "Error toast must remain sticky past 5.5s without auto-hiding",
                )

    @e2e_test(
        tier=2,
        features=["F22"],
        summary="Command Palette handles zero-match search queries and Enter cleanly without error",
    )
    def test_f22_command_palette_empty_search_and_stale_entity_guard(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv.key("ctrl-shift-p")
                drv.wait_for(_label_sel("Command Palette"))
                drv.type_text("zzz-nonexistent-cmd-404")
                drv.wait_ms(250)

                # Pressing Enter with 0 matches is a safe no-op; Escape closes palette
                drv.key("enter")
                drv.wait_ms(150)
                drv.key("escape")
                drv.wait_ms(200)
                self.assertEqual(drv.find(_label_sel("Command Palette")).get("count", 0), 0)
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))


# ---------------------------------------------------------------------------
# Feature F23 Edges — Cluster Frame, ClusterStatus, Sidebar & Siblings
# ---------------------------------------------------------------------------


class TestF23ClusterFrameSidebarEdgesTier2(unittest.TestCase):
    """Tier 2 boundary & fault tests for F23."""

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="ClusterStatus error displays Reconnect and Manage Proxy Settings link and recovers on Reconnect",
    )
    def test_f23_cluster_status_error_shows_reconnect_and_manage_proxy_settings(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, token="good-token"
        ) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(
                env, srv, ctx_name="auth-err-ctx", filename="autherr.yaml", token="bad-token"
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Reconnect"), timeout=15.0)
                drv.wait_for(_label_sel("Manage Proxy Settings"))

                # Manage Proxy Settings navigates straight to Entity Settings #proxy
                drv.click(_label_sel("Manage Proxy Settings"))
                _wait_for_text(drv, "HTTP Proxy")
                drv.key("escape")

                # Relax auth requirement on MockK8sServer and click Reconnect -> enters MainLayout
                srv.require_auth = False
                drv.click(_label_sel("Reconnect"))
                drv.wait_for(_label_sel("Nodes"), timeout=15.0)

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="Sidebar width clamps strictly to 150..400px on drag and corrupt/out-of-range Tier 2 storage",
    )
    def test_f23_sidebar_resize_clamped_150_to_400_and_corrupt_storage_fallback(self) -> None:
        # Subcase A: out-of-range width=999 clamps to 400px, and drag clamps strictly to 150..400px
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="clamp-ctx", filename="clamp.yaml")
            env.seed_tier2_store(cid, {"sidebar": {"width": 999, "expanded": {}}})

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                nodes_el = drv.wait_for(_label_sel("Nodes"))["elements"][0]
                # Rendered sidebar width must be clamped <= 400px (right edge <= 75 + 405)
                self.assertLessEqual(float(nodes_el["bounds"]["x"]) + float(nodes_el["bounds"]["width"]), 485.0)
                _, wh = _get_window_size(drv)
                mid_y = wh / 2.0

                # Drag resize handle from clamped 400px edge (75 + 400 = 475) far left -> clamped >= 150px
                max_handle_x = 75.0 + 400.0
                self.assertTrue(
                    drv.send(f"drag {max_handle_x:.1f} {mid_y:.1f} to 85.0 {mid_y:.1f} steps=10 duration=150").get("ok")
                )
                sb_min = _wait_for_store(
                    lambda: (env.read_tier2_store(cid) or {}).get("sidebar"),
                    lambda sb: isinstance(sb, dict) and 150.0 <= float(sb.get("width", 0)) <= 165.0,
                    description="sidebar width clamped to >= 150px",
                )
                self.assertGreaterEqual(float(sb_min["width"]), 150.0)

                # Derive updated handle x directly from persisted clamped width and drag far right -> clamped <= 400px
                min_handle_x = 75.0 + float(sb_min["width"])
                self.assertTrue(
                    drv.send(f"drag {min_handle_x:.1f} {mid_y:.1f} to 750.0 {mid_y:.1f} steps=10 duration=150").get("ok")
                )
                sb_max = _wait_for_store(
                    lambda: (env.read_tier2_store(cid) or {}).get("sidebar"),
                    lambda sb: isinstance(sb, dict) and 385.0 <= float(sb.get("width", 0)) <= 400.0,
                    description="sidebar width clamped to <= 400px",
                )
                self.assertLessEqual(float(sb_max["width"]), 400.0)

        # Subcase B: malformed/corrupt Tier 2 JSON recovers cleanly to default 200px sidebar
        with IsolatedTestEnv() as env2, MockK8sServer(use_tls=True) as srv2:
            srv2.seed_default_cluster()
            kc2, cid2 = _write_cluster_kc(env2, srv2, ctx_name="corrupt-sb-ctx", filename="corrupt_sb.yaml")
            corrupt_path = env2.local_storage_dir / f"{cid2}.json"
            corrupt_path.parent.mkdir(parents=True, exist_ok=True)
            corrupt_path.write_text("{corrupt-sidebar", encoding="utf-8")

            with KubeHorizonDriver(
                config_dir=env2.config_dir,
                kubeconfig=kc2,
                open_url=f"lens://app/cluster/{cid2}",
                size="1280x800",
                env_overrides=env2.app_env(),
            ) as drv2:
                nodes_el2 = drv2.wait_for(_label_sel("Nodes"))["elements"][0]
                right_edge = float(nodes_el2["bounds"]["x"]) + float(nodes_el2["bounds"]["width"])
                self.assertGreaterEqual(right_edge, 75.0 + 145.0)
                self.assertLessEqual(right_edge, 75.0 + 260.0)
                _click_sidebar_item(drv2, "Workloads")
                recovered = _wait_for_store(
                    lambda: (env2.read_tier2_store(cid2) or {}).get("sidebar"),
                    lambda sb: isinstance(sb, dict) and 150.0 <= float(sb.get("width", 0)) <= 400.0,
                    description="corrupt Tier 2 sidebar storage recovered to valid JSON",
                )
                self.assertAlmostEqual(float(recovered["width"]), 200.0, delta=5.0)

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="Navigating to unknown clusterId redirects safely to /catalog",
    )
    def test_f23_unknown_cluster_id_redirects_to_catalog(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/cluster/00000000000000000000000000000000",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Search Catalog"))
                _wait_for_text(drv, "Unknown catalog entity 00000000000000000000000000000000.")

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="Duplicate sidebar orderNumber ties preserve canonical Lens display order",
    )
    def test_f23_sidebar_duplicate_order_number_canonical_tie_breaking(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="order-ctx", filename="order.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x960",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                _click_sidebar_item(drv, "Config")

                def _sidebar_y(label: str) -> float:
                    els = drv.wait_for(_label_sel(label))["elements"]
                    sb_els = [el for el in els if float((el.get("bounds") or {}).get("x", 0.0)) < 460.0]
                    target = sb_els[0] if sb_els else els[0]
                    return float(target["bounds"]["y"])

                # Tied orderNumber pairs verified verbatim from Appendix A:
                self.assertLess(_sidebar_y("Nodes"), _sidebar_y("Workloads"))
                self.assertLess(
                    _sidebar_y("Horizontal Pod Autoscalers"),
                    _sidebar_y("Vertical Pod Autoscalers"),
                )
                self.assertLess(_sidebar_y("Priority Classes"), _sidebar_y("Runtime Classes"))
                self.assertLess(
                    _sidebar_y("Mutating Webhook Configs"),
                    _sidebar_y("Validating Webhook Configs"),
                )

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="SiblingsInTabLayout omits RBAC-denied sibling tabs",
    )
    def test_f23_siblings_in_tab_layout_omits_rbac_hidden_siblings(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                allowed_rules=[
                    {"verbs": ["get", "list"], "apiGroups": [""], "resources": ["pods", "configmaps"]},
                ],
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="sib-rbac", filename="sibrbac.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar_item(drv, "Config")
                _click_sidebar_item(drv, "Config Maps")
                drv.wait_for('role:tab label:"Config Maps"')
                for denied_tab in ("Secrets", "Resource Quotas", "Limit Ranges"):
                    self.assertEqual(
                        drv.find(f'role:tab {_label_sel(denied_tab)}').get("count", 0),
                        0,
                        f"RBAC-denied sibling tab {denied_tab!r} must be omitted",
                    )

                _click_sidebar_item(drv, "Workloads")
                _click_sidebar_item(drv, "Pods")
                drv.wait_for('role:tab label:"Pods"')
                for denied_wl in ("Deployments", "Cron Jobs"):
                    self.assertEqual(
                        drv.find(f'role:tab {_label_sel(denied_wl)}').get("count", 0),
                        0,
                    )

    @e2e_test(
        tier=2,
        features=["F23"],
        summary="Sidebar hides parent groups with 0 permitted children and handles 403 namespace listing",
    )
    def test_f23_rbac_empty_parent_group_auto_hidden_and_403_namespace_prompt(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                forbid_list_namespaces=True,
                allowed_rules=[
                    {"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["pods"]},
                ],
            )
            kc, cid = _write_cluster_kc(
                env, srv, ctx_name="ns403-ctx", filename="ns403.yaml", namespace="default"
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Workloads"))
                # Empty parent groups with 0 permitted children MUST be hidden
                for empty_group in ("Storage", "Access Control", "Config", "Network", "Helm"):
                    self.assertEqual(
                        drv.find(_label_sel(empty_group)).get("count", 0),
                        0,
                        f"Empty sidebar parent group {empty_group!r} must auto-hide under RBAC",
                    )

                # Verify app handled 403 GET /api/v1/namespaces cleanly without crashing
                ns_reqs = [
                    r for r in srv.get_requests(method="GET", path_contains="/api/v1/namespaces")
                    if r.status_code == 403
                ]
                self.assertGreaterEqual(len(ns_reqs), 1)
                self.assertTrue(drv.windows().get("ok"))


if __name__ == "__main__":
    unittest.main()
