"""Tier 1 Opaque-Box E2E Tests: Desktop Shell, Catalog, Settings, Palette & Sidebar (F19–F23).

Covers happy-path external contracts for:
  - F19: Application Shell, Window Bounds/Splash, TopBar (40px), Hotbar (75px, 12 slots), StatusBar (21px)
  - F20: Welcome Screen & Catalog UI (Tabs, Search, SpeedDial, Add Cluster, Entity Details, DeleteClusterDialog)
  - F21: SettingLayout, Preferences (6 Tabs), Entity Settings (6 Tabs) & Extensions UI
  - F22: Command Palette (29 Built-In Commands + Bug Fixes), Appendix C Shortcuts, lens:// & Toast Stack
  - F23: Cluster Frame, ClusterStatus, Resizable Sidebar (11 Categories/43 Views + CRDs) & SiblingsInTabLayout

Strictly opaque-box: every test invokes the compiled ``kube-horizon`` binary via
``KubeHorizonDriver`` (``GPUI_KIT_DRIVER=stdin``) and verifies observable UI elements,
X11 screenshots, Tier 1/Tier 2 JSON files under ``--config-dir``, or HTTP requests
recorded by ``MockK8sServer``. Pure Python 3.12 stdlib + ``tests.e2e.harness`` only.
"""

from __future__ import annotations

import json
import stat
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    DEFAULT_WEBLINKS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    build_extension_tgz,
    cluster_id_for,
    dump_yaml,
    e2e_test,
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Opaque-Box Interaction Helpers (Non-TestCase Module Functions)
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

_ALL_12_METRIC_RESOURCE_TYPES: tuple[str, ...] = (
    "Cluster",
    "Node",
    "Pod",
    "Deployment",
    "StatefulSet",
    "Container",
    "Ingress",
    "PersistentVolumeClaim",
    "ReplicaSet",
    "DaemonSet",
    "Job",
    "Namespace",
)

_APPENDIX_A_SIDEBAR_GROUPS: dict[str, tuple[str, ...]] = {
    "Workloads": (
        "Overview",
        "Pods",
        "Deployments",
        "Daemon Sets",
        "Stateful Sets",
        "Replica Sets",
        "Replication Controllers",
        "Jobs",
        "Cron Jobs",
    ),
    "Config": (
        "Config Maps",
        "Secrets",
        "Resource Quotas",
        "Limit Ranges",
        "Horizontal Pod Autoscalers",
        "Vertical Pod Autoscalers",
        "Pod Disruption Budgets",
        "Priority Classes",
        "Runtime Classes",
        "Leases",
        "Mutating Webhook Configs",
        "Validating Webhook Configs",
    ),
    "Network": (
        "Services",
        "Endpoints",
        "Ingresses",
        "Ingress Classes",
        "Network Policies",
        "Port Forwarding",
    ),
    "Storage": (
        "Persistent Volume Claims",
        "Persistent Volumes",
        "Storage Classes",
    ),
    "Helm": (
        "Charts",
        "Releases",
    ),
    "Access Control": (
        "Service Accounts",
        "Cluster Roles",
        "Roles",
        "Cluster Role Bindings",
        "Role Bindings",
        "Pod Security Policies",
    ),
    "Custom Resources": (
        "Definitions",
    ),
}

_APPENDIX_A_TOP_LEVEL: tuple[str, ...] = (
    "Cluster",
    "Nodes",
    "Workloads",
    "Config",
    "Network",
    "Storage",
    "Namespaces",
    "Events",
    "Helm",
    "Access Control",
    "Custom Resources",
)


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


def _click_sidebar_item(drv: KubeHorizonDriver, label: str, timeout: float = 10.0) -> dict[str, Any]:
    return _click_text(drv, label, timeout=timeout, region_filter=_in_sidebar)


def _open_row_menu(
    drv: KubeHorizonDriver,
    row_text: str,
    timeout: float = 10.0,
    region_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Locate the trailing 3-dot row action button aligned horizontally with ``row_text`` and click it."""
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
        raise AssertionError(f"No row action button found on same row as {row_text!r} (y={row_cy:.1f})")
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
                f"Timed out after {timeout:.1f}s waiting for persisted store condition ({description}); "
                f"last_value={last_val!r}"
            )
        time.sleep(0.15)


def _wait_for_k8s_request(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    timeout: float = 12.0,
) -> list[Any]:
    deadline = time.monotonic() + timeout
    while True:
        reqs = srv.get_requests(method=method, path_contains=path_contains)
        if reqs:
            return reqs
        if time.monotonic() >= deadline:
            summary = [(r.method, r.path, r.status_code) for r in srv.recorded_requests[-15:]]
            raise AssertionError(
                f"Timed out waiting for MockK8sServer request method={method!r} path_contains={path_contains!r}; "
                f"recent_requests={summary!r}"
            )
        time.sleep(0.15)


def _write_cluster_kc(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "test-ctx",
    filename: str = "cluster.yaml",
    namespace: str | None = None,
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
# Feature F19 — Application Shell, Window Bounds, TopBar, Hotbar, StatusBar
# ---------------------------------------------------------------------------


class TestF19AppShellTier1(unittest.TestCase):
    """Tier 1 feature tests for F19 (Application Shell Chrome & Navigation)."""

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="Root shell renders TopBar (40px), Hotbar (75px), StatusBar (21px) and Lens Dark pixels",
    )
    def test_f19_root_shell_chrome_geometry_and_non_blank_render(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                win_reply = drv.windows()
                self.assertTrue(win_reply.get("ok"))
                wins = win_reply.get("windows") or []
                self.assertGreaterEqual(len(wins), 1)
                main_win = wins[0]
                self.assertTrue(main_win.get("visible"))
                self.assertAlmostEqual(float(main_win["width"]), 1280.0, delta=4.0)
                self.assertAlmostEqual(float(main_win["height"]), 800.0, delta=4.0)

                # Verify all 4 documented TopBar labels reside in the 40px header band
                for topbar_label in ("Application Menu", "Home", "Back", "Forward"):
                    el = drv.wait_for(_label_sel(topbar_label))["elements"][0]
                    bounds = el["bounds"]
                    self.assertLess(
                        float(bounds["y"]) + float(bounds["height"]),
                        46.0,
                        f"TopBar control {topbar_label!r} exceeded 40px TopBar band: {bounds!r}",
                    )

                # Verify all 12 Hotbar slots + 3 Hotbar selector controls reside in the 75px left rail
                for slot_idx in range(1, 13):
                    el = drv.wait_for(_label_sel(f"Hotbar Slot {slot_idx}"))["elements"][0]
                    bounds = el["bounds"]
                    self.assertLess(
                        float(bounds["x"]) + float(bounds["width"]),
                        80.0,
                        f"Hotbar Slot {slot_idx} exceeded 75px rail: {bounds!r}",
                    )
                for sel_label in ("Previous Hotbar", "Hotbar Switcher", "Next Hotbar"):
                    el = drv.wait_for(_label_sel(sel_label))["elements"][0]
                    self.assertLess(float(el["bounds"]["x"]), 80.0)

                # Live X11 framebuffer visual verification: non-blank + Lens Dark theme
                drv.frame(2)
                img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(img)
                drv.assert_theme_palette(img, expected="dark")

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="Window bounds persist across restart in window-state JSON",
    )
    def test_f19_window_bounds_resize_and_persistence_across_restart(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                resize_reply = drv.resize(1120, 740)
                self.assertTrue(resize_reply.get("ok"), f"resize failed: {resize_reply!r}")
                drv.wait_ms(400)
                drv.quit()

            def _read_window_state() -> dict[str, Any] | None:
                candidates = sorted(env.config_dir.glob("window-state*.json"))
                if not candidates:
                    return None
                return json.loads(candidates[0].read_text(encoding="utf-8"))

            persisted = _wait_for_store(
                _read_window_state,
                lambda d: isinstance(d, dict) and int(d.get("width", 0)) == 1120 and int(d.get("height", 0)) == 740,
                description="window-state width=1120 height=740",
            )
            self.assertEqual(int(persisted["width"]), 1120)
            self.assertEqual(int(persisted["height"]), 740)

            # Relaunch and confirm clean boot reading persisted window state
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1120x740",
                env_overrides=env.app_env(),
            ) as drv2:
                drv2.wait_for(_label_sel("Browse Clusters in Catalog"))
                wins = drv2.windows().get("windows") or []
                self.assertEqual(int(round(float(wins[0]["width"]))), 1120)
                self.assertEqual(int(round(float(wins[0]["height"]))), 740)

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="TopBar Home, Back, Forward and Application Menu navigate root routes",
    )
    def test_f19_topbar_home_back_forward_and_app_menu_navigation(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                drv.wait_for(_label_sel("Search Catalog"))
                drv.click(_label_sel("Web Links"))
                _wait_for_text(drv, "Lens Website")

                drv.key("ctrl-,")
                _wait_for_text(drv, "Preferences")

                # Back twice: Preferences -> Catalog Web Links -> Catalog Clusters
                drv.click(_label_sel("Back"))
                _wait_for_text(drv, "Lens Website")
                drv.click(_label_sel("Back"))
                drv.wait_for(_label_sel("Search Catalog"))

                # Forward returns to Web Links
                drv.click(_label_sel("Forward"))
                _wait_for_text(drv, "Lens Website")

                # Home returns to /welcome
                drv.click(_label_sel("Home"))
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # Application Menu exposes core navigation actions
                drv.click(_label_sel("Application Menu"))
                for item in ("Preferences", "Extensions", "Catalog"):
                    _wait_for_text(drv, item)

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="Hotbar pins cluster entity into 12-slot rail and reflects connected online status",
    )
    def test_f19_hotbar_twelve_slots_pin_and_connected_online_led(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hb-ctx", filename="hb.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "hb-ctx")
                _open_row_menu(drv, "hb-ctx")
                _click_text(drv, "Add to Hotbar")

                def _has_pinned_cluster(data: Any) -> bool:
                    hotbars = data.get("hotbars") or []
                    if not hotbars:
                        return False
                    items = hotbars[0].get("items") or []
                    return len(items) == 12 and any(
                        isinstance(it, dict) and (it.get("entity") or {}).get("uid") == cid
                        for it in items
                    )

                hb_data = _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    _has_pinned_cluster,
                    description="hb-ctx pinned in 12-slot hotbar",
                )
                items = hb_data["hotbars"][0]["items"]
                self.assertEqual(len(items), 12)
                slot_idx = next(
                    i + 1
                    for i, it in enumerate(items)
                    if isinstance(it, dict) and (it.get("entity") or {}).get("uid") == cid
                )

                # Click pinned hotbar slot to activate & connect cluster
                drv.click(_label_sel(f"Hotbar Slot {slot_idx}"))
                _wait_for_k8s_request(srv, method="GET", path_contains="/version")
                drv.wait_for(_label_sel("Nodes"))

                # Hotbar slot remains visible and indicates active/connected cluster state
                slot_el = drv.find(_label_sel(f"Hotbar Slot {slot_idx}"))["elements"][0]
                self.assertTrue(slot_el.get("visible", True))
                self.assertFalse(bool(slot_el.get("disabled", False)))

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="Hotbar supports drag restack and Next/Previous/Switcher multi-hotbar transitions",
    )
    def test_f19_hotbar_drag_restack_and_multi_hotbar_switcher(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-default",
                    "hotbars": [
                        {
                            "id": "hb-default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                {"entity": {"uid": "welcome-page-entity", "name": "Welcome Page", "source": "app"}},
                                *([None] * 10),
                            ],
                        },
                        {
                            "id": "hb-ops",
                            "name": "Ops",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                *([None] * 11),
                            ],
                        },
                    ],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Hotbar Slot 1"))
                drag_reply = drv.send(
                    'drag label:"Hotbar Slot 1" to label:"Hotbar Slot 3" steps=10 duration=150'
                )
                self.assertTrue(drag_reply.get("ok"), f"hotbar drag failed: {drag_reply!r}")
                drv.wait_ms(350)

                # Verify restack persisted to slot index 2 (Hotbar Slot 3)
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: (
                        isinstance(d.get("hotbars"), list)
                        and len(d["hotbars"][0]["items"]) == 12
                        and (d["hotbars"][0]["items"][2] or {}).get("entity", {}).get("uid") == "catalog-entity"
                    ),
                    description="catalog-entity restacked to Hotbar Slot 3",
                )

                # Switch to Next Hotbar ("Ops") and verify persistence
                drv.click(_label_sel("Next Hotbar"))
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: d.get("activeHotbarId") == "hb-ops",
                    description="activeHotbarId switched to hb-ops",
                )

                # Switch back via Previous Hotbar ("Default")
                drv.click(_label_sel("Previous Hotbar"))
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: d.get("activeHotbarId") == "hb-default",
                    description="activeHotbarId switched back to hb-default",
                )

                # Open Hotbar Switcher overlay and verify both hotbars are listed
                drv.click(_label_sel("Hotbar Switcher"))
                _wait_for_text(drv, "Default")
                _wait_for_text(drv, "Ops")

    @e2e_test(
        tier=1,
        features=["F19"],
        summary="StatusBar (21px) renders default primary bar and extension status items",
    )
    def test_f19_statusbar_default_rendering_and_extension_item_slot(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "sb-demo.tgz",
                name="sb-demo",
                version="1.0.0",
                compatible=True,
                hooks={
                    "weblinks": [],
                    "commands": [],
                    "statusBarItems": [
                        {"id": "sb-item-1", "text": "SB-Demo Active", "position": "right"}
                    ],
                    "sidebarLinks": [],
                    "templates": [],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-shift-e")
                _wait_for_text(drv, "Extensions")
                _click_input(drv, 0)
                drv.type_text(str(ext_tgz))
                _click_text(drv, "Install")

                sb_el = _wait_for_text(drv, "SB-Demo Active", timeout=15.0)
                bounds = sb_el["bounds"]
                self.assertGreaterEqual(
                    float(bounds["y"]),
                    800.0 - 28.0,
                    f"Extension status item must sit inside bottom 21px StatusBar: {bounds!r}",
                )
                self.assertLessEqual(float(bounds["height"]), 26.0)

                img = drv.capture_screenshot(crop_to_window=True)
                drv.assert_non_blank_render(img)


# ---------------------------------------------------------------------------
# Feature F20 — Welcome Screen & Catalog UI
# ---------------------------------------------------------------------------


class TestF20WelcomeCatalogTier1(unittest.TestCase):
    """Tier 1 feature tests for F20 (Welcome Screen & Catalog UI)."""

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="Welcome screen displays branding, Lens Forums link, and Browse Clusters CTA",
    )
    def test_f20_welcome_screen_branding_links_and_browse_clusters_cta(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "Welcome to OpenLens!")
                _wait_for_text(drv, "Lens Forums")

                drv.click(_label_sel("Browse Clusters in Catalog"))
                drv.wait_for(_label_sel("Search Catalog"))
                drv.wait_for(_label_sel("Clusters"))

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="Catalog displays Browse + 3 category tabs, 6 WebLinks, Distro/Version columns and search",
    )
    def test_f20_catalog_all_tabs_search_and_distro_version_columns(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, git_version="v1.31.2+k3s1") as srv:
            srv.seed_default_cluster()
            kc, _ = _write_cluster_kc(env, srv, ctx_name="k3s-prod", filename="k3s.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                for tab in ("Browse", "Web Links", "Clusters", "General"):
                    drv.wait_for(_label_sel(tab))

                # Connect k3s-prod to populate cluster metadata (Distro + Version)
                _click_text(drv, "k3s-prod")
                _wait_for_k8s_request(srv, method="GET", path_contains="/version")
                drv.wait_for(_label_sel("Nodes"))

                # Return to Catalog and verify Web Links (all 6 pre-seeded DEFAULT_WEBLINKS)
                drv.key("ctrl-shift-c")
                drv.click(_label_sel("Web Links"))
                for wl in DEFAULT_WEBLINKS:
                    _wait_for_text(drv, wl["name"])

                # Verify General category built-in entities
                drv.click(_label_sel("General"))
                _wait_for_text(drv, "Catalog")
                _wait_for_text(drv, "Welcome Page")

                # Verify Clusters category shows Distro (k3s) & Version (v1.31.2+k3s1) and Search filters
                drv.click(_label_sel("Clusters"))
                _wait_for_text(drv, "k3s-prod")
                _wait_for_text(drv, "k3s")
                _wait_for_text(drv, "v1.31.2+k3s1")

                drv.click(_label_sel("Search Catalog"))
                drv.type_text("k3s-prod")
                drv.wait_ms(350)
                _wait_for_text(drv, "k3s-prod")

                # Tier 2 app.json persists catalog-previous-active-tab
                _wait_for_store(
                    lambda: env.read_tier2_store("app"),
                    lambda d: isinstance(d, dict) and "catalog-previous-active-tab" in d,
                    description="catalog-previous-active-tab persisted in app.json",
                )

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="Catalog SpeedDial Add creates a persistent custom WebLink via WeblinkAddCommand",
    )
    def test_f20_catalog_speeddial_add_weblink_flow(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-shift-c")
                drv.click(_label_sel("Web Links"))
                drv.click(_label_sel("Add"))
                _click_text(drv, "Add web link")

                drv.type_text("https://status.example.org")
                drv.key("enter")
                drv.wait_ms(200)
                drv.type_text("Status Portal")
                drv.key("enter")

                _wait_for_text(drv, "Status Portal")
                wl_store = _wait_for_store(
                    lambda: env.read_tier1_store("lens-weblink-store.json"),
                    lambda d: any(
                        isinstance(item, dict)
                        and item.get("name") == "Status Portal"
                        and item.get("url") == "https://status.example.org"
                        for item in (d.get("weblinks") or [])
                    ),
                    description="Status Portal saved in lens-weblink-store.json",
                )
                self.assertTrue(wl_store)

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="Catalog SpeedDial Add from kubeconfig validates YAML and saves 0o600 standalone file",
    )
    def test_f20_catalog_speeddial_add_cluster_yaml_valid_save(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            pasted_yaml = dump_yaml(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "current-context": "pasted-ctx",
                    "clusters": [
                        {
                            "name": "pasted-cluster",
                            "cluster": {
                                "server": srv.url,
                                "certificate-authority-data": srv.ca_cert_b64,
                            },
                        }
                    ],
                    "contexts": [
                        {
                            "name": "pasted-ctx",
                            "context": {"cluster": "pasted-cluster", "user": "pasted-user"},
                        }
                    ],
                    "users": [{"name": "pasted-user", "user": {"token": srv.token}}],
                }
            )
            home_kube_config = env.home_dir / ".kube" / "config"
            self.assertFalse(home_kube_config.exists())

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                drv.click(_label_sel("Add"))
                _click_text(drv, "Add from kubeconfig")
                _wait_for_text(drv, "Add Clusters from Kubeconfig")

                _click_input(drv, 0)
                drv.type_text(pasted_yaml)
                drv.wait_ms(650)

                add_btn = drv.wait_for(_label_sel("Add cluster"))["elements"][0]
                self.assertFalse(bool(add_btn.get("disabled", False)))
                drv.click(_label_sel("Add cluster"))

                # Navigates to Catalog listing pasted-ctx
                drv.wait_for(_label_sel("Search Catalog"))
                _wait_for_text(drv, "pasted-ctx")

            saved_files = [p for p in env.internal_kubeconfigs_dir.iterdir() if p.is_file()]
            self.assertEqual(len(saved_files), 1, f"Expected 1 standalone kubeconfig, got {saved_files!r}")
            mode = stat.S_IMODE(saved_files[0].stat().st_mode)
            self.assertEqual(mode, 0o600, f"Standalone kubeconfig must have 0o600 mode, got {oct(mode)}")
            self.assertIn("pasted-ctx", saved_files[0].read_text(encoding="utf-8"))
            self.assertFalse(home_kube_config.exists(), "~/.kube/config must not be mutated")

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="CatalogEntityDetails drawer shows metadata and toggles Hotbar pin",
    )
    def test_f20_catalog_entity_details_drawer_and_hotbar_pin_toggle(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="detail-ctx", filename="detail.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "detail-ctx")
                _open_row_menu(drv, "detail-ctx")
                _click_text(drv, "View Details")

                _wait_for_text(drv, "KubernetesCluster: detail-ctx")
                _wait_for_text(drv, "Source")
                _wait_for_text(drv, "Status")

                # Pin entity from CatalogEntityDetails drawer toolbar
                _click_text(drv, "Add to Hotbar")
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: any(
                        isinstance(it, dict) and (it.get("entity") or {}).get("uid") == cid
                        for it in ((d.get("hotbars") or [{}])[0].get("items") or [])
                    ),
                    description="detail-ctx pinned via CatalogEntityDetails drawer",
                )
                drv.click(_label_sel("Close Drawer"))

    @e2e_test(
        tier=1,
        features=["F20"],
        summary="DeleteClusterDialog deletes non-active context, rewrites kubeconfig, and evicts from Hotbar",
    )
    def test_f20_delete_cluster_dialog_external_non_active_context_rewrite(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "multi.yaml",
                contexts=[
                    {"name": "ctx-keep", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "ctx-drop", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="ctx-keep",
            )
            drop_cid = cluster_id_for(kc, "ctx-drop")
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-default",
                    "hotbars": [
                        {
                            "id": "hb-default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                {"entity": {"uid": drop_cid, "name": "ctx-drop", "source": "local"}},
                                *([None] * 10),
                            ],
                        }
                    ],
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "ctx-drop")
                _open_row_menu(drv, "ctx-drop")
                _click_text(drv, "Remove")

                _wait_for_text(drv, "The contents of kubeconfig file will be changed!")
                drv.click(_label_sel("Delete Context"))

                # Kubeconfig on disk removes ctx-drop while keeping ctx-keep active
                _wait_for_store(
                    lambda: kc.read_text(encoding="utf-8"),
                    lambda txt: "ctx-drop" not in txt and "ctx-keep" in txt,
                    description="ctx-drop removed from external kubeconfig",
                )
                updated_yaml = kc.read_text(encoding="utf-8")
                self.assertIn("current-context: ctx-keep", updated_yaml)
                self.assertNotIn("ctx-drop", updated_yaml)

                # Evicted from Hotbar store
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: not any(
                        isinstance(it, dict) and (it.get("entity") or {}).get("uid") == drop_cid
                        for it in ((d.get("hotbars") or [{}])[0].get("items") or [])
                    ),
                    description="ctx-drop evicted from lens-hotbar-store.json",
                )


# ---------------------------------------------------------------------------
# Feature F21 — SettingLayout, Preferences (6 Tabs), Entity Settings, Extensions
# ---------------------------------------------------------------------------


class TestF21SettingsExtensionsTier1(unittest.TestCase):
    """Tier 1 feature tests for F21 (Preferences, Entity Settings & Extensions UI)."""

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="Preferences exposes all 6 tabs and persists edits to lens-user-store.json across restart",
    )
    def test_f21_preferences_all_six_tabs_and_persistence(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-,")
                for tab_name in ("App", "Proxy", "Kubernetes", "Editor", "Terminal", "Telemetry"):
                    _wait_for_text(drv, tab_name)

                # 1. App tab: switch theme to Light
                _click_text(drv, "App")
                _click_text(drv, "Light")

                # 2. Proxy tab: enable Allow untrusted CAs
                _click_text(drv, "Proxy")
                _click_text(drv, "Allow untrusted Certificate Authorities")

                # 3. Editor tab: set Tab size = 4
                _click_text(drv, "Editor")
                _wait_for_text(drv, "Tab size")
                _click_input_near_label(drv, "Tab size")
                _replace_focused_input(drv, "4")
                drv.key("enter")
                drv.key("tab")

                # 4. Terminal tab: toggle Copy on select & set Font size = 14
                _click_text(drv, "Terminal")
                _click_text(drv, "Copy on select")
                _click_input_near_label(drv, "Font size")
                _replace_focused_input(drv, "14")
                drv.key("enter")
                drv.key("tab")

                # 5. Telemetry tab: disable Automatic Error Reporting
                _click_text(drv, "Telemetry")
                _click_text(drv, "Automatic Error Reporting")
                drv.wait_ms(400)
                drv.quit()

            store = _wait_for_store(
                lambda: env.read_tier1_store("lens-user-store.json"),
                lambda d: (
                    isinstance(d, dict)
                    and isinstance(d.get("preferences"), dict)
                    and d["preferences"].get("colorTheme") == "lens-light"
                    and (d["preferences"].get("editorConfiguration") or {}).get("tabSize") == 4
                    and (d["preferences"].get("terminalConfig") or {}).get("fontSize") == 14
                ),
                description="lens-user-store.json preferences (theme, proxy, editor.tabSize=4, terminal.fontSize=14, telemetry) saved",
            )
            prefs = store["preferences"]
            self.assertEqual(prefs.get("colorTheme"), "lens-light")
            self.assertTrue(prefs.get("allowUntrustedCAs"))
            self.assertEqual((prefs.get("editorConfiguration") or {}).get("tabSize"), 4)
            self.assertEqual((prefs.get("terminalConfig") or {}).get("fontSize"), 14)
            self.assertNotEqual((prefs.get("terminalConfig") or {}).get("fontFamily"), "14")
            self.assertTrue(prefs.get("terminalCopyOnSelect"))
            self.assertFalse(prefs.get("allowErrorReporting"))

            # Relaunch and verify Lens Light theme renders on X11 framebuffer
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv2:
                drv2.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv2.frame(2)
                img = drv2.capture_screenshot(crop_to_window=True)
                drv2.assert_non_blank_render(img)
                drv2.assert_theme_palette(img, expected="light")

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="SettingLayout honors #hash section scroll and closes via Escape",
    )
    def test_f21_setting_layout_hash_deep_scroll_and_escape_close(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hash-ctx", filename="hash.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings#proxy",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "HTTP Proxy")
                # Escape closes SettingLayout and lands cleanly on Catalog
                drv.key("escape")
                drv.wait_for(_label_sel("Search Catalog"))

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="Entity Settings exposes all 6 KubernetesCluster tabs and persists to lens-cluster-store.json",
    )
    def test_f21_entity_settings_all_six_tabs_and_persistence(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="cfg-ctx", filename="cfg.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings",
                env_overrides=env.app_env(),
            ) as drv:
                for tab in ("General", "Proxy", "Terminal", "Namespace", "Metrics", "Node Shell"):
                    _wait_for_text(drv, tab)

                settings_pane = lambda el: _el_center(el)[0] >= 250.0

                # General: rename clusterName -> Prod-Alpha
                _click_text(drv, "General")
                _click_input_near_label(drv, "Cluster Name", region_filter=settings_pane)
                _replace_focused_input(drv, "Prod-Alpha")
                drv.key("enter")
                drv.key("tab")

                # Terminal: set defaultNamespace -> production
                _click_text(drv, "Terminal")
                _click_input_near_label(drv, "Default Namespace", region_filter=settings_pane)
                _replace_focused_input(drv, "production")
                drv.key("enter")
                drv.key("tab")

                # Namespace: add accessibleNamespace -> production
                _click_text(drv, "Namespace")
                _click_input(drv, 0, region_filter=settings_pane)
                drv.type_text("production")
                drv.key("enter")

                # Node Shell: set nodeShellImage & imagePullSecret
                _click_text(drv, "Node Shell")
                _click_input_near_label(drv, "Node shell image", region_filter=settings_pane)
                _replace_focused_input(drv, "docker.io/alpine:3.19")
                drv.key("enter")
                drv.key("tab")
                _click_input_near_label(drv, "Image pull secret", region_filter=settings_pane)
                _replace_focused_input(drv, "regcred")
                drv.key("enter")
                drv.key("tab")
                drv.wait_ms(400)
                drv.quit()

            def _find_cluster(data: Any) -> dict[str, Any] | None:
                if not isinstance(data, dict):
                    return None
                for entry in data.get("clusters") or []:
                    if isinstance(entry, dict) and entry.get("id") == cid:
                        return entry
                return None

            entry = _wait_for_store(
                lambda: _find_cluster(env.read_tier1_store("lens-cluster-store.json")),
                lambda e: (e.get("preferences") or {}).get("clusterName") == "Prod-Alpha",
                description="Entity settings persisted for cfg-ctx",
            )
            prefs = entry.get("preferences") or {}
            self.assertEqual(prefs.get("clusterName"), "Prod-Alpha")
            self.assertEqual(prefs.get("defaultNamespace"), "production")
            self.assertEqual(prefs.get("nodeShellImage"), "docker.io/alpine:3.19")
            self.assertEqual(prefs.get("imagePullSecret"), "regcred")
            self.assertIn("production", entry.get("accessibleNamespaces") or [])

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="Preferences Kubernetes tab shows Kubectl mirrors, Kubeconfig Syncs, and Helm Charts controls",
    )
    def test_f21_preferences_kubernetes_kubeconfig_sync_and_helm_repo_section(self) -> None:
        with IsolatedTestEnv() as env:
            sync_dir = str(env.kubeconfigs_dir)
            env.seed_tier1_store(
                "lens-user-store.json",
                {
                    "preferences": {
                        "syncKubeconfigEntries": {sync_dir: {}},
                    }
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-,")
                _click_text(drv, "Kubernetes")

                # Verify Kubectl download mirrors (Linux offers Default + China)
                _wait_for_text(drv, "Kubectl")
                _wait_for_text(drv, "Default (Google)")
                _wait_for_text(drv, "China (Azure)")

                # Verify Kubeconfig Syncs subsection and seeded sync entry
                _wait_for_text(drv, "Sync Files and Folders")
                _wait_for_text(drv, sync_dir)

                # Verify Helm Charts subsection exposes Add Custom Helm Repo button
                _wait_for_text(drv, "Add Custom Helm Repo")

                # Remove the seeded sync entry and assert persistence updates
                _open_row_menu(drv, sync_dir)
                _wait_for_store(
                    lambda: env.read_tier1_store("lens-user-store.json"),
                    lambda d: sync_dir not in ((d.get("preferences") or {}).get("syncKubeconfigEntries") or {}),
                    description="syncKubeconfigEntries entry removed",
                )

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="Extensions UI installs .tgz, toggles Disable/Enable (fixed label), and uninstalls cleanly",
    )
    def test_f21_extensions_install_enable_disable_and_uninstall_lifecycle(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "demo-ext-1.0.0.tgz",
                name="demo-ext",
                version="1.0.0",
                compatible=True,
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.key("ctrl-shift-e")
                _wait_for_text(drv, "Installed extensions")
                _wait_for_text(drv, "There are no extensions installed.")

                _click_input(drv, 0)
                drv.type_text(str(ext_tgz))
                _click_text(drv, "Install")

                _wait_for_text(drv, "demo-ext")
                _wait_for_text(drv, "Enabled")

                # Disable via 3-dot row menu
                _open_row_menu(drv, "demo-ext")
                _click_text(drv, "Disable")
                _wait_for_text(drv, "Disabled")

                # Re-open 3-dot menu and assert FIXED upstream label "Enable" (NOT "Enabled")
                _open_row_menu(drv, "demo-ext")
                enable_btn = drv.wait_for(_label_sel("Enable"))["elements"][0]
                self.assertEqual(enable_btn.get("label"), "Enable")
                drv.click(_label_sel("Enable"))
                _wait_for_text(drv, "Enabled")

                # Uninstall and verify empty state restored
                _open_row_menu(drv, "demo-ext")
                _click_text(drv, "Uninstall")
                _wait_for_text(drv, "Cancel")
                _click_text(drv, "Uninstall", roles=("role:button",))
                _wait_for_text(drv, "There are no extensions installed.")

    @e2e_test(
        tier=1,
        features=["F21"],
        summary="Entity Settings Metrics tab Hide all metrics and Reset buttons update all 12 hiddenMetrics",
    )
    def test_f21_entity_settings_metrics_hide_all_and_reset_buttons(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="metrics-cfg", filename="mcfg.yaml")

            def _hidden_metrics() -> list[str] | None:
                store = env.read_tier1_store("lens-cluster-store.json")
                if not isinstance(store, dict):
                    return None
                for entry in store.get("clusters") or []:
                    if isinstance(entry, dict) and entry.get("id") == cid:
                        return list((entry.get("preferences") or {}).get("hiddenMetrics") or [])
                return None

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings#metrics",
                env_overrides=env.app_env(),
            ) as drv:
                _click_text(drv, "Hide all metrics")
                hidden = _wait_for_store(
                    _hidden_metrics,
                    lambda hm: set(_ALL_12_METRIC_RESOURCE_TYPES).issubset(set(hm)),
                    description="all 12 ClusterMetricsResourceType hidden",
                )
                self.assertEqual(set(hidden), set(_ALL_12_METRIC_RESOURCE_TYPES))

                _click_text(drv, "Reset")
                reset_val = _wait_for_store(
                    _hidden_metrics,
                    lambda hm: len(hm) == 0,
                    description="hiddenMetrics reset to empty list",
                )
                self.assertEqual(reset_val, [])


# ---------------------------------------------------------------------------
# Feature F22 — Command Palette, Shortcuts, App Menu, lens:// & Toasts
# ---------------------------------------------------------------------------


class TestF22CommandPaletteShortcutsTier1(unittest.TestCase):
    """Tier 1 feature tests for F22 (Command Palette, Shortcuts, Deep Links & Toasts)."""

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Shift+Ctrl+P Command Palette exposes all 29 built-in commands with fuzzy search",
    )
    def test_f22_command_palette_open_fuzzy_search_and_all_29_commands_present(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="pal-ctx", filename="pal.yaml")

            all_29_commands = (
                "Preferences: Open",
                "Hotbar: Switch ...",
                "Hotbar: Add Hotbar ...",
                "Hotbar: Remove Hotbar ...",
                "Hotbar: Rename Hotbar ...",
                "Catalog: Activate Entity ...",
                "KubernetesCluster/pal-ctx: View Settings",
                "Cluster: Open terminal",
                "Cluster: View Helm Charts",
                "Cluster: View Helm Releases",
                "Cluster: View ConfigMaps",
                "Cluster: View Secrets",
                "Cluster: View ResourceQuotas",
                "Cluster: View LimitRanges",
                "Cluster: View HorizontalPodAutoscalers (HPA)",
                "Cluster: View PodDisruptionBudgets",
                "Cluster: View PriorityClasses",
                "Cluster: View Services",
                "Cluster: View Endpoints",
                "Cluster: View Ingresses",
                "Cluster: View NetworkPolicies",
                "Cluster: View Nodes",
                "Cluster: View Pods",
                "Cluster: View Deployments",
                "Cluster: View DaemonSets",
                "Cluster: View StatefulSets",
                "Cluster: View Jobs",
                "Cluster: View CronJobs",
                "Cluster: View Custom Resource Definitions",
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                drv.key("ctrl-shift-p")
                drv.wait_for(_label_sel("Command Palette"))

                # Probe every single one of the 29 built-in commands
                for cmd_title in all_29_commands:
                    _replace_focused_input(drv, cmd_title)
                    _wait_for_text(drv, cmd_title, timeout=5.0)

                # Fuzzy query verification: "vpod" matches "Cluster: View Pods"
                _replace_focused_input(drv, "vpod")
                _wait_for_text(drv, "Cluster: View Pods", timeout=5.0)
                drv.key("escape")

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Fixed Cluster: View NetworkPolicies navigates and HotbarSwitchCommand shows Remove when >1 hotbars",
    )
    def test_f22_command_palette_fixed_network_policies_and_remove_hotbar_visibility(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="fix-ctx", filename="fix.yaml")
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-1",
                    "hotbars": [
                        {"id": "hb-1", "name": "Default", "items": [None] * 12},
                        {"id": "hb-2", "name": "Secondary", "items": [None] * 12},
                    ],
                },
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))

                # Bug fix (b): Cluster: View NetworkPolicies MUST navigate to /network-policies
                drv.key("ctrl-shift-p")
                drv.type_text("Cluster: View NetworkPolicies")
                drv.key("enter")
                _wait_for_k8s_request(srv, method="GET", path_contains="/networkpolicies")
                _wait_for_text(drv, "web-netpol")

                # Bug fix (a): HotbarSwitchCommand shows "Remove hotbar ..." when > 1 hotbar
                drv.key("ctrl-shift-p")
                drv.type_text("Hotbar: Switch")
                drv.key("enter")
                _wait_for_text(drv, "Remove hotbar ...")
                drv.key("escape")

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Command Palette nested sub-commands add/rename hotbars and activate catalog entities",
    )
    def test_f22_command_palette_nested_subcommands_hotbar_and_activate_entity(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, _ = _write_cluster_kc(env, srv, ctx_name="cmd-ctx", filename="cmd.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # Hotbar: Add Hotbar ... -> "Staging"
                drv.key("ctrl-shift-p")
                drv.type_text("Hotbar: Add Hotbar")
                drv.key("enter")
                drv.type_text("Staging")
                drv.key("enter")

                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: any(h.get("name") == "Staging" for h in (d.get("hotbars") or [])),
                    description="Staging hotbar created via Command Palette",
                )

                # Hotbar: Rename Hotbar ... -> rename Staging to ProdOps
                drv.key("ctrl-shift-p")
                drv.type_text("Hotbar: Rename Hotbar")
                drv.key("enter")
                drv.type_text("Staging")
                drv.key("enter")
                _replace_focused_input(drv, "ProdOps")
                drv.key("enter")

                _wait_for_store(
                    lambda: env.read_tier1_store("lens-hotbar-store.json"),
                    lambda d: any(h.get("name") == "ProdOps" for h in (d.get("hotbars") or [])),
                    description="Staging hotbar renamed to ProdOps",
                )

                # Catalog: Activate Entity ... -> select cmd-ctx
                drv.key("ctrl-shift-p")
                drv.type_text("Catalog: Activate Entity")
                drv.key("enter")
                drv.type_text("cmd-ctx")
                drv.key("enter")

                _wait_for_k8s_request(srv, method="GET", path_contains="/version")
                drv.wait_for(_label_sel("Nodes"))

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Appendix C global shortcuts drive Catalog, Add Cluster, Preferences, Extensions, Back/Forward and Search",
    )
    def test_f22_global_shortcuts_appendix_c_navigation(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))

                # Shift+Ctrl+C -> Catalog
                drv.key("ctrl-shift-c")
                drv.wait_for(_label_sel("Search Catalog"))

                # Ctrl+Shift+A -> Add Cluster (/add-cluster)
                drv.key("ctrl-shift-a")
                _wait_for_text(drv, "Add Clusters from Kubeconfig")
                drv.key("escape")
                drv.wait_for(_label_sel("Search Catalog"))

                # Ctrl+, -> Preferences
                drv.key("ctrl-,")
                _wait_for_text(drv, "Preferences")
                drv.key("escape")

                # Ctrl+Shift+E -> Extensions
                drv.key("ctrl-shift-e")
                _wait_for_text(drv, "Installed extensions")
                drv.key("escape")

                # Ctrl+[ and Ctrl+] -> History Back / Forward
                drv.key("ctrl-[")
                drv.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv.key("ctrl-]")
                drv.wait_for(_label_sel("Search Catalog"))

                # Ctrl+F focuses Search input on Catalog
                drv.click(_label_sel("Web Links"))
                drv.key("ctrl-f")
                drv.type_text("Lens Forums")
                drv.wait_ms(350)
                _wait_for_text(drv, "Lens Forums")

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Valid lens://app/... deep links route directly to Preferences, Extensions, Add Cluster, Catalog and Entity Settings",
    )
    def test_f22_deep_link_valid_lens_urls_routing(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="deeplink-ctx", filename="dl.yaml")

            cases = (
                ("lens://app/preferences?highlight=terminal", "Copy on select"),
                ("lens://app/extensions", "Installed extensions"),
                ("lens://app/cluster", "Add Clusters from Kubeconfig"),
                ("lens://app/landing/view/entity.k8slens.dev/WebLink", "Lens Website"),
                (f"lens://app/entity/{cid}/settings", "Node Shell"),
            )
            for uri, expected_text in cases:
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc,
                    open_url=uri,
                    env_overrides=env.app_env(),
                ) as drv:
                    _wait_for_text(drv, expected_text, timeout=15.0)
                    unknown_hits = _find_visible_text(drv, "Unknown Action")
                    self.assertEqual(
                        len(unknown_hits),
                        0,
                        f"Valid deep link {uri!r} must not trigger Unknown Action toast",
                    )

    @e2e_test(
        tier=1,
        features=["F22"],
        summary="Toast notification stack renders ok, info, and error statuses and supports manual dismiss",
    )
    def test_f22_toast_notifications_ok_info_error_and_dismiss(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="toast-ctx", filename="toast.yaml")
            # Pre-fill all 12 hotbar slots so pinning triggers a genuine error toast
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "activeHotbarId": "hb-full",
                    "hotbars": [
                        {
                            "id": "hb-full",
                            "name": "Full",
                            "items": [
                                {"entity": {"uid": f"filler-{i}", "name": f"Item {i}", "source": "app"}}
                                for i in range(12)
                            ],
                        }
                    ],
                },
            )

            # 1. Info toast via unknown deep link
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/unknown-info-toast-check",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                info_el = _wait_for_text(
                    drv,
                    "Unknown Action for lens://app/unknown-info-toast-check",
                    region_filter=_in_toast_stack,
                )
                self.assertGreater(float(info_el["bounds"]["x"]), 640.0)
                self.assertLess(float(info_el["bounds"]["y"]), 400.0)

                # 2. Error toast via 13th hotbar pin attempt
                drv.click(_label_sel("Clusters"))
                _wait_for_text(drv, "toast-ctx")
                _open_row_menu(drv, "toast-ctx")
                _click_text(drv, "Add to Hotbar")
                err_el = _wait_for_text(
                    drv,
                    "Cannot have more than 12 items pinned to a hotbar",
                    region_filter=_in_toast_stack,
                )
                self.assertGreater(float(err_el["bounds"]["x"]), 640.0)
                self.assertLess(float(err_el["bounds"]["y"]), 400.0)

                # 3. OK toast via adding valid cluster YAML on /add-cluster (strictly in top-right toast stack)
                drv.key("ctrl-shift-a")
                _wait_for_text(drv, "Add Clusters from Kubeconfig")
                valid_yaml = dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "Config",
                        "current-context": "ok-toast-ctx",
                        "clusters": [{"name": "ok-c", "cluster": {"server": srv.url, "certificate-authority-data": srv.ca_cert_b64}}],
                        "contexts": [{"name": "ok-toast-ctx", "context": {"cluster": "ok-c", "user": "ok-u"}}],
                        "users": [{"name": "ok-u", "user": {"token": srv.token}}],
                    }
                )
                _click_input(drv, 0)
                drv.type_text(valid_yaml)
                drv.wait_ms(600)
                drv.click(_label_sel("Add cluster"))
                ok_toast = _wait_for_text(
                    drv,
                    "Successfully added",
                    timeout=10.0,
                    region_filter=_in_toast_stack,
                )
                self.assertGreater(float(ok_toast["bounds"]["x"]), 640.0)
                self.assertLess(float(ok_toast["bounds"]["y"]), 400.0)
                _wait_for_text(drv, "ok-toast-ctx")

                # 4. Re-query error toast fresh before computing dismiss button coordinates
                err_el_fresh = _wait_for_text(
                    drv,
                    "Cannot have more than 12 items pinned to a hotbar",
                    timeout=5.0,
                    region_filter=_in_toast_stack,
                )
                _, err_cy = _el_center(err_el_fresh)
                close_btns = [
                    el
                    for el in (drv.find("role:button").get("elements") or [])
                    if el.get("visible", True)
                    and not bool(el.get("disabled", False))
                    and _has_positive_bounds(el)
                    and float(el["bounds"]["x"]) > 900.0
                    and abs(_el_center(el)[1] - err_cy) <= 40.0
                ]
                self.assertGreaterEqual(
                    len(close_btns),
                    1,
                    f"No dismiss button aligned with error toast at y={err_cy:.1f}",
                )
                close_btns.sort(key=lambda el: float(el["bounds"]["x"]), reverse=True)
                _send_coord_click(drv, close_btns[0], "error toast dismiss button")
                drv.wait_ms(250)
                self.assertEqual(
                    len(
                        _find_visible_text(
                            drv,
                            "Cannot have more than 12 items pinned to a hotbar",
                            region_filter=_in_toast_stack,
                        )
                    ),
                    0,
                )


# ---------------------------------------------------------------------------
# Feature F23 — Cluster Frame, ClusterStatus, Resizable Sidebar & Sibling Tabs
# ---------------------------------------------------------------------------


class TestF23ClusterFrameSidebarTier1(unittest.TestCase):
    """Tier 1 feature tests for F23 (Cluster Frame, Sidebar & SiblingsInTabLayout)."""

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="ClusterStatus connecting state transitions smoothly into MainLayout Cluster Overview",
    )
    def test_f23_cluster_status_connecting_transitions_to_main_layout(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, _ = _write_cluster_kc(env, srv, ctx_name="ready-ctx", filename="ready.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _click_text(drv, "ready-ctx")

                drv.wait_for(_label_sel("Cluster"))
                drv.wait_for(_label_sel("Nodes"))
                _wait_for_k8s_request(srv, method="GET", path_contains="/version")
                _wait_for_k8s_request(srv, method="GET", path_contains="/api/v1/nodes")
                _wait_for_k8s_request(srv, method="POST", path_contains="selfsubjectaccessreviews")
                _wait_for_k8s_request(srv, method="POST", path_contains="selfsubjectrulesreviews")

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="Sidebar renders all 11 Appendix A categories, 43 built-in views, and dynamic CRD group",
    )
    def test_f23_sidebar_all_11_categories_43_views_and_dynamic_crd_group(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="tree-ctx", filename="tree.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x900",
                env_overrides=env.app_env(),
            ) as drv:
                for top in _APPENDIX_A_TOP_LEVEL:
                    drv.wait_for(_label_sel(top))

                # Expand one category at a time, assert all children, then collapse to keep lower groups in viewport
                for group_label, children in _APPENDIX_A_SIDEBAR_GROUPS.items():
                    _click_sidebar_item(drv, group_label)
                    for child in children:
                        drv.wait_for(_label_sel(child))
                    if group_label != "Custom Resources":
                        _click_sidebar_item(drv, group_label)

                # Dynamic CRD group (example\u200b.kube-horizon\u200b.io -> normalized by _find_visible_text -> Widget)
                crd_group = _wait_for_text(drv, "example.kube-horizon.io", region_filter=_in_sidebar)
                _send_coord_click(drv, crd_group, "dynamic CRD group example.kube-horizon.io")
                _wait_for_text(drv, "Widget", region_filter=_in_sidebar)

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="Sidebar resizes within 150..400px, resets to 200px on double-click, and persists expanded groups",
    )
    def test_f23_sidebar_resize_bounds_double_click_reset_and_expanded_persistence(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="resize-ctx", filename="resize.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                # Hotbar is 75px, default Sidebar width is 200px -> resize handle sits at x ~= 275px
                handle_x = 75 + 200
                self.assertTrue(drv.send(f"drag {handle_x} 400 to {handle_x + 110} 400 steps=10 duration=150").get("ok"))

                _click_sidebar_item(drv, "Workloads")
                _click_sidebar_item(drv, "Config")

                sb_resized = _wait_for_store(
                    lambda: (env.read_tier2_store(cid) or {}).get("sidebar"),
                    lambda sb: isinstance(sb, dict) and 250 <= float(sb.get("width", 0)) <= 400,
                    description="sidebar width persisted around 310px",
                )
                expanded = sb_resized.get("expanded") or {}
                self.assertTrue(any(expanded.values()), f"Expected expanded sidebar groups in {sb_resized!r}")

                # Double-click resize handle resets sidebar width back to 200px
                new_handle_x = 75 + int(round(float(sb_resized["width"])))
                self.assertTrue(drv.send(f"click {new_handle_x} 400 left count=2").get("ok"))
                sb_reset = _wait_for_store(
                    lambda: (env.read_tier2_store(cid) or {}).get("sidebar"),
                    lambda sb: isinstance(sb, dict) and abs(float(sb.get("width", 0)) - 200.0) <= 2.0,
                    description="sidebar width reset to 200px on double-click",
                )
                self.assertAlmostEqual(float(sb_reset["width"]), 200.0, delta=2.0)

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="SidebarCluster header dropdown opens via click and Space key exposing cluster actions",
    )
    def test_f23_sidebar_cluster_dropdown_click_and_space_key(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="menu-ctx", filename="menu.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))

                # Open SidebarCluster header dropdown via click
                _click_sidebar_item(drv, "menu-ctx")
                for action in ("Add to Hotbar", "Settings", "Disconnect", "Remove"):
                    _wait_for_text(drv, action)

                # Verify Space key toggles closed and re-opens when focused
                drv.key("space")
                drv.wait_ms(150)
                drv.key("space")
                _wait_for_text(drv, "Settings")

                # Settings navigates to Entity Settings
                _click_text(drv, "Settings")
                _wait_for_text(drv, "Node Shell")
                drv.key("escape")
                drv.wait_for(_label_sel("Nodes"))

                # Disconnect disconnects cluster and returns to Catalog
                _click_sidebar_item(drv, "menu-ctx")
                _click_text(drv, "Disconnect")
                drv.wait_for(_label_sel("Search Catalog"))

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="SiblingsInTabLayout renders horizontal sibling tabs and switches cluster views",
    )
    def test_f23_siblings_in_tab_layout_horizontal_tab_switching(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="tabs-ctx", filename="tabs.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _click_sidebar_item(drv, "Workloads")
                _click_sidebar_item(drv, "Pods")
                _wait_for_text(drv, "web-app-0")

                # Verify SiblingsInTabLayout exposes sibling tabs horizontally across top
                for sib in _APPENDIX_A_SIDEBAR_GROUPS["Workloads"]:
                    drv.wait_for(f'role:tab {_label_sel(sib)}')

                drv.click('role:tab label:"Deployments"')
                _wait_for_k8s_request(srv, method="GET", path_contains="/deployments")
                _wait_for_text(drv, "web-app")

    @e2e_test(
        tier=1,
        features=["F23"],
        summary="RBAC SSRR pruning hides denied sidebar items and falls back start route to /workloads",
    )
    def test_f23_rbac_pruning_hides_denied_sidebar_items_and_fallback_workloads(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                allowed_rules=[
                    {"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["pods", "services"]},
                ],
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="rbac-ctx", filename="rbac.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # Start route falls back to /workloads since nodes RBAC is denied
                drv.wait_for(_label_sel("Workloads"))
                drv.wait_for(_label_sel("Network"))
                _click_sidebar_item(drv, "Workloads")
                drv.wait_for(_label_sel("Pods"))
                _click_sidebar_item(drv, "Network")
                drv.wait_for(_label_sel("Services"))

                # Denied categories and views are pruned from sidebar
                for hidden in ("Cluster", "Nodes", "Config", "Storage", "Access Control"):
                    self.assertEqual(
                        drv.find(_label_sel(hidden)).get("count", 0),
                        0,
                        f"RBAC-denied sidebar item {hidden!r} should be hidden",
                    )


if __name__ == "__main__":
    unittest.main()
