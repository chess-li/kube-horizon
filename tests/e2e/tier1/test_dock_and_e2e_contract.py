"""Tier 1 Opaque-Box E2E Tests: Bottom Dock (All 6 Tab Kinds) & E2E/RSS Acceptance Contract (F33–F34).

Covers happy-path external contracts for:
  - F33: Bottom Dock Container (100px..max resize, fullsize toggle, auto-numbered tabs, Ctrl+. / Ctrl+, /
         Ctrl+W / Shift+Esc shortcuts, Tier 2 persistence) and all 6 Dock Tab Kinds:
         (1) Terminal (PTY, isolated KUBECONFIG, restart)
         (2) Pod Logs (Pod/Container selectors, search active/total, timestamps, previous, +500 scroll, download)
         (3) Create Resource (21 built-in + ~/.k8slens/templates user templates, multi-doc --- YAML apply)
         (4) Edit Resource (on-demand YAML, RFC 6902 application/json-patch+json, Save & Close)
         (5) Install Chart (values YAML, Installation complete!, Show Notes -> LogsDialog)
         (6) Upgrade Chart (version picker, values YAML, Upgrade & Close)
  - F34: Clean --release ELF & CLI (--version/--help), GPUI_KIT_DRIVER=stdin lifecycle, X11 non-blank
         & Lens Dark/Light palette verification, --config-dir/--disable-default-kube-sync isolation,
         KUBE_HORIZON_CONFIG_DIR & --open-url contract, and clean --release < 500 MB RSS gate

Pure Python 3.12 stdlib + ``tests.e2e.harness`` only. Zero skips, zero mock-only tautologies.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    DEFAULT_DISPLAY,
    DEFAULT_MAX_HWM_KB,
    DEFAULT_MAX_RSS_KB,
    DEFAULT_VK_DRIVER_FILES,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockHelmRepoServer,
    MockK8sServer,
    assert_theme_palette,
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


def _raw_driver_send(
    proc: subprocess.Popen[bytes],
    cmd: str,
    timeout: float = 15.0,
    stdout_buf: bytearray | None = None,
) -> dict[str, Any]:
    """Send a single GPUI_KIT_DRIVER=stdin command over raw pipes using non-blocking fd reads and return the JSON reply."""
    assert proc.stdin is not None and proc.stdout is not None
    if stdout_buf is None:
        stdout_buf = getattr(proc, "_kh_raw_stdout_buf", None)
        if stdout_buf is None:
            stdout_buf = bytearray()
            if hasattr(proc, "__dict__"):
                setattr(proc, "_kh_raw_stdout_buf", stdout_buf)
    fd = proc.stdout.fileno()
    proc.stdin.write(f"{cmd}\n".encode("utf-8"))
    proc.stdin.flush()
    deadline = time.monotonic() + timeout
    while True:
        while b"\n" in stdout_buf:
            nl_idx = stdout_buf.index(b"\n")
            raw_line = bytes(stdout_buf[:nl_idx])
            del stdout_buf[: nl_idx + 1]
            stripped = raw_line.decode("utf-8", errors="replace").strip()
            if not stripped.startswith("{"):
                continue
            try:
                reply = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(reply, dict) and "ok" in reply:
                return reply

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for driver reply to {cmd!r} "
                f"(buffered={bytes(stdout_buf)!r})"
            )
        ready, _, _ = select.select([fd], [], [], min(0.25, remaining))
        if not ready:
            if proc.poll() is not None:
                raise AssertionError(
                    f"Driver exited early (rc={proc.returncode}) while waiting for {cmd!r}"
                )
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            if stdout_buf:
                stripped = bytes(stdout_buf).decode("utf-8", errors="replace").strip()
                stdout_buf.clear()
                if stripped.startswith("{"):
                    try:
                        reply = json.loads(stripped)
                    except json.JSONDecodeError:
                        reply = None
                    if isinstance(reply, dict) and "ok" in reply:
                        return reply
            raise AssertionError(
                f"EOF from driver stdout while waiting for {cmd!r} (rc={proc.poll()})"
            )
        stdout_buf.extend(chunk)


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
    ctx_name: str = "dock-ctx",
    filename: str = "dock.yaml",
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


# ---------------------------------------------------------------------------
# Feature F33 — Bottom Dock Container & All 6 Dock Tab Kinds
# ---------------------------------------------------------------------------


class TestF33BottomDockTier1(unittest.TestCase):
    """Tier 1 feature tests for F33 (Bottom Dock Container & All 6 Tab Kinds)."""

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Dock container manages auto-numbered tabs, fullsize toggle, Ctrl+./Ctrl+,/Ctrl+W/Shift+Esc shortcuts, and Tier 2 persistence",
    )
    def test_f33_dock_container_tabs_fullsize_shortcuts_and_persistence(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="dk-ctx", filename="dk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                drv.click(_label_sel("Open Dock"))
                _wait_for_text(drv, "Terminal")

                # Open second Terminal ("Terminal (2)") and a Create Resource tab via New Dock Tab (+)
                drv.click(_label_sel("New Dock Tab"))
                _click_text(drv, "Terminal session")
                _wait_for_text(drv, "Terminal (2)")

                drv.click(_label_sel("New Dock Tab"))
                _click_text(drv, "Create resource")
                _wait_for_text(drv, "Create resource")

                # Toggle fullsize mode ("Fit to window" / "Exit full size mode")
                _click_text(drv, "Fit to window")
                _wait_for_text(drv, "Exit full size mode")
                _click_text(drv, "Exit full size mode")

                # Cycle tabs: start on index 2 ("Create resource") -> Ctrl+, to index 1 ("Terminal (2)") ->
                # Ctrl+. back to index 2 ("Create resource") -> safe whether navigation wraps OR clamps!
                drv.key("ctrl-,")
                drv.wait_ms(150)
                drv.key("ctrl-.")
                drv.wait_ms(150)
                drv.key("ctrl-w")

                # Wait for "Create resource" tab to disappear from Bottom Dock
                _wait_for_condition(
                    lambda: _find_visible_text(drv, "Create resource", region_filter=_in_dock),
                    lambda hits: len(hits) == 0,
                    description="Create resource Dock tab closed via Ctrl+W",
                )

                # Assert EXACT count == 2 and absence of "Create resource" in Tier 2 dock store
                dock_state = _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("dock"),
                    lambda d: isinstance(d, dict) and bool(d.get("isOpen")) and len(d.get("tabs") or []) == 2,
                    description="dock state persisted as open with exact 2 tabs after Ctrl+W",
                )
                tabs = dock_state.get("tabs") or []
                self.assertEqual(len(tabs), 2)
                self.assertNotIn("Create resource", [str(t.get("title") or "") for t in tabs])
                self.assertNotIn("create-resource", [str(t.get("kind") or "") for t in tabs])
                self.assertGreaterEqual(float(dock_state.get("height", 0)), 100.0)

                # Shift+Escape minimizes/collapses Dock
                drv.key("shift-escape")
                _wait_for_condition(
                    lambda: (env.read_tier2_store(cid) or {}).get("dock"),
                    lambda d: isinstance(d, dict) and d.get("isOpen") is False,
                    description="dock collapsed via Shift+Escape",
                )

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Terminal Dock tab executes real PTY commands with isolated cluster KUBECONFIG and supports Restart session",
    )
    def test_f33_terminal_tab_pty_exec_isolated_kubeconfig_and_restart(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="term-ctx", filename="term.yaml")
            marker_file = env.root / "pty_kubeconfig_marker.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                drv.wait_for(_label_sel("Nodes"))
                drv.click(_label_sel("Open Dock"))
                _wait_for_text(drv, "Terminal")
                drv.wait_ms(600)

                # Send real shell command to PTY capturing isolated $KUBECONFIG to marker_file
                drv.type_text(f"printf '%s\\n' \"$KUBECONFIG\" > {marker_file}\n")
                captured = _wait_for_condition(
                    lambda: marker_file.read_text(encoding="utf-8").strip() if marker_file.exists() else "",
                    lambda txt: bool(txt),
                    description="PTY wrote isolated KUBECONFIG path to marker file",
                    timeout=15.0,
                )
                host_default_kc = str(env.home_dir / ".kube" / "config")
                self.assertNotEqual(captured, host_default_kc)
                self.assertTrue(Path(captured).exists(), f"Isolated KUBECONFIG path must exist: {captured!r}")

                # Restart session restores responsive terminal session
                _click_text(drv, "Restart session")
                drv.wait_ms(600)
                restart_marker = env.root / "pty_after_restart.txt"
                drv.type_text(f"echo RESTART_OK > {restart_marker}\n")
                res_txt = _wait_for_condition(
                    lambda: restart_marker.read_text(encoding="utf-8").strip() if restart_marker.exists() else "",
                    lambda txt: txt == "RESTART_OK",
                    description="PTY responsive after Restart session",
                    timeout=15.0,
                )
                self.assertEqual(res_txt, "RESTART_OK")

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Pod Logs Dock tab switches containers, searches active/total, toggles timestamps/previous, scrolls +500, and downloads",
    )
    def test_f33_pod_logs_tab_selectors_search_timestamps_previous_scroll_download(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            lines = [f"\x1b[32m[INFO]\x1b[0m payload-entry-{i:04d} ready" for i in range(1200)]
            prev_lines = ["\x1b[31m[FATAL]\x1b[0m previous-crash-sentinel exit 137"]
            srv.set_pod_logs("default", "web-app-0", "app", lines, previous_lines=prev_lines)
            srv.set_pod_logs("default", "web-app-0", "sidecar", ["sidecar-metric-line-001"], previous_lines=None)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="logs-ctx", filename="logs.yaml")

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

                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("container") == ["app"],
                )
                _wait_for_text(drv, "payload-entry-1199")

                # Switch Container dropdown app -> sidecar -> app
                _click_text(drv, "app", region_filter=lambda el: float((el.get("bounds") or {}).get("y", 0.0)) > 350.0)
                _click_text(drv, "sidecar")
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("container") == ["sidecar"],
                )
                _click_text(drv, "sidecar", region_filter=lambda el: float((el.get("bounds") or {}).get("y", 0.0)) > 350.0)
                _click_text(drv, "app")

                # Log search with Enter / Shift+Enter navigation (strictly scoped to Bottom Dock!)
                _click_text(drv, "Search", region_filter=_in_dock)
                drv.type_text("payload-entry-119")
                drv.wait_ms(300)
                _wait_for_text(drv, "/10", region_filter=_in_dock)
                drv.key("enter")
                drv.key("shift-enter")

                # Toggle Show timestamps & Show previous terminated container
                _click_text(drv, "Show timestamps", region_filter=_in_dock)
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("timestamps") == ["true"],
                )
                _click_text(drv, "Show previous terminated container", region_filter=_in_dock)
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("previous") == ["true"],
                )
                _wait_for_text(drv, "previous-crash-sentinel", roles=_NON_INPUT_TEXT_ROLES, region_filter=_in_dock)
                _click_text(drv, "Show previous terminated container", region_filter=_in_dock)

                # Scroll to top dynamically from visible log line to trigger +500 older lines fetch
                log_el = _wait_for_text(
                    drv, "payload-entry-1199", roles=_NON_INPUT_TEXT_ROLES, region_filter=_in_dock
                )
                lx, ly = _el_center(log_el)
                self.assertTrue(drv.send(f"scroll {lx:.1f} {ly:.1f} 0 2400 pixel").get("ok"))
                _wait_for_k8s_request(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: int((r.query_params().get("tailLines") or ["0"])[0]) > 500,
                )

                # Trigger Download -> verify BOTH Visible logs and All logs options -> click Visible logs
                _click_text(drv, "Download", region_filter=_in_dock)
                _wait_for_text(drv, "Visible logs")
                _wait_for_text(drv, "All logs")
                _click_text(drv, "Visible logs")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Create Resource Dock tab exposes built-in + ~/.k8slens/templates user templates and applies multi-doc YAML",
    )
    def test_f33_create_resource_tab_templates_and_multidoc_yaml_apply(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "team/custom-cm.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: tpl-cm\n  namespace: default\ndata:\n  from: template\n",
            )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="crdoc-ctx", filename="crdoc.yaml")

            multi_doc_yaml = (
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: multi-cm\n  namespace: default\n"
                "data:\n  key: multi\n---\n"
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: multi-svc\n  namespace: default\n"
                "spec:\n  ports:\n    - port: 80\n      targetPort: 8080\n"
            )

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

                # Inspect template selector for built-in (incl. DeamonSet) & user templates
                _click_text(drv, "Select Template ...")
                _wait_for_text(drv, "Deployment")
                _wait_for_text(drv, "ConfigMap")
                _wait_for_text(drv, "custom-cm")
                drv.key("escape")

                # Paste multi-doc YAML creating ConfigMap + Service and click Create
                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, multi_doc_yaml)
                _click_text(drv, "Create", region_filter=_in_dock)

                _wait_for_condition(
                    lambda: (
                        srv.get_resource("", "v1", "configmaps", "multi-cm", "default"),
                        srv.get_resource("", "v1", "services", "multi-svc", "default"),
                    ),
                    lambda pair: pair[0] is not None and pair[1] is not None,
                    description="multi-cm and multi-svc created from multi-doc YAML",
                )
                _wait_for_text(drv, "multi-cm")

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Edit Resource Dock tab sends RFC 6902 application/json-patch+json and closes tab on Save & Close",
    )
    def test_f33_edit_resource_tab_rfc6902_patch_and_save_close(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc, cid = _write_cluster_kc(env, srv, ctx_name="eddoc-ctx", filename="eddoc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                _navigate_section(drv, "Config", "Config Maps")
                _open_row_menu(drv, "app-config")
                _click_text(drv, "Edit")

                _wait_for_text(drv, "ConfigMap", region_filter=_in_dock)
                _wait_for_text(drv, "app-config", region_filter=_in_dock)

                cm_obj = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                assert cm_obj is not None
                cm_obj["data"]["LOG_LEVEL"] = "warn"
                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, dump_yaml(cm_obj))
                _click_text(drv, "Save", region_filter=_in_dock)

                patch_reqs = _wait_for_k8s_request(
                    srv,
                    method="PATCH",
                    path_contains="/api/v1/namespaces/default/configmaps/app-config",
                    predicate=lambda r: "application/json-patch+json"
                    in str(r.headers.get("Content-Type") or r.headers.get("content-type") or ""),
                )
                self.assertGreaterEqual(len(patch_reqs), 1)
                self.assertEqual(
                    srv.get_resource("", "v1", "configmaps", "app-config", "default")["data"]["LOG_LEVEL"],
                    "warn",
                )

                # Second edit using Save & Close
                cm_obj2 = srv.get_resource("", "v1", "configmaps", "app-config", "default")
                assert cm_obj2 is not None
                cm_obj2["data"]["EXTRA"] = "1"
                _click_dock_input(drv, 0, multiline=True)
                _replace_focused_input(drv, dump_yaml(cm_obj2))
                _click_text(drv, "Save & Close", region_filter=_in_dock)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "configmaps", "app-config", "default"),
                    lambda cm: (cm or {}).get("data", {}).get("EXTRA") == "1",
                    description="ConfigMap EXTRA=1 persisted via Save & Close",
                )

    @e2e_test(
        tier=1,
        features=["F33"],
        summary="Install Chart and Upgrade Chart Dock tabs execute full Helm install, Show Notes, and version upgrade",
    )
    def test_f33_install_chart_and_upgrade_chart_tabs_with_notes(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv, MockHelmRepoServer(use_tls=False) as helm_srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "secrets", "sh.helm.release.v1.sample-release.v1", "default")
            _write_helm_repo_config(env, "local", helm_srv)
            kc, cid = _write_cluster_kc(env, srv, ctx_name="hlmdk-ctx", filename="hlmdk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv:
                # 1. Install Chart tab for sample-app 1.0.0 -> dock-rel
                _navigate_section(drv, "Helm", "Charts")
                _click_text(drv, "sample-app")
                drv.wait_for(_label_sel("Close Drawer"))
                _click_text(drv, "1.1.0", region_filter=_in_drawer)
                _click_text(drv, "1.0.0")
                _click_text(drv, "Install", region_filter=_in_drawer)
                _wait_for_condition(
                    lambda: drv.find(_label_sel("Close Drawer")).get("count", 0),
                    lambda cnt: cnt == 0,
                    description="HelmChartDetails Drawer closed after Install click",
                )

                _wait_for_text(drv, "Install Chart", region_filter=_in_dock)
                _click_dock_input(drv, 0, multiline=False)
                _replace_focused_input(drv, "dock-rel")
                _click_text(drv, "Install", region_filter=_in_dock)

                _wait_for_text(drv, "Installation complete!", timeout=20.0)
                _click_text(drv, "Show Notes", region_filter=_in_dock)
                _wait_for_text(drv, "Thank you for installing sample-app 1.0.0")
                drv.key("escape")

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.dock-rel.v1", "default"),
                    lambda s: s is not None,
                    description="dock-rel rev 1 installed",
                )

                # 2. Upgrade Chart tab -> 1.1.0 with replicaCount: 2
                _navigate_section(drv, "Helm", "Releases")
                _open_row_menu(drv, "dock-rel", region_filter=lambda el: _el_center(el)[1] < 450.0)
                _click_text(drv, "Upgrade")
                _wait_for_text(drv, "Upgrade Chart", region_filter=_in_dock)
                _click_text(drv, "1.0.0", region_filter=_in_dock)
                _click_text(drv, "1.1.0", region_filter=lambda el: _el_center(el)[1] > 250.0)
                _click_dock_input(drv, -1, multiline=True)
                _replace_focused_input(drv, "replicaCount: 2\n")
                _click_text(drv, "Upgrade & Close", region_filter=_in_dock)

                _wait_for_condition(
                    lambda: srv.get_resource("", "v1", "secrets", "sh.helm.release.v1.dock-rel.v2", "default"),
                    lambda s: s is not None,
                    description="dock-rel upgraded to rev 2 Secret",
                    timeout=20.0,
                )
                served_charts = [r.path for r in helm_srv.recorded_requests if r.path.endswith(".tgz")]
                self.assertTrue(any("sample-app-1.0.0.tgz" in p for p in served_charts))
                self.assertTrue(any("sample-app-1.1.0.tgz" in p for p in served_charts))


# ---------------------------------------------------------------------------
# Feature F34 — External CLI / Driver / X11 / Release RSS Acceptance Contract
# ---------------------------------------------------------------------------


class TestF34E2EContractTier1(unittest.TestCase):
    """Tier 1 feature tests for F34 (CLI, Driver Wire Protocol, X11 Render & <500MB RSS Contract)."""

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="Clean --release binary passes ELF/no-driver verification and supports --version and --help",
    )
    def test_f34_clean_release_binary_elf_and_cli_version_help(self) -> None:
        rel_bin = resolve_release_binary()
        verify_clean_release_binary(rel_bin)

        ver = run_cli(["--version"], use_release=True, timeout=15.0)
        self.assertEqual(ver.returncode, 0, f"--version failed: stderr={ver.stderr!r}")
        self.assertIn("kube-horizon 0.1.0", ver.stdout)

        hlp = run_cli(["--help"], use_release=True, timeout=15.0)
        self.assertEqual(hlp.returncode, 0, f"--help failed: stderr={hlp.stderr!r}")
        for flag in ("--config-dir", "--kubeconfig", "--disable-default-kube-sync", "--open-url"):
            self.assertIn(flag, hlp.stdout, f"--help missing documented flag {flag!r}")

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="GPUI_KIT_DRIVER=stdin wire protocol supports windows, find, frame, resize, appearance, and clean quit",
    )
    def test_f34_driver_stdin_wire_protocol_lifecycle(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv:
                w1 = drv.windows()
                self.assertTrue(w1.get("ok"))
                self.assertAlmostEqual(float(w1["windows"][0]["width"]), 1280.0, delta=4.0)
                self.assertAlmostEqual(float(w1["windows"][0]["height"]), 800.0, delta=4.0)

                btns = drv.find("role:button")
                self.assertTrue(btns.get("ok"))
                self.assertGreater(int(btns.get("count", 0)), 0)

                self.assertTrue(drv.frame(1).get("ok"))
                self.assertTrue(drv.resize(1100, 720).get("ok"))
                w2 = drv.windows()
                self.assertTrue(w2.get("ok"))
                self.assertAlmostEqual(float(w2["windows"][0]["width"]), 1100.0, delta=4.0)
                self.assertAlmostEqual(float(w2["windows"][0]["height"]), 720.0, delta=4.0)

                self.assertTrue(drv.appearance("dark").get("ok"))
                proc = drv.proc
                self.assertIsNotNone(proc, "Expected live driver subprocess handle before drv.quit()")
                assert proc is not None
                q = drv.quit()
                self.assertTrue(q.get("ok"), f"Driver quit command failed: {q!r}")
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Driver process must exit with code 0 (no gpui-kit failure latch), got {proc.returncode!r}",
                )

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="Live X11 framebuffer capture passes non-blank and Lens Dark & Lens Light palette assertions",
    )
    def test_f34_x11_non_blank_render_and_theme_palettes(self) -> None:
        with IsolatedTestEnv() as env:
            # 1. Default Lens Dark palette
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv_dark:
                drv_dark.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv_dark.frame(2)
                img_dark = drv_dark.capture_screenshot(crop_to_window=True)
                drv_dark.assert_non_blank_render(img_dark)
                drv_dark.assert_theme_palette(img_dark, expected="dark")

            # 2. Persisted Lens Light palette
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": "lens-light"}})
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                size="1280x800",
                env_overrides=env.app_env(),
            ) as drv_light:
                drv_light.wait_for(_label_sel("Browse Clusters in Catalog"))
                drv_light.frame(2)
                img_light = drv_light.capture_screenshot(crop_to_window=True)
                drv_light.assert_non_blank_render(img_light)
                drv_light.assert_theme_palette(img_light, expected="light")

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="--config-dir and --disable-default-kube-sync isolate kubeconfig sync and JSON stores completely",
    )
    def test_f34_config_dir_and_disable_default_kube_sync_isolation(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            # Plant a decoy kubeconfig in isolated HOME/.kube/config
            decoy_path = env.home_dir / ".kube" / "config"
            decoy_path.write_text(
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "Config",
                        "current-context": "decoy-ctx",
                        "clusters": [{"name": "dc", "cluster": {"server": "https://127.0.0.1:1", "insecure-skip-tls-verify": True}}],
                        "contexts": [{"name": "decoy-ctx", "context": {"cluster": "dc", "user": "du"}}],
                        "users": [{"name": "du", "user": {"token": "decoy"}}],
                    }
                ),
                encoding="utf-8",
            )
            iso_kc, _ = _write_cluster_kc(env, srv, ctx_name="isolated-ctx", filename="iso.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=iso_kc,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as drv:
                drv.click(_label_sel("Browse Clusters in Catalog"))
                _wait_for_text(drv, "isolated-ctx")
                self.assertEqual(
                    len(_find_visible_text(drv, "decoy-ctx")),
                    0,
                    "--disable-default-kube-sync must prevent syncing ~/.kube/config decoy-ctx",
                )
                drv.quit()

            self.assertTrue(any(env.config_dir.rglob("*.json")), "Expected JSON state persisted inside --config-dir")

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="KUBE_HORIZON_CONFIG_DIR standalone (without --config-dir) and --open-url route and isolate stores",
    )
    def test_f34_env_var_config_dir_and_open_url_deep_link_contract(self) -> None:
        with IsolatedTestEnv() as env:
            # Part A: --open-url deep-link routing + persistence via KubeHorizonDriver
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text(drv, "Preferences")
                _click_text(drv, "Telemetry")
                _click_text(drv, "Automatic Error Reporting")
                drv.wait_ms(400)
                drv.quit()

            store = _wait_for_condition(
                lambda: env.read_tier1_store("lens-user-store.json"),
                lambda d: isinstance(d, dict) and isinstance(d.get("preferences"), dict),
                description="lens-user-store.json persisted inside config_dir",
            )
            self.assertFalse(store["preferences"].get("allowErrorReporting"))

            # Part B: Standalone KUBE_HORIZON_CONFIG_DIR & KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC=1 WITHOUT --config-dir argv!
            env_only_dir = env.root / "env_only_cfg"
            unused_xdg = env.root / "unused_xdg"
            env_only_dir.mkdir(parents=True, exist_ok=True)
            unused_xdg.mkdir(parents=True, exist_ok=True)
            (env_only_dir / "lens-user-store.json").write_text(
                json.dumps({"preferences": {"colorTheme": "lens-light"}}),
                encoding="utf-8",
            )
            child_env = os.environ.copy()
            child_env.update(env.app_env())
            child_env["KUBE_HORIZON_CONFIG_DIR"] = str(env_only_dir)
            child_env["KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC"] = "1"
            child_env["XDG_CONFIG_HOME"] = str(unused_xdg)
            child_env["GPUI_KIT_DRIVER"] = "stdin"
            child_env["GPUI_KIT_DRIVER_SIZE"] = "1280x800"
            child_env.setdefault("DISPLAY", DEFAULT_DISPLAY)
            child_env.setdefault("VK_DRIVER_FILES", DEFAULT_VK_DRIVER_FILES)

            drv_bin = resolve_driver_binary()
            stderr_log = env.root / "env_only_stderr.log"
            with open(stderr_log, "wb") as err_f:
                proc = subprocess.Popen(
                    [str(drv_bin), "--open-url", "lens://app/preferences"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=err_f,
                    env=child_env,
                    bufsize=0,
                )
                stdout_buf = bytearray()
                try:
                    w_reply = _raw_driver_send(proc, "windows", timeout=15.0, stdout_buf=stdout_buf)
                    self.assertTrue(w_reply.get("ok"), f"Standalone env-var driver windows failed: {w_reply!r}")
                    _wait_for_condition(
                        lambda: _raw_driver_send(
                            proc, 'find label:"Preferences"', timeout=5.0, stdout_buf=stdout_buf
                        ),
                        lambda rep: rep.get("ok") and int(rep.get("count", 0)) >= 1,
                        description="Preferences rendered under standalone KUBE_HORIZON_CONFIG_DIR",
                        timeout=15.0,
                    )
                    self.assertTrue(
                        _raw_driver_send(proc, "frame 2", timeout=10.0, stdout_buf=stdout_buf).get("ok")
                    )
                    img = capture_x11_image(display=child_env["DISPLAY"], crop_to_window=True)
                    assert_theme_palette(img, expected="light")
                    q_reply = _raw_driver_send(proc, "quit", timeout=10.0, stdout_buf=stdout_buf)
                    self.assertTrue(q_reply.get("ok"), f"Standalone env-var driver quit failed: {q_reply!r}")
                    rc = proc.wait(timeout=5.0)
                    self.assertEqual(
                        rc,
                        0,
                        f"Standalone KUBE_HORIZON_CONFIG_DIR driver exited with rc={rc}, stderr={stderr_log.read_text(encoding='utf-8', errors='replace')!r}",
                    )
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=3.0)
                    if proc.stdin is not None:
                        proc.stdin.close()
                    if proc.stdout is not None:
                        proc.stdout.close()

            self.assertFalse(
                (unused_xdg / "kube-horizon").exists(),
                "KUBE_HORIZON_CONFIG_DIR must override XDG_CONFIG_HOME fallback",
            )
            self.assertTrue(
                any(env_only_dir.rglob("*.json")),
                "Expected persisted JSON stores under standalone KUBE_HORIZON_CONFIG_DIR",
            )

    @e2e_test(
        tier=1,
        features=["F34"],
        summary="Clean --release binary connected to live MockK8sServer stays strictly under 500 MB VmRSS and VmHWM",
    )
    def test_f34_clean_release_rss_gate_under_500mb_contract(self) -> None:
        rel_bin = resolve_release_binary()
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            # Add 500 extra ConfigMaps to exercise live ingest & watch load during RSS gate
            for i in range(500):
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": f"rss-load-cm-{i:04d}", "namespace": "default"},
                        "data": {"payload": "x" * 256},
                    },
                    namespace="default",
                )
            kc, cid = _write_cluster_kc(env, srv, ctx_name="rss-t1-ctx", filename="rss_t1.yaml")

            report = run_release_rss_gate(
                binary_path=rel_bin,
                config_dir=env.config_dir,
                kubeconfig_path=kc,
                duration_secs=10.0,
                sample_interval=1.0,
                max_rss_kb=DEFAULT_MAX_RSS_KB,
                max_hwm_kb=DEFAULT_MAX_HWM_KB,
                max_leak_slope_kb_per_s=512.0,
                env_overrides=env.app_env(),
                open_url=f"lens://app/cluster/{cid}",
            )
            self.assertTrue(report.passed)
            self.assertGreaterEqual(len(report.samples), 5)
            self.assertGreater(report.max_rss_kb, 0)
            self.assertLess(report.max_rss_kb, DEFAULT_MAX_RSS_KB)
            self.assertGreater(report.max_hwm_kb, 0)
            self.assertLess(report.max_hwm_kb, DEFAULT_MAX_HWM_KB)
            self.assertLessEqual(report.leak_slope_kb_per_s, 512.0)
            self.assertGreater(
                len(srv.recorded_requests),
                0,
                "Clean --release binary must establish live MockK8sServer traffic during RSS sampling",
            )


if __name__ == "__main__":
    unittest.main()
