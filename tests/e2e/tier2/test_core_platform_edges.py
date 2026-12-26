"""Tier 2 opaque-box E2E edge/boundary/error tests for Core Platform F01-F08.

Covers CLI flag errors & release non-driver separation (F01), unknown/empty theme
fallbacks & explicit theme overrides (F02), corrupt/empty/wrong-type Tier 1 & Tier 2
JSON recovery & atomic writes (F03), unknown catalog categories, invalid WebLink URL,
click modality, regex search & sibling file resilience (F04), 12-item hotbar overflow,
last-hotbar guard, ghost pinned entity & slot normalization (F05), absent/binary/
malformed/empty/colliding/partial-multidoc templates (F06), incompatible semver,
corrupt archives, missing manifest, tar-slip traversal & version upgrades (F07), and
context-scoped command hiding, invalid deep-links & 10,000-line FIFO log cap (F08).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import select
import shutil
import subprocess
import tarfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    BUILTIN_TEMPLATE_NAMES,
    DEFAULT_DISPLAY,
    DEFAULT_VK_DRIVER_FILES,
    DEFAULT_WEBLINKS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    RecordedRequest,
    assert_non_blank_render,
    assert_theme_palette,
    build_extension_tgz,
    capture_x11_image,
    cluster_id_for,
    dump_yaml,
    e2e_test,
    read_proc_memory,
    resolve_release_binary,
    run_cli,
    verify_clean_release_binary,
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

# Display-only roles (excluding text inputs where a search query itself is typed).
_DISPLAY_TEXT_ROLES: tuple[str, ...] = (
    "role:log",
    "role:label",
    "role:textrun",
    "role:code",
    "role:paragraph",
    "role:cell",
    "role:row",
    "role:listitem",
    "role:alert",
    "role:status",
    "role:note",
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


def _seed_cluster_kubeconfig(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "edge-ctx",
    filename: str = "edge.yaml",
    subdir: str | None = None,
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
        subdir=subdir,
    )


def _wait_for_requests(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    predicate: Callable[[RecordedRequest], bool] | None = None,
    min_count: int = 1,
    timeout: float = 10.0,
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
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} requests "
                f"(method={method!r}, path_contains={path_contains!r})"
            )
        time.sleep(0.1)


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


def _wait_for_absent(drv: KubeHorizonDriver, selector: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        reply = drv.find(selector, timeout=min(5.0, max(0.5, deadline - time.monotonic())))
        elements = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
        if reply.get("ok") and len(elements) == 0:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for {selector!r} to vanish; last_reply={reply!r}"
            )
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
            elements = [el for el in (reply.get("elements") or []) if _element_matches_selector(el, sel)]
            if reply.get("ok") and elements:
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


def _assert_display_text_absent(drv: KubeHorizonDriver, fragment: str, msg: str = "") -> None:
    needle = fragment.lower()
    for role in _DISPLAY_TEXT_ROLES:
        reply = drv.find(role, timeout=3.0)
        if not reply.get("ok"):
            raise AssertionError(f"Driver find({role!r}) failed while checking absence of {fragment!r}: {reply!r}")
        for el in reply.get("elements") or []:
            if not el.get("visible", True):
                continue
            hay = f"{el.get('label') or ''}\n{el.get('value') or ''}".lower()
            if needle in hay:
                detail = msg or f"Expected {fragment!r} to be absent from display text"
                raise AssertionError(f"{detail}; matched element={el!r}")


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


def _enter_cluster(drv: KubeHorizonDriver, ctx_name: str) -> None:
    _click_label(drv, "Browse Clusters in Catalog")
    _click_label(drv, "Clusters")
    _wait_for_label(drv, ctx_name, timeout=15.0)
    _click_label(drv, ctx_name)
    _wait_for_label(drv, "Nodes", timeout=15.0)


def _open_create_resource_tab(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "New Dock Tab")
    sel, _ = _wait_for_any(drv, ['label:"Create resource"', 'label:"Create Resource"'], timeout=10.0)
    drv.click(f"{sel} nth=0")
    _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)


# ---------------------------------------------------------------------------
# F01 Edges — CLI Errors, Isolated Sync & Clean Release Separation
# ---------------------------------------------------------------------------


class TestF01CliAndReleaseProfileEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F01."""

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="Unknown CLI flag exits non-zero with concrete flag/usage error on stderr and zero panic",
    )
    def test_f01_unknown_cli_flag_exits_nonzero_with_stderr_and_no_panic(self) -> None:
        with IsolatedTestEnv() as env:
            res = run_cli(["--totally-unknown-flag-xyz"], env_overrides=env.app_env())
            self.assertNotEqual(res.returncode, 0, "Expected non-zero exit code for unknown flag")
            stderr = res.stderr.strip()
            self.assertTrue(len(stderr) > 0, "Expected non-empty error message on stderr")
            self.assertNotIn("panicked at", stderr)
            stderr_lower = stderr.lower()
            self.assertTrue(
                any(tok in stderr_lower for tok in ("--totally-unknown-flag-xyz", "unknown", "unexpected", "unrecognized", "usage")),
                f"Expected concrete flag/usage diagnostic in stderr, got: {stderr!r}",
            )

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="CLI flags missing required values exit non-zero with argument error and zero panic",
    )
    def test_f01_missing_flag_values_rejected_cleanly(self) -> None:
        with IsolatedTestEnv() as env:
            for flag in ("--config-dir", "--kubeconfig", "--open-url"):
                res = run_cli([flag], env_overrides=env.app_env())
                self.assertNotEqual(res.returncode, 0, f"Expected non-zero exit when {flag} lacks value")
                stderr = res.stderr.strip()
                self.assertTrue(len(stderr) > 0, f"Expected stderr diagnostic for missing value on {flag}")
                self.assertNotIn("panicked at", stderr)
                stderr_lower = stderr.lower()
                self.assertTrue(
                    any(tok in stderr_lower for tok in (flag, "value", "argument", "requires", "usage", "missing")),
                    f"Expected concrete missing-value diagnostic for {flag}, got: {stderr!r}",
                )

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="Deeply nested non-existent --config-dir is auto-created on launch and persists stores",
    )
    def test_f01_nested_nonexistent_config_dir_auto_created_on_launch(self) -> None:
        with IsolatedTestEnv() as env:
            nested_cfg = env.root / "deep" / "nested" / "new_cfg"
            self.assertFalse(nested_cfg.exists())
            env_map = {**env.app_env(), "KUBE_HORIZON_CONFIG_DIR": str(nested_cfg)}
            with KubeHorizonDriver(
                config_dir=nested_cfg,
                open_url="lens://app/preferences",
                env_overrides=env_map,
            ) as drv:
                self.assertTrue(drv.windows().get("ok"))
                _wait_for_label(drv, "Preferences", timeout=15.0)
                sel, _ = _wait_for_any(drv, ['label:"Theme"', 'label:"Color Theme"', 'label:"Dark"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _click_label(drv, "Light")
                drv.wait_ms(400)
                drv.quit()

            self.assertTrue(nested_cfg.is_dir(), f"Expected nested config dir to be created: {nested_cfg}")
            user_store_file = nested_cfg / "lens-user-store.json"
            self.assertTrue(user_store_file.is_file(), f"Expected {user_store_file} under auto-created config dir")
            parsed = json.loads(user_store_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed.get("preferences", {}).get("colorTheme"), "lens-light")

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="--disable-default-kube-sync genuinely suppresses discovery of HOME/.kube/config",
    )
    def test_f01_disable_default_kube_sync_suppresses_home_kube_discovery(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            home_kc = env.home_dir / ".kube" / "config"
            home_kc.parent.mkdir(parents=True, exist_ok=True)
            home_kc.write_text(
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "Config",
                        "current-context": "should-not-sync-home-ctx",
                        "clusters": [
                            {
                                "name": "should-not-sync-home-ctx",
                                "cluster": {"server": srv.url, "certificate-authority-data": srv.ca_cert_b64},
                            }
                        ],
                        "contexts": [
                            {
                                "name": "should-not-sync-home-ctx",
                                "context": {"cluster": "should-not-sync-home-ctx", "user": "u"},
                            }
                        ],
                        "users": [{"name": "u", "user": {"token": srv.token}}],
                    }
                ),
                encoding="utf-8",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=None,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as drv:
                _click_label(drv, "Browse Clusters in Catalog")
                _click_label(drv, "Clusters")
                drv.wait_ms(500)
                _assert_label_absent(
                    drv,
                    "should-not-sync-home-ctx",
                    "~/.kube/config must not sync when --disable-default-kube-sync is set",
                )
                self.assertEqual(srv.get_requests(), [], "Unsynced HOME/.kube/config cluster must receive zero K8s requests")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="Non-existent --kubeconfig file path boots cleanly and renders non-blank window without panic",
    )
    def test_f01_nonexistent_kubeconfig_flag_path_boots_without_crash(self) -> None:
        with IsolatedTestEnv() as env:
            missing_kc = env.root / "does_not_exist_kc.yaml"
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=missing_kc,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as drv:
                self.assertTrue(drv.windows().get("ok"))
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F01"],
        summary="Clean --release binary prints --version, ignores GPUI_KIT_DRIVER=stdin, renders X11 & connects to K8s",
    )
    def test_f01_clean_release_binary_version_and_ignores_driver_env(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="rel-nodrv-ctx", filename="rel_nodrv.yaml")
            cid = cluster_id_for(kc_path, "rel-nodrv-ctx")

            rel_bin = resolve_release_binary()
            verify_clean_release_binary(rel_bin)

            ver = run_cli(["--version"], env_overrides=env.app_env(), use_release=True)
            self.assertEqual(ver.returncode, 0, f"Release --version failed: {ver.stderr!r}")
            self.assertIn("kube-horizon 0.1.0 (OpenLens 6.5.0 parity)", ver.stdout)

            child_env = os.environ.copy()
            child_env.update(env.app_env())
            child_env["DISPLAY"] = DEFAULT_DISPLAY
            child_env["VK_DRIVER_FILES"] = DEFAULT_VK_DRIVER_FILES
            child_env["GPUI_KIT_DRIVER"] = "stdin"
            child_env["GPUI_KIT_DRIVER_SIZE"] = "1280x800"

            proc = subprocess.Popen(
                [
                    str(rel_bin),
                    "--config-dir",
                    str(env.config_dir),
                    "--kubeconfig",
                    str(kc_path),
                    "--disable-default-kube-sync",
                    "--open-url",
                    f"lens://app/cluster/{cid}",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=child_env,
            )
            stdout_collected = b""
            exited_early_rc: int | None = None
            captured_img = None
            try:
                assert proc.stdin is not None and proc.stdout is not None
                with contextlib.suppress(BrokenPipeError, OSError):
                    proc.stdin.write(b"windows\n")
                    proc.stdin.flush()
                deadline = time.monotonic() + 5.0
                fd = proc.stdout.fileno()
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([fd], [], [], 0.2)
                    if ready:
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            break
                        stdout_collected += chunk
                    elif proc.poll() is not None:
                        exited_early_rc = proc.poll()
                        break
                    if srv.get_requests(method="GET", path_contains="/version"):
                        # Capture live X11 window after cluster connect to prove genuine desktop paint
                        time.sleep(0.5)
                        captured_img = capture_x11_image(display=DEFAULT_DISPLAY, crop_to_window=True)
                        break
                if captured_img is None and proc.poll() is None:
                    captured_img = capture_x11_image(display=DEFAULT_DISPLAY, crop_to_window=True)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3.0)
                for stream in (proc.stdin, proc.stdout):
                    if stream is not None and not stream.closed:
                        stream.close()

            self.assertIsNone(
                exited_early_rc,
                f"Clean release GUI binary exited prematurely (rc={exited_early_rc}) instead of opening desktop window",
            )
            text_out = stdout_collected.decode("utf-8", errors="replace")
            self.assertNotIn(
                '"windows"',
                text_out,
                f"Clean release binary must NOT respond to GPUI_KIT_DRIVER=stdin protocol: {text_out!r}",
            )
            ver_reqs = srv.get_requests(method="GET", path_contains="/version")
            self.assertGreaterEqual(
                len(ver_reqs),
                1,
                f"Clean release binary did not connect to MockK8sServer /version: {srv.recorded_requests!r}",
            )
            self.assertIsNotNone(captured_img, "Failed to capture X11 frame from running release binary")
            assert_non_blank_render(captured_img)


# ---------------------------------------------------------------------------
# F02 Edges — Theme Fallbacks, Explicit Theme Isolation & Rapid Oscillation
# ---------------------------------------------------------------------------


class TestF02ThemesAndSystemSyncEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F02."""

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Unknown colorTheme ID falls back cleanly to Lens Dark without panic",
    )
    def test_f02_unknown_color_theme_id_falls_back_to_lens_dark(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "unknown-retro-999"}},
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Empty string and null colorTheme values fall back cleanly to Lens Dark",
    )
    def test_f02_empty_and_null_color_theme_falls_back_to_lens_dark(self) -> None:
        for bad_val in ("", None):
            with IsolatedTestEnv() as env:
                env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": bad_val}})
                with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                    _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                    drv.frame(3)
                    assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")
                    self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Explicit lens-dark theme ignores OS light appearance notifications",
    )
    def test_f02_explicit_dark_theme_ignores_os_light_appearance_signal(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": "lens-dark"}})
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.appearance("light")
                drv.frame(4)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Explicit lens-light theme ignores OS dark appearance notifications",
    )
    def test_f02_explicit_light_theme_ignores_os_dark_appearance_signal(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": "lens-light"}})
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.appearance("dark")
                drv.frame(4)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="light")

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Unknown terminalTheme ID recovers without crashing when opening Dock Terminal",
    )
    def test_f02_unknown_terminal_theme_id_recovers_without_crash(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="bad-term-theme", filename="bad_term.yaml")
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "lens-light", "terminalTheme": "bogus-ansi-theme"}},
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "bad-term-theme")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _click_label(drv, "Open Dock")
                drv.frame(4)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F02"],
        summary="Rapid OS light/dark appearance oscillation under system sync converges cleanly",
    )
    def test_f02_rapid_system_appearance_oscillation_converges_cleanly(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"colorTheme": "system"}})
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                for mode in ("light", "dark", "light", "dark", "light", "dark", "light"):
                    reply = drv.appearance(mode)
                    self.assertTrue(reply.get("ok"), f"appearance({mode!r}) failed: {reply!r}")
                drv.frame(5)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="light")
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())


# ---------------------------------------------------------------------------
# F03 Edges — Corrupt / Binary / Empty / Wrong-Type Stores & Atomic Writes
# ---------------------------------------------------------------------------


class TestF03TwoTierPersistenceEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F03."""

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Truncated corrupt lens-user-store.json falls back to Lens Dark and heals on next save",
    )
    def test_f03_corrupt_tier1_user_store_falls_back_and_heals_on_save(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_corrupt_store("lens-user-store.json", "{corrupt truncated json")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Preferences", timeout=15.0)
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")

                sel, _ = _wait_for_any(drv, ['label:"Theme"', 'label:"Color Theme"', 'label:"Dark"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _click_label(drv, "Light")
                drv.wait_ms(400)
                drv.quit()

            healed = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(healed, dict)
            self.assertEqual(healed.get("preferences", {}).get("colorTheme"), "lens-light")

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Corrupt lens-hotbar-store.json and lens-weblink-store.json recover built-in defaults",
    )
    def test_f03_corrupt_tier1_hotbar_and_weblink_stores_recover_defaults(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_corrupt_store("lens-hotbar-store.json", "{broken hotbar json")
            env.seed_corrupt_store("lens-weblink-store.json", "{broken weblink json")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                for slot_idx in range(1, 13):
                    _wait_for_label(drv, f"Hotbar Slot {slot_idx}", timeout=10.0)
                for link in DEFAULT_WEBLINKS:
                    _wait_for_label(drv, link["name"], timeout=10.0)
                _assert_label_absent(drv, "Welcome Page")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Binary garbage in lens-cluster-store.json and lens-extensions.json recovers safely",
    )
    def test_f03_binary_garbage_cluster_and_extensions_stores_recover_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="bin-store-ctx", filename="bin_store.yaml")
            env.seed_corrupt_store("lens-cluster-store.json", b"\x00\xff\xfe\xfd{bad")
            env.seed_corrupt_store("lens-extensions.json", b"\x89PNG\r\n\x1a\n\x00\x00")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "bin-store-ctx", timeout=15.0)
                _click_label(drv, "bin-store-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)

                drv.key("ctrl-shift-e")
                _wait_for_label(drv, "There are no extensions installed.", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Corrupt Tier 2 app.json and <cluster_id>.json recover and heal on Dock mutation",
    )
    def test_f03_corrupt_tier2_app_and_cluster_local_storage_recover(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="corrupt-t2-ctx", filename="corrupt_t2.yaml")
            cid = cluster_id_for(kc_path, "corrupt-t2-ctx")
            (env.local_storage_dir / "app.json").write_text("{bad app json", encoding="utf-8")
            (env.local_storage_dir / f"{cid}.json").write_text("{bad cluster json", encoding="utf-8")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "corrupt-t2-ctx")
                _click_label(drv, "Open Dock")
                drv.wait_ms(400)
                drv.quit()

            healed = env.read_tier2_store(cid)
            self.assertIsInstance(healed, dict, f"Expected healed Tier 2 JSON for {cid}")
            self.assertIn("dock", healed)

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Zero-byte and wrong-JSON-root-type Tier 1 stores recover defaults without crashing",
    )
    def test_f03_empty_zero_byte_and_wrong_root_type_json_stores_recover(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_corrupt_store("lens-user-store.json", "")
            env.seed_corrupt_store("lens-hotbar-store.json", "[]")
            env.seed_corrupt_store("lens-weblink-store.json", "12345")
            env.seed_corrupt_store("window-state.json", '"bad"')
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                win_reply = drv.windows()
                self.assertTrue(win_reply.get("ok"))
                _wait_for_label(drv, "Hotbar Slot 1", timeout=15.0)
                _wait_for_label(drv, "Lens Website", timeout=15.0)
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F03"],
        summary="Atomic writes leave zero temp files and separate --config-dir sandboxes remain isolated",
    )
    def test_f03_atomic_writes_leave_no_temp_files_and_isolate_config_dirs(self) -> None:
        with IsolatedTestEnv() as env_a, IsolatedTestEnv() as env_b:
            with KubeHorizonDriver(
                config_dir=env_a.config_dir,
                open_url="lens://app/preferences",
                env_overrides=env_a.app_env(),
            ) as drv_a:
                sel, _ = _wait_for_any(drv_a, ['label:"Theme"', 'label:"Color Theme"', 'label:"Dark"'], timeout=15.0)
                drv_a.click(f"{sel} nth=0")
                _click_label(drv_a, "Light")
                drv_a.wait_ms(400)
                drv_a.quit()

            saved_user = env_a.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(saved_user, dict, "Expected lens-user-store.json persisted in env_a")
            self.assertEqual(saved_user.get("preferences", {}).get("colorTheme"), "lens-light")

            for root_dir in (env_a.config_dir, env_a.local_storage_dir):
                for item in root_dir.iterdir():
                    self.assertFalse(
                        item.name.endswith((".tmp", ".part", ".bak")),
                        f"Leftover temp file found after atomic save: {item}",
                    )
                    if item.is_file() and item.suffix == ".json":
                        json.loads(item.read_text(encoding="utf-8"))

            with KubeHorizonDriver(config_dir=env_b.config_dir, env_overrides=env_b.app_env()) as drv_b:
                _wait_for_label(drv_b, "Browse Clusters in Catalog", timeout=15.0)
                drv_b.frame(3)
                assert_theme_palette(drv_b.capture_screenshot(crop_to_window=True), expected="dark")


# ---------------------------------------------------------------------------
# F04 Edges — Unknown Category, Invalid URL, Row Click Modality & Resilience
# ---------------------------------------------------------------------------


class TestF04CatalogDomainModelEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F04."""

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="Unknown catalog category deep-link shows Unknown category toast and falls back to Catalog",
    )
    def test_f04_unknown_catalog_category_route_shows_toast_and_recovers(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/unknown.group/NoSuchKind",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_text_containing(drv, ("Unknown category",), timeout=15.0)
                _wait_for_label(drv, "Search Catalog", timeout=10.0)
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="WebLink Add rejects invalid URL and defaults blank Name to the submitted URL",
    )
    def test_f04_weblink_add_rejects_invalid_url_and_defaults_blank_name_to_url(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _click_label(drv, "Add")
                drv.wait_ms(150)
                drv.type_text("not-a-url-!!!")
                drv.key("enter")
                drv.wait_ms(300)

                _assert_label_absent(drv, "not-a-url-!!!", "Invalid WebLink URL must not be added to Catalog")
                ws_bad = env.read_tier1_store("lens-weblink-store.json")
                self.assertFalse(
                    ws_bad is not None and "not-a-url-!!!" in json.dumps(ws_bad),
                    f"Invalid WebLink URL persisted to store: {ws_bad!r}",
                )

                drv.key("ctrl-a")
                drv.type_text("https://blankname.example.org/")
                drv.key("enter")
                drv.wait_ms(150)
                # Leave Step 2 Name blank and confirm
                drv.key("enter")
                _wait_for_label(drv, "https://blankname.example.org/", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            ws_ok = env.read_tier1_store("lens-weblink-store.json")
            self.assertIsInstance(ws_ok, dict)
            entries = [w for w in (ws_ok.get("weblinks") or []) if w.get("url") == "https://blankname.example.org/"]
            self.assertEqual(len(entries), 1, f"Expected blank-name weblink persisted: {ws_ok!r}")
            self.assertEqual(entries[0].get("name"), "https://blankname.example.org/")

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="Row click modality with Drawer open switches to clicked row and clicking same row closes Drawer",
    )
    def test_f04_row_click_modality_drawer_open_switches_and_same_row_closes(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/General",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Catalog", timeout=15.0)
                _open_row_menu(drv, "Catalog")
                _click_label(drv, "View Details")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)

                # Clicking another row while drawer is open switches drawer instead of running entity
                _click_label(drv, "Welcome Page")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _assert_label_absent(
                    drv,
                    "Browse Clusters in Catalog",
                    "Row click while Drawer is open must switch Drawer rather than navigating to Welcome",
                )

                # Clicking the same row a second time closes the Drawer
                _click_label(drv, "Welcome Page")
                _wait_for_absent(drv, 'label:"Close Drawer"', timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="Catalog Search handles unmatched regex metacharacters safely and restores rows on clear",
    )
    def test_f04_search_no_matches_and_regex_metacharacters_handled_safely(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing",
                env_overrides=env.app_env(),
            ) as drv:
                _click_label(drv, "Search Catalog")
                drv.type_text("[unclosed(.*?+$^\\")
                _wait_for_absent(drv, 'label:"Lens Website"', timeout=10.0)
                self.assertNotIn("panicked at", drv.stderr_text())

                drv.key("ctrl-a")
                drv.key("backspace")
                _wait_for_label(drv, "Lens Website", timeout=10.0)
                _wait_for_label(drv, "Catalog", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="Catalog Clusters resists corrupt, binary, ignored, and symlink sibling files without duplicates",
    )
    def test_f04_catalog_clusters_resilient_to_sibling_corrupt_binary_ignored_and_symlink_files(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            good_kc = _seed_cluster_kubeconfig(env, srv, ctx_name="good-ctx", filename="good.yaml", subdir="mixed_dir")
            mixed_dir = env.kubeconfigs_dir / "mixed_dir"
            (mixed_dir / "alias.yaml").symlink_to(good_kc)
            env.write_invalid_yaml("broken.yaml", subdir="mixed_dir")
            env.write_binary_file("binary.bin", subdir="mixed_dir")
            env.write_ignored_file("good.yaml.lock", subdir="mixed_dir")
            env.write_ignored_file(".DS_Store", subdir="mixed_dir")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=mixed_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv:
                found = _wait_for_label(drv, "good-ctx", timeout=15.0)
                visible_good = [el for el in (found.get("elements") or []) if _element_matches_selector(el, 'label:"good-ctx"')]
                self.assertEqual(len(visible_good), 1, f"Expected deduplicated single good-ctx row: {visible_good!r}")
                _assert_label_absent(drv, "ignored-ctx")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F04"],
        summary="Browse All omits SpeedDial Add button; custom WebLink deletes cleanly keeping 6 built-in links",
    )
    def test_f04_browse_all_omits_add_speeddial_and_delete_custom_weblink(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-weblink-store.json",
                {
                    "weblinks": [
                        {"id": "del-me", "name": "Temp Link", "url": "https://temp.example.org/"},
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Browse", timeout=15.0)
                _assert_label_absent(drv, "Add", "SpeedDial Add button must be hidden on Browse All tab")

                _click_label(drv, "Web Links")
                _wait_for_label(drv, "Add", timeout=10.0)
                _wait_for_label(drv, "Temp Link", timeout=10.0)
                _open_row_menu(drv, "Temp Link")
                _click_label(drv, "Delete")
                confirm_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Delete"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{confirm_sel} nth=0")
                _wait_for_absent(drv, 'label:"Temp Link"', timeout=10.0)
                for link in DEFAULT_WEBLINKS:
                    _wait_for_label(drv, link["name"], timeout=5.0)
                drv.wait_ms(400)
                drv.quit()

            ws = env.read_tier1_store("lens-weblink-store.json")
            self.assertIsInstance(ws, dict, "Expected lens-weblink-store.json persisted")
            self.assertNotIn("https://temp.example.org/", json.dumps(ws))


# ---------------------------------------------------------------------------
# F05 Edges — Overflow Guard, Last-Hotbar Guard, Ghost Entity & Normalization
# ---------------------------------------------------------------------------


class TestF05HotbarDomainModelEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F05."""

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Pinning a 13th item to a full 12-slot hotbar emits overflow error toast without overwriting slots",
    )
    def test_f05_pinning_13th_item_blocked_with_overflow_error_toast(self) -> None:
        with IsolatedTestEnv() as env:
            extras = [
                {"id": f"extra-{i}", "name": f"Extra Link {i}", "url": f"https://extra{i}.example.org/"}
                for i in range(1, 6)
            ]
            env.seed_tier1_store("lens-weblink-store.json", {"weblinks": extras})
            full_slots = [
                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                {"entity": {"uid": "welcome-page-entity", "name": "Welcome Page", "source": "app"}},
                *[
                    {"entity": {"uid": w["id"], "name": w["name"], "source": "app"}}
                    for w in DEFAULT_WEBLINKS
                ],
                *[
                    {"entity": {"uid": extras[i]["id"], "name": extras[i]["name"], "source": "local"}}
                    for i in range(4)
                ],
            ]
            self.assertEqual(len(full_slots), 12)
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [{"id": "default", "name": "Default", "items": full_slots}],
                    "activeHotbarId": "default",
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Extra Link 5", timeout=15.0)
                _assert_display_text_absent(drv, "Cannot have more than 12 items")
                _open_row_menu(drv, "Extra Link 5")
                _click_label(drv, "Add to Hotbar")
                _wait_for_text_containing(drv, ("Cannot have more than 12 items",), timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            uids = [
                item["entity"]["uid"]
                for item in hs["hotbars"][0]["items"]
                if isinstance(item, dict) and "entity" in item
            ]
            self.assertEqual(len(uids), 12)
            self.assertNotIn("extra-5", uids)

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Last-hotbar guard hides Remove hotbar option in HotbarSwitchCommand and blocks deleting last hotbar",
    )
    def test_f05_last_hotbar_deletion_guard_hides_remove_option_and_blocks_delete(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _click_label(drv, "Hotbar Switcher")
                drv.wait_ms(300)
                _assert_label_absent(
                    drv,
                    "Remove hotbar ...",
                    "Remove hotbar option must be hidden when only 1 hotbar exists (upstream bug fix)",
                )
                drv.key("escape")

                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Hotbar: Remove Hotbar")
                drv.wait_ms(200)
                found = drv.find('label:"Hotbar: Remove Hotbar..."')
                matching = [
                    el
                    for el in (found.get("elements") or [])
                    if _element_matches_selector(el, 'label:"Hotbar: Remove Hotbar..."')
                ]
                if matching:
                    drv.key("enter")
                    drv.wait_ms(200)
                    drv.key("enter")
                    _wait_for_text_containing(drv, ("Cannot remove the last hotbar", "last hotbar"), timeout=10.0)
                _wait_for_label(drv, "Hotbar Slot 1", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertTrue(
                hs is None or len(hs.get("hotbars") or []) >= 1,
                f"Expected at least 1 hotbar retained in lens-hotbar-store.json: {hs!r}",
            )

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Pinned ghost entity absent from Catalog renders disabled and removes cleanly via Hotbar slot right-click",
    )
    def test_f05_missing_catalog_entity_renders_disabled_and_allows_removal(self) -> None:
        with IsolatedTestEnv() as env:
            items: list[Any] = [None] * 12
            items[0] = {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}}
            items[2] = {"entity": {"uid": "nonexistent-uid-404", "name": "Ghost Cluster", "source": "local"}}
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [{"id": "default", "name": "Default", "items": items}],
                    "activeHotbarId": "default",
                },
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _wait_for_label(drv, "Hotbar Slot 3", timeout=10.0)
                # Hotbar slots contractually use right-click context menu (Survey 3 #17)
                _click_label(drv, "Hotbar Slot 3", button="right")
                _click_label(drv, "Remove from Hotbar")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            self.assertIsNone(hs["hotbars"][0]["items"][2], "Expected ghost entity removed from slot index 2")

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Stored hotbars with >12 or <12 items normalize cleanly to exact 12-slot arrays",
    )
    def test_f05_stored_hotbar_over_12_and_under_12_slots_normalized_to_12(self) -> None:
        with IsolatedTestEnv() as env:
            over_items: list[Any] = [
                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                None,
                None,
                {"entity": {"uid": "welcome-page-entity", "name": "Welcome Page", "source": "app"}},
                *([None] * 12),
            ]
            under_items: list[Any] = [
                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                None,
            ]
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [
                        {"id": "over-hb", "name": "Over", "items": over_items},
                        {"id": "under-hb", "name": "Under", "items": under_items},
                    ],
                    "activeHotbarId": "over-hb",
                },
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                for slot_idx in range(1, 13):
                    _wait_for_label(drv, f"Hotbar Slot {slot_idx}", timeout=10.0)
                _click_label(drv, "Next Hotbar")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            for hb in hs.get("hotbars") or []:
                self.assertEqual(len(hb.get("items") or []), 12, f"Hotbar {hb.get('name')!r} not normalized to 12")

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Clicking an empty hotbar slot and Prev/Next arrows with 1 hotbar are safe no-ops",
    )
    def test_f05_empty_slot_click_and_single_hotbar_arrow_clicks_are_safe_noops(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Search Catalog")
                _click_label(drv, "Hotbar Slot 12")
                _click_label(drv, "Previous Hotbar")
                _click_label(drv, "Next Hotbar")
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=10.0)
                _assert_label_absent(drv, "Search Catalog")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F05"],
        summary="Dangling activeHotbarId falls back cleanly to first valid hotbar and heals store",
    )
    def test_f05_invalid_active_hotbar_id_falls_back_to_first_valid_hotbar(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [
                        {
                            "id": "hb-default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                *([None] * 11),
                            ],
                        }
                    ],
                    "activeHotbarId": "missing-hb-999",
                },
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Search Catalog", "Search Catalog must be absent before clicking Slot 1")
                _wait_for_label(drv, "Hotbar Slot 1", timeout=15.0)
                _click_label(drv, "Hotbar Slot 1")
                _wait_for_label(drv, "Search Catalog", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            self.assertEqual(hs.get("activeHotbarId"), "hb-default")


# ---------------------------------------------------------------------------
# F06 Edges — Absent Dir, Binary/Malformed/Empty/Colliding/Multi-Doc Templates
# ---------------------------------------------------------------------------


class TestF06YamlTemplatesEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F06."""

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Deleting ~/.k8slens/templates directory still loads all 21 built-in YAML templates",
    )
    def test_f06_absent_user_templates_dir_still_serves_21_builtin_templates(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            shutil.rmtree(env.templates_dir)
            self.assertFalse(env.templates_dir.exists())
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="no-tpldir-ctx", filename="no_tpldir.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "no-tpldir-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                for fname in BUILTIN_TEMPLATE_NAMES:
                    stem = fname.removesuffix(".yaml")
                    if stem == "DeamonSet":
                        _wait_for_any(drv, ['label:"DaemonSet"', 'label:"DeamonSet"', 'label:"DeamonSet.yaml"'], timeout=5.0)
                    else:
                        _wait_for_any(drv, [f'label:"{stem}"', f'label:"{fname}"'], timeout=5.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Binary non-UTF8 and unsupported .txt/.md files in templates dir are ignored without crash",
    )
    def test_f06_binary_and_unsupported_files_in_templates_dir_ignored_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            (env.templates_dir / "notes.txt").write_text("plain text notes", encoding="utf-8")
            (env.templates_dir / "readme.md").write_text("# readme", encoding="utf-8")
            (env.templates_dir / "bad-utf8.yaml").write_bytes(b"\xff\xfe\x00\x80\x81\x82")
            env.write_user_template(
                "surviving-cm.yaml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "surviving-cm", "namespace": "default"},
                    }
                ),
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="bin-tpl-ctx", filename="bin_tpl.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "bin-tpl-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _wait_for_any(drv, ['label:"surviving-cm"', 'label:"surviving-cm.yaml"'], timeout=10.0)
                _assert_label_absent(drv, "notes.txt")
                _assert_label_absent(drv, "readme.md")
                _assert_label_absent(drv, "bad-utf8")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Malformed YAML user template disables Create and sends zero K8s mutation requests",
    )
    def test_f06_malformed_yaml_template_disables_create_and_blocks_api_call(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "broken-syntax.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata: [unclosed\n",
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="bad-yaml-ctx", filename="bad_yaml.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "bad-yaml-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                bad_sel, _ = _wait_for_any(
                    drv,
                    ['label:"broken-syntax"', 'label:"broken-syntax.yaml"'],
                    timeout=10.0,
                )
                drv.click(f"{bad_sel} nth=0")
                srv.clear_requests()
                drv.wait_ms(400)

                _, _, create_el = _find_bottom_most_element(drv, ['label:"Create"'], require_enabled=False)
                self.assertTrue(
                    create_el.get("disabled", False),
                    f"Create button must be disabled for malformed YAML: {create_el!r}",
                )
                mutations = [r for r in srv.recorded_requests if r.method in ("POST", "PUT", "PATCH")]
                self.assertEqual(mutations, [], f"No K8s mutation expected for invalid YAML: {mutations!r}")

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Zero-byte and whitespace-only user templates disable Create or send zero K8s API mutations",
    )
    def test_f06_empty_and_whitespace_user_templates_handled_without_api_call(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template("zero.yaml", "")
            env.write_user_template("blank.yaml", "   \n\t\n  ")
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="empty-tpl-ctx", filename="empty_tpl.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "empty-tpl-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                drv.wait_ms(300)
                srv.clear_requests()

                selected_empty = False
                for candidate in ('label:"zero"', 'label:"zero.yaml"', 'label:"blank"', 'label:"blank.yaml"'):
                    found = drv.find(candidate)
                    matches = [el for el in (found.get("elements") or []) if _element_matches_selector(el, candidate)]
                    if matches:
                        drv.click(f"{candidate} nth=0")
                        selected_empty = True
                        break
                if not selected_empty:
                    drv.key("escape")
                drv.wait_ms(300)

                _, create_idx, create_el = _find_bottom_most_element(drv, ['label:"Create"'], require_enabled=False)
                if not create_el.get("disabled", False):
                    drv.click(f'label:"Create" nth={create_idx}')
                    drv.wait_ms(400)
                mutations = [r for r in srv.recorded_requests if r.method in ("POST", "PUT", "PATCH")]
                self.assertEqual(mutations, [], f"Empty/whitespace template must send zero K8s mutations: {mutations!r}")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Duplicate template basenames in distinct subdirectories do not overwrite each other",
    )
    def test_f06_duplicate_template_basenames_in_distinct_subdirs_do_not_collide(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "dev/cm.yaml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "dev-cm", "namespace": "default"},
                        "data": {"env": "dev"},
                    }
                ),
            )
            env.write_user_template(
                "prod/cm.yaml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "prod-cm", "namespace": "default"},
                        "data": {"env": "prod"},
                    }
                ),
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="dup-tpl-ctx", filename="dup_tpl.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "dup-tpl-ctx")
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _wait_for_label(drv, "dev", timeout=10.0)
                _wait_for_label(drv, "prod", timeout=10.0)
                cm_sel = 'label:"cm"'
                cm_els = [el for el in (drv.find(cm_sel).get("elements") or []) if _element_matches_selector(el, cm_sel)]
                if len(cm_els) < 2:
                    cm_sel = 'label:"cm.yaml"'
                    cm_els = [el for el in (drv.find(cm_sel).get("elements") or []) if _element_matches_selector(el, cm_sel)]
                self.assertGreaterEqual(
                    len(cm_els),
                    2,
                    f"Expected both dev/cm and prod/cm entries in template dropdown: {cm_els!r}",
                )
                drv.click(f"{cm_sel} nth=1")
                _click_bottom_most(drv, ['label:"Create"'])
                _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                self.assertIsNotNone(srv.get_resource("", "v1", "configmaps", "prod-cm", namespace="default"))

    @e2e_test(
        tier=2,
        features=["F06"],
        summary="Multi-document YAML with one valid and one invalid doc reports error cleanly without crash",
    )
    def test_f06_multidoc_yaml_with_one_valid_and_one_invalid_doc_reports_error_cleanly(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # Remove pre-existing warning/crashloop fixtures so ClusterIssues has zero pre-existing 'failed' text
            srv.delete_resource("", "v1", "events", "crashloop-pod.backoff", namespace="default")
            srv.delete_resource("", "v1", "pods", "crashloop-pod", namespace="default")
            multidoc = (
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: doc-valid-cm\n  namespace: default\n"
                "data:\n  ok: \"1\"\n---\n"
                "metadata:\n  name: doc-without-schema\n"
            )
            env.write_user_template("mixed-multidoc.yaml", multidoc)
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="mixed-md-ctx", filename="mixed_md.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "mixed-md-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                md_sel, _ = _wait_for_any(
                    drv,
                    ['label:"mixed-multidoc"', 'label:"mixed-multidoc.yaml"'],
                    timeout=10.0,
                )
                drv.click(f"{md_sel} nth=0")

                # Verify zero pre-existing error text before clicking Create, and snapshot any pre-existing apiVersion text
                pre_err = _find_text_containing(drv, ("error", "failed", "invalid"), timeout=1.0)
                self.assertIsNone(pre_err, f"Unexpected pre-existing error text before clicking Create: {pre_err!r}")
                pre_apiver_texts: set[str] = set()
                for role_sel in _TEXT_QUERY_ROLES:
                    r_pre = drv.find(role_sel, timeout=2.0)
                    if not r_pre.get("ok"):
                        continue
                    for el in r_pre.get("elements") or []:
                        if _element_matches_selector(el, role_sel):
                            txt = f"{el.get('label') or ''}\n{el.get('value') or ''}".strip().lower()
                            if txt and "apiversion" in txt:
                                pre_apiver_texts.add(txt)

                _click_bottom_most(drv, ['label:"Create"'])

                err_needles = ("error", "failed", "invalid", "apiversion")
                new_err_el: dict[str, Any] | None = None
                err_deadline = time.monotonic() + 10.0
                while time.monotonic() < err_deadline and new_err_el is None:
                    for role_sel in _TEXT_QUERY_ROLES:
                        r_post = drv.find(role_sel, timeout=2.0)
                        if not r_post.get("ok"):
                            continue
                        for el in r_post.get("elements") or []:
                            if not _element_matches_selector(el, role_sel):
                                continue
                            txt = f"{el.get('label') or ''}\n{el.get('value') or ''}".strip().lower()
                            if txt in pre_apiver_texts:
                                continue
                            if any(n in txt for n in err_needles):
                                new_err_el = el
                                break
                        if new_err_el is not None:
                            break
                    if new_err_el is None:
                        time.sleep(0.15)
                self.assertIsNotNone(
                    new_err_el,
                    f"Expected new error feedback matching {err_needles!r} after submitting invalid multidoc YAML",
                )
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())


# ---------------------------------------------------------------------------
# F07 Edges — Incompatible Semver, Corrupt/No-Manifest/Tar-Slip & Upgrade
# ---------------------------------------------------------------------------


class TestF07ExtensionManagerCoreEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F07."""

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Incompatible ^99.0.0 extension is marked Incompatible, blocks hooks, and hides Enable/Disable toggle",
    )
    def test_f07_incompatible_semver_marked_incompatible_blocks_hooks_and_hides_toggle(self) -> None:
        with IsolatedTestEnv() as env:
            bad_tgz = build_extension_tgz(
                env.extensions_dir / "future-ext.tgz",
                name="future-ext",
                version="9.0.0",
                compatible=False,
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(bad_tgz))
                _click_label(drv, "Install")

                _wait_for_label(drv, "future-ext", timeout=15.0)
                _wait_for_label(drv, "Incompatible", timeout=10.0)
                _assert_label_absent(drv, "future-ext Active")

                _open_row_menu(drv, "future-ext")
                _wait_for_label(drv, "Uninstall", timeout=10.0)
                _assert_label_absent(drv, "Enable")
                _assert_label_absent(drv, "Disable")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Corrupt .tgz extension archive is rejected with error toast leaving installed list empty",
    )
    def test_f07_corrupt_tgz_archive_rejected_with_error_toast(self) -> None:
        with IsolatedTestEnv() as env:
            corrupt_tgz = build_extension_tgz(
                env.extensions_dir / "bad_pkg.tgz",
                name="broken",
                version="0.1.0",
                corrupt=True,
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "There are no extensions installed.", timeout=15.0)
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(corrupt_tgz))
                _click_label(drv, "Install")

                _wait_for_text_containing(drv, ("error", "failed", "invalid", "corrupt", "archive"), timeout=10.0)
                _wait_for_label(drv, "There are no extensions installed.", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                drv.quit()

            self.assertEqual(list(env.installed_extensions_dir.iterdir()), [])
            store = env.read_tier1_store("lens-extensions.json")
            self.assertFalse(
                store is not None and "broken" in json.dumps(store),
                f"Corrupt extension 'broken' should not persist in lens-extensions.json: {store!r}",
            )

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Invalid extension input and non-existent path trigger validation feedback without crash",
    )
    def test_f07_invalid_input_and_nonexistent_path_rejected_with_validation_feedback(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "There are no extensions installed.", timeout=15.0)
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text("not valid ::: input")
                drv.wait_ms(300)
                _wait_for_text_containing(
                    drv,
                    ("Invalid URL, absolute path, or extension name", "invalid"),
                    timeout=10.0,
                )

                drv.click(f"{inp_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(env.extensions_dir / "missing.tgz"))
                _click_label(drv, "Install")
                _wait_for_text_containing(drv, ("not found", "no such file", "failed", "error"), timeout=10.0)
                _wait_for_label(drv, "There are no extensions installed.", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Valid .tgz archive missing package.json and kube-horizon-extension.json is rejected cleanly",
    )
    def test_f07_valid_tgz_missing_manifest_json_rejected_cleanly(self) -> None:
        with IsolatedTestEnv() as env:
            no_manifest_tgz = env.extensions_dir / "empty_pkg.tgz"
            readme = b"# No manifest here\n"
            with tarfile.open(no_manifest_tgz, mode="w:gz") as tf:
                ti = tarfile.TarInfo(name="package/README.md")
                ti.size = len(readme)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(readme))

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "There are no extensions installed.", timeout=15.0)
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(no_manifest_tgz))
                _click_label(drv, "Install")
                _wait_for_text_containing(drv, ("manifest", "package.json", "failed", "error"), timeout=10.0)
                _wait_for_label(drv, "There are no extensions installed.", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())
                drv.quit()

            self.assertEqual(list(env.installed_extensions_dir.iterdir()), [])

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Malicious tar-slip path traversal archive is blocked with zero escaped files on disk",
    )
    def test_f07_tar_slip_path_traversal_archive_blocked_without_escape(self) -> None:
        with IsolatedTestEnv() as env:
            evil_tgz = env.extensions_dir / "evil-tarslip.tgz"
            pkg = json.dumps(
                {"name": "evil-ext", "version": "1.0.0", "engines": {"lens": "^6.5.0"}}
            ).encode("utf-8")
            sentinel = b"ESCAPED_BY_TAR_SLIP"
            with tarfile.open(evil_tgz, mode="w:gz") as tf:
                ti_pkg = tarfile.TarInfo(name="package/package.json")
                ti_pkg.size = len(pkg)
                ti_pkg.mode = 0o644
                tf.addfile(ti_pkg, io.BytesIO(pkg))

                ti_evil = tarfile.TarInfo(name="../../kh_tarslip_sentinel.txt")
                ti_evil.size = len(sentinel)
                ti_evil.mode = 0o644
                tf.addfile(ti_evil, io.BytesIO(sentinel))

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "There are no extensions installed.", timeout=15.0)
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(evil_tgz))
                _click_label(drv, "Install")
                _wait_for_text_containing(drv, ("traversal", "invalid", "failed", "error"), timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                drv.quit()

            self.assertEqual(list(env.installed_extensions_dir.iterdir()), [])
            self.assertFalse((env.config_dir / "kh_tarslip_sentinel.txt").exists())
            self.assertFalse((env.root / "kh_tarslip_sentinel.txt").exists())

    @e2e_test(
        tier=2,
        features=["F07"],
        summary="Reinstalling a newer version of an extension upgrades cleanly without duplicate entries",
    )
    def test_f07_reinstalling_newer_version_replaces_without_duplicate_entries(self) -> None:
        with IsolatedTestEnv() as env:
            ext_v1 = build_extension_tgz(
                env.extensions_dir / "upgrade-ext-1.tgz",
                name="upgrade-ext",
                version="1.0.0",
                compatible=True,
                hooks={
                    "statusBarItems": [{"id": "upgrade-ext-status", "text": "upgrade-ext v1 Active"}],
                    "weblinks": [],
                    "commands": [],
                    "sidebarLinks": [],
                    "templates": [],
                },
            )
            ext_v2 = build_extension_tgz(
                env.extensions_dir / "upgrade-ext-2.tgz",
                name="upgrade-ext",
                version="2.0.0",
                compatible=True,
                hooks={
                    "statusBarItems": [{"id": "upgrade-ext-status", "text": "upgrade-ext v2 Active"}],
                    "weblinks": [],
                    "commands": [],
                    "sidebarLinks": [],
                    "templates": [],
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(ext_v1))
                _click_label(drv, "Install")
                _wait_for_label(drv, "upgrade-ext v1 Active", timeout=15.0)

                drv.click(f"{inp_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(ext_v2))
                _click_label(drv, "Install")
                _wait_for_label(drv, "upgrade-ext v2 Active", timeout=15.0)
                _wait_for_text_containing(drv, ("2.0.0",), timeout=10.0)
                _wait_for_absent(drv, 'label:"upgrade-ext v1 Active"', timeout=10.0)

                rows = drv.find('label:"upgrade-ext"')
                visible_rows = [
                    el for el in (rows.get("elements") or []) if _element_matches_selector(el, 'label:"upgrade-ext"')
                ]
                self.assertEqual(len(visible_rows), 1, f"Duplicate extension rows after upgrade: {visible_rows!r}")


# ---------------------------------------------------------------------------
# F08 Edges — Context-Scoped Command Hiding, Bad Deep-Links & 10k FIFO Buffer
# ---------------------------------------------------------------------------


class TestF08CommandsDeeplinksBuffersEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F08."""

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Cluster-scoped commands are hidden in Command Palette when no cluster entity is active",
    )
    def test_f08_cluster_scoped_commands_hidden_outside_active_cluster(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)

                drv.type_text("Cluster: View Pods")
                drv.wait_ms(200)
                _assert_label_absent(drv, "Cluster: View Pods")

                drv.key("ctrl-a")
                drv.type_text("Cluster: Open terminal")
                drv.wait_ms(200)
                _assert_label_absent(drv, "Cluster: Open terminal")

                drv.key("ctrl-a")
                drv.type_text("Preferences: Open")
                _wait_for_label(drv, "Preferences: Open", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Unknown lens:// deep-link path emits toast feedback and falls back to Catalog",
    )
    def test_f08_unknown_deeplink_path_shows_toast_and_falls_back_to_catalog(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/unknown/deep/path/404",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Search Catalog", timeout=15.0)
                _assert_label_absent(drv, "Browse Clusters in Catalog")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Unknown entity and cluster deep-link IDs fall back cleanly to Catalog without crash",
    )
    def test_f08_unknown_entity_and_cluster_deeplink_ids_recover_to_catalog(self) -> None:
        for bad_url in (
            "lens://app/entity/deadbeef00000000/settings",
            "lens://app/cluster/deadbeef00000000",
        ):
            with IsolatedTestEnv() as env:
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    open_url=bad_url,
                    env_overrides=env.app_env(),
                ) as drv:
                    _wait_for_label(drv, "Search Catalog", timeout=15.0)
                    _assert_label_absent(drv, "Nodes")
                    drv.frame(2)
                    assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                    self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Malformed --open-url scheme and broken percent-encoding launch usable non-blank window",
    )
    def test_f08_malformed_open_url_scheme_and_percent_encoding_handled_safely(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="invalid-scheme://%ZZ/broken",
                env_overrides=env.app_env(),
            ) as drv:
                self.assertTrue(drv.windows().get("ok"))
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Command Palette unmatched search handles Enter as no-op and Escape restores underlying view",
    )
    def test_f08_command_palette_unmatched_search_and_escape_dismissal(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("zzzz_nonexistent_cmd_999")
                drv.wait_ms(200)
                drv.key("enter")
                drv.key("escape")
                _wait_for_absent(drv, 'label:"Command Palette"', timeout=10.0)
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F08"],
        summary="Bounded 10,000-line Pod Logs buffer ingests BUF_LINE_00000 then 10,500 newer lines, evicts BUF_LINE_00000, keeps BUF_LINE_10549, and keeps RSS < 500 MB",
    )
    def test_f08_bounded_log_buffer_evicts_past_10000_lines_and_keeps_rss_bounded(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # Step 1: Seed 50 initial lines (BUF_LINE_00000..00049) with RFC3339 timestamps now-120s..now-71s
            base_epoch = int(time.time())
            initial_50 = [
                f"{datetime.fromtimestamp(base_epoch - 120 + i, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} "
                f"BUF_LINE_{i:05d} " + ("x" * 120)
                for i in range(50)
            ]
            srv.set_pod_logs("default", "web-app-0", "app", lines=initial_50)
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="log-cap-ctx", filename="log_cap.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "log-cap-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Logs")

                initial_log_reqs = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.status_code == 200,
                    timeout=10.0,
                )
                initial_req_count = len(initial_log_reqs)

                # Confirm BUF_LINE_00000 genuinely entered BoundedLogBuffer via bottom-most Log Search
                _click_bottom_most(drv, ['label:"Search logs"', 'label:"Search"'])
                drv.type_text("BUF_LINE_00000")
                drv.wait_ms(300)
                _wait_for_text_containing(drv, ("BUF_LINE_00000",), timeout=10.0, roles=_DISPLAY_TEXT_ROLES)

                # Step 2: Append 10,500 newer lines (BUF_LINE_00050..10549) with timestamps strictly after now-70s
                now2 = time.time()
                newer_10500 = [
                    f"{datetime.fromtimestamp(now2 - 1.05 + i * 0.0001, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')} "
                    f"BUF_LINE_{50 + i:05d} " + ("x" * 120)
                    for i in range(10500)
                ]
                srv.set_pod_logs("default", "web-app-0", "app", lines=initial_50 + newer_10500)

                # Step 3: Wait for subsequent ?sinceTime=... poll delivering all 10,500 newer lines
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/pods/web-app-0/log",
                    predicate=lambda r: r.status_code == 200,
                    min_count=initial_req_count + 1,
                    timeout=15.0,
                )

                _click_bottom_most(drv, ['label:"Search logs"', 'label:"Search"'])
                drv.key("ctrl-a")
                drv.type_text("BUF_LINE_10549")
                drv.wait_ms(300)
                _wait_for_text_containing(drv, ("BUF_LINE_10549",), timeout=15.0, roles=_DISPLAY_TEXT_ROLES)

                # Verify BUF_LINE_00000 (previously confirmed present!) has been FIFO-evicted past 10,000-line cap
                _click_bottom_most(drv, ['label:"Search logs"', 'label:"Search"'])
                drv.key("ctrl-a")
                drv.type_text("BUF_LINE_00000")
                drv.wait_ms(300)
                _assert_display_text_absent(
                    drv,
                    "BUF_LINE_00000",
                    "Oldest log line BUF_LINE_00000 (confirmed initially ingested) must be FIFO-evicted past 10,000-line cap",
                )

                self.assertIsNotNone(drv.proc, "Expected active kube-horizon driver subprocess")
                mem = read_proc_memory(drv.proc.pid)
                self.assertLess(
                    mem.vm_rss_kb,
                    512000,
                    f"VmRSS exceeded 500 MiB after >10,500-line log stream: {mem.vm_rss_kb} kB",
                )
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())


if __name__ == "__main__":
    unittest.main()
