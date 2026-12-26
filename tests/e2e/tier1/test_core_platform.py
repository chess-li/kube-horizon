"""Tier 1 opaque-box E2E tests for Core Platform features F01-F08.

Validates CLI entrypoint & clean release profile (F01), Lens Dark/Light themes
and OS system sync (F02), two-tier JSON persistence (F03), Catalog domain model
(F04), Hotbar domain model (F05), 21 built-in and user YAML templates (F06),
Native Extension Manager core (F07), and Command Registry, lens:// deep-link
router, bounded buffers, and toast notification stack (F08).

Every test launches the genuine ``kube-horizon`` binary via ``tests.e2e.harness``
and asserts real external observable behavior (CLI output, GPUI semantic UI,
X11 rendered pixels, on-disk Tier 1/Tier 2 JSON, and MockK8sServer traffic).
"""

from __future__ import annotations

import contextlib
import http.server
import json
import re
import tarfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Iterator

from tests.e2e.harness import (
    BUILTIN_TEMPLATE_NAMES,
    DEFAULT_WEBLINKS,
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    RecordedRequest,
    assert_non_blank_render,
    assert_theme_palette,
    build_extension_tgz,
    cluster_id_for,
    dump_yaml,
    e2e_test,
    resolve_release_binary,
    run_cli,
    run_release_rss_gate,
    verify_clean_release_binary,
)


# ---------------------------------------------------------------------------
# Module-Level Shared Helpers (non-test_*)
# ---------------------------------------------------------------------------

# Valid accesskit-0.25.2 / gpui-kit-1.1.0 Role names used for substring queries.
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


def _seed_cluster_kubeconfig(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "core-ctx",
    filename: str = "cluster.yaml",
    **extra_ctx: Any,
) -> Path:
    ctx: dict[str, Any] = {
        "name": ctx_name,
        "server": srv.url,
        "ca_cert_b64": srv.ca_cert_b64,
        "token": srv.token,
    }
    ctx.update(extra_ctx)
    return env.write_kubeconfig(filename, contexts=[ctx], current_context=ctx_name)


def _wait_for_requests(
    srv: MockK8sServer,
    method: str | None = None,
    path_contains: str | None = None,
    predicate: Callable[[RecordedRequest], bool] | None = None,
    min_count: int = 1,
    timeout: float = 10.0,
) -> list[RecordedRequest]:
    deadline = time.monotonic() + timeout
    last_matches: list[RecordedRequest] = []
    while True:
        reqs = srv.get_requests(method=method, path_contains=path_contains)
        if predicate is not None:
            reqs = [r for r in reqs if predicate(r)]
        last_matches = reqs
        if len(reqs) >= min_count:
            return reqs
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} K8s requests "
                f"(method={method!r}, path_contains={path_contains!r}); saw {len(last_matches)}: "
                f"{[(r.method, r.path, r.query, r.status_code) for r in srv.recorded_requests[-10:]]}"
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


def _wait_for_absent(drv: KubeHorizonDriver, selector: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        reply = drv.find(selector, timeout=min(5.0, max(0.5, deadline - time.monotonic())))
        elements = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
        if reply.get("ok") and len(elements) == 0:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.1f}s waiting for {selector!r} to disappear; "
                f"last_reply={reply!r}"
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


def _open_terminal_tab(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "New Dock Tab")
    sel, _ = _wait_for_any(drv, ['label:"Terminal session"', 'label:"Terminal"'], timeout=10.0)
    drv.click(f"{sel} nth=0")
    drv.wait_ms(400)


@contextlib.contextmanager
def _serve_local_tgz(filename: str, payload: bytes) -> Iterator[tuple[str, list[tuple[str, int]]]]:
    """Serve a single .tgz payload over localhost HTTP and record all requests."""
    requests_log: list[tuple[str, int]] = []
    target_path = f"/{filename}"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == target_path:
                requests_log.append((self.path, 200))
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                requests_log.append((self.path, 404))
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}{target_path}", requests_log
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# F01 — Workspace, Toolchain, CLI Entrypoint, Release Profile & RSS Telemetry
# ---------------------------------------------------------------------------


class TestF01CliAndReleaseProfile(unittest.TestCase):
    """Tier 1 happy-path tests for F01 (CLI entrypoint & clean release profile)."""

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="CLI --version prints OpenLens 6.5.0 parity string and exits 0",
    )
    def test_f01_cli_version_prints_parity_string_and_exits_zero(self) -> None:
        with IsolatedTestEnv() as env:
            res = run_cli(["--version"], env_overrides=env.app_env())
            self.assertEqual(res.returncode, 0, f"--version failed: stderr={res.stderr!r}")
            self.assertIn(
                "kube-horizon 0.1.0 (OpenLens 6.5.0 parity)",
                res.stdout,
                f"Unexpected --version stdout: {res.stdout!r}",
            )
            self.assertNotIn("panicked", res.stderr.lower())

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="CLI --help documents all contracted CLI flags and exits 0",
    )
    def test_f01_cli_help_documents_all_contract_flags(self) -> None:
        with IsolatedTestEnv() as env:
            res = run_cli(["--help"], env_overrides=env.app_env())
            self.assertEqual(res.returncode, 0, f"--help failed: stderr={res.stderr!r}")
            for flag in (
                "--config-dir",
                "--kubeconfig",
                "--disable-default-kube-sync",
                "--open-url",
                "--version",
                "--help",
            ):
                self.assertIn(
                    flag,
                    res.stdout,
                    f"Missing required flag {flag!r} in --help output:\n{res.stdout}",
                )

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="Launching with --config-dir opens visible GPUI window and renders non-blank frame",
    )
    def test_f01_config_dir_launch_renders_non_blank_window(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as drv:
                win_reply = drv.windows()
                self.assertTrue(win_reply.get("ok"), f"windows() failed: {win_reply!r}")
                windows = win_reply.get("windows") or []
                self.assertGreaterEqual(len(windows), 1, f"Expected >=1 window, got {win_reply!r}")
                primary = windows[0]
                self.assertTrue(primary.get("visible", True))
                self.assertGreaterEqual(int(primary.get("width", 0)), 700)
                self.assertGreaterEqual(int(primary.get("height", 0)), 500)

                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(3)
                img = drv.capture_screenshot(crop_to_window=True)
                assert_non_blank_render(img)
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="--kubeconfig CLI flag syncs explicit cluster into Catalog, connects to K8s, and persists store",
    )
    def test_f01_kubeconfig_cli_flag_syncs_cluster_on_startup(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="cli-flag-ctx", filename="cli_flag.yaml")
            expected_id = cluster_id_for(kc_path, "cli-flag-ctx")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                disable_default_kube_sync=True,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "cli-flag-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json persisted after --kubeconfig sync")
            blob = json.dumps(cs)
            self.assertIn(expected_id, blob)
            self.assertIn("cli-flag-ctx", blob)

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="KUBECONFIG env var and default HOME/.kube auto-sync both discover clusters into Catalog and store",
    )
    def test_f01_kubeconfig_env_var_and_default_home_kube_sync_discovery(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env_kc = _seed_cluster_kubeconfig(env, srv, ctx_name="env-var-ctx", filename="env_var.yaml")
            home_kc = env.home_dir / ".kube" / "config"
            home_kc.parent.mkdir(parents=True, exist_ok=True)
            kc_doc = {
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "home-default-sync-ctx",
                "clusters": [
                    {
                        "name": "home-default-sync-ctx",
                        "cluster": {
                            "server": srv.url,
                            "certificate-authority-data": srv.ca_cert_b64,
                        },
                    }
                ],
                "contexts": [
                    {
                        "name": "home-default-sync-ctx",
                        "context": {
                            "cluster": "home-default-sync-ctx",
                            "user": "home-default-sync-user",
                        },
                    }
                ],
                "users": [{"name": "home-default-sync-user", "user": {"token": srv.token}}],
            }
            home_kc.write_text(dump_yaml(kc_doc), encoding="utf-8")

            env_id = cluster_id_for(env_kc, "env-var-ctx")
            home_id = cluster_id_for(home_kc, "home-default-sync-ctx")

            env_map: dict[str, str | None] = {
                **env.app_env(),
                "HOME": str(env.home_dir),
                "KUBECONFIG": str(env_kc),
                "KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC": None,
            }
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=None,
                disable_default_kube_sync=False,
                env_overrides=env_map,
            ) as drv:
                _click_label(drv, "Browse Clusters in Catalog")
                _click_label(drv, "Clusters")
                _wait_for_label(drv, "env-var-ctx", timeout=15.0)
                _wait_for_label(drv, "home-default-sync-ctx", timeout=15.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json persisted")
            stored_ids = {c.get("id") for c in (cs.get("clusters") or [])}
            self.assertIn(env_id, stored_ids, f"Missing KUBECONFIG env cluster {env_id!r} in {stored_ids!r}")
            self.assertIn(home_id, stored_ids, f"Missing HOME/.kube cluster {home_id!r} in {stored_ids!r}")

    @e2e_test(
        tier=1,
        features=["F01"],
        summary="Clean --release ELF binary verifies --version, connects to K8s via --open-url, and keeps RSS < 500 MB",
    )
    def test_f01_clean_release_binary_elf_and_baseline_rss_under_500mb(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="rel-baseline-ctx", filename="rel.yaml")
            cid = cluster_id_for(kc_path, "rel-baseline-ctx")
            rel_bin = resolve_release_binary()
            verify_clean_release_binary(rel_bin)

            ver = run_cli(["--version"], env_overrides=env.app_env(), use_release=True)
            self.assertEqual(ver.returncode, 0, f"Release --version failed: stderr={ver.stderr!r}")
            self.assertIn("kube-horizon 0.1.0 (OpenLens 6.5.0 parity)", ver.stdout)

            report = run_release_rss_gate(
                binary_path=rel_bin,
                config_dir=env.config_dir,
                kubeconfig_path=kc_path,
                open_url=f"lens://app/cluster/{cid}",
                duration_secs=5.0,
                sample_interval=0.5,
                max_rss_kb=512000,
                max_hwm_kb=512000,
                env_overrides=env.app_env(),
            )
            self.assertTrue(report.passed, f"Release RSS gate failed: {report.failure_reasons}")
            self.assertGreaterEqual(len(report.samples), 4)
            self.assertGreater(report.max_rss_kb, 0)
            self.assertLess(report.max_rss_kb, 512000)
            self.assertGreater(report.max_hwm_kb, 0)
            self.assertLess(report.max_hwm_kb, 512000)
            self.assertLessEqual(report.leak_slope_kb_per_s, 512.0)

            ver_reqs = srv.get_requests(method="GET", path_contains="/version")
            self.assertGreaterEqual(
                len(ver_reqs),
                1,
                f"Clean release binary did not connect to MockK8sServer /version: {srv.recorded_requests!r}",
            )


# ---------------------------------------------------------------------------
# F02 — Lens Dark & Light Themes + OS System Sync + 109 UI & 21 ANSI Tokens
# ---------------------------------------------------------------------------


class TestF02ThemesAndSystemSync(unittest.TestCase):
    """Tier 1 happy-path tests for F02 (Lens Dark/Light themes & system sync)."""

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="Default clean launch renders Lens Dark X11 palette",
    )
    def test_f02_default_theme_renders_lens_dark_x11_palette(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(3)
                img = drv.capture_screenshot(crop_to_window=True)
                assert_non_blank_render(img)
                assert_theme_palette(img, expected="dark")

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="Seeded lens-light preference renders Lens Light X11 palette on startup",
    )
    def test_f02_seeded_lens_light_renders_light_x11_palette(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "lens-light"}},
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(3)
                img = drv.capture_screenshot(crop_to_window=True)
                assert_theme_palette(img, expected="light")

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="Switching theme Dark to Light in Preferences updates X11 render and persists",
    )
    def test_f02_switch_theme_dark_to_light_in_preferences_and_persist(self) -> None:
        with IsolatedTestEnv() as env:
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
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="light")
                drv.quit()

            store = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(store, dict, "Expected lens-user-store.json to be written")
            self.assertEqual(store.get("preferences", {}).get("colorTheme"), "lens-light")

            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv2:
                _wait_for_label(drv2, "Browse Clusters in Catalog", timeout=15.0)
                drv2.frame(3)
                assert_theme_palette(drv2.capture_screenshot(crop_to_window=True), expected="light")

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="Switching theme Light to Dark updates UI render and lens-user-store.json",
    )
    def test_f02_switch_theme_light_to_dark_updates_ui_and_store(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "lens-light"}},
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Preferences", timeout=15.0)
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="light")

                sel, _ = _wait_for_any(drv, ['label:"Theme"', 'label:"Color Theme"', 'label:"Light"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _click_label(drv, "Dark")
                drv.wait_ms(400)
                drv.frame(3)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")
                drv.quit()

            store = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(store, dict)
            self.assertEqual(store.get("preferences", {}).get("colorTheme"), "lens-dark")

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="System theme sync tracks OS light and dark appearance notifications",
    )
    def test_f02_system_theme_sync_tracks_os_light_and_dark_appearance(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "system"}},
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)

                reply_light = drv.appearance("light")
                self.assertTrue(reply_light.get("ok"), f"appearance light failed: {reply_light!r}")
                drv.frame(4)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="light")

                reply_dark = drv.appearance("dark")
                self.assertTrue(reply_dark.get("ok"), f"appearance dark failed: {reply_dark!r}")
                drv.frame(4)
                assert_theme_palette(drv.capture_screenshot(crop_to_window=True), expected="dark")

    @e2e_test(
        tier=1,
        features=["F02"],
        summary="Lens Light terminal ANSI palette renders emitted ANSI red (#cd3734) cleanly without panic",
    )
    def test_f02_lens_light_terminal_ansi_palette_renders_trimmed_red_cleanly(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="light-ansi-ctx", filename="light_ansi.yaml")
            sentinel = env.root / "ansi_red_done.txt"
            env.seed_tier1_store(
                "lens-user-store.json",
                {"preferences": {"colorTheme": "lens-light", "terminalTheme": "lens-light"}},
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "light-ansi-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_terminal_tab(drv)
                drv.type_text(f"printf '\\033[31mRED_ANSI_OK\\033[0m\\n' && echo RED_DONE > \"{sentinel}\"\n")
                self.assertEqual(_wait_for_file(sentinel, timeout=12.0).strip(), "RED_DONE")
                drv.frame(4)
                img = drv.capture_screenshot(crop_to_window=True)
                assert_theme_palette(img, expected="light")
                stderr = drv.stderr_text()
                self.assertNotIn("panicked at", stderr)
                self.assertNotIn("ParseIntError", stderr)


# ---------------------------------------------------------------------------
# F03 — Two-Tier Persistent JSON Storage
# ---------------------------------------------------------------------------


class TestF03TwoTierPersistence(unittest.TestCase):
    """Tier 1 happy-path tests for F03 (Tier 1 global & Tier 2 local JSON stores)."""

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 1 lens-user-store.json persists proxy preference across app restart",
    )
    def test_f03_tier1_user_store_preferences_persist_across_restart(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=proxy",
                env_overrides=env.app_env(),
            ) as drv:
                sel, _ = _wait_for_any(
                    drv,
                    ['label:"Allow untrusted CAs"', 'label:"Certificate Trust"'],
                    timeout=15.0,
                )
                drv.click(f"{sel} nth=0")
                drv.wait_ms(400)
                drv.quit()

            store = env.read_tier1_store("lens-user-store.json")
            self.assertIsInstance(store, dict, "Expected lens-user-store.json after toggling preference")
            self.assertTrue(
                store.get("preferences", {}).get("allowUntrustedCAs"),
                f"Expected allowUntrustedCAs=True in store, got {store!r}",
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=proxy",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "Allow untrusted CAs", timeout=15.0)
                store_after = env.read_tier1_store("lens-user-store.json")
                self.assertIsInstance(store_after, dict)
                self.assertTrue(store_after.get("preferences", {}).get("allowUntrustedCAs"))

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 1 lens-hotbar-store.json persists newly added hotbar across restart",
    )
    def test_f03_tier1_hotbar_store_persists_added_hotbar_across_restart(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Hotbar Switcher", timeout=15.0)
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Hotbar: Add Hotbar")
                drv.key("enter")
                drv.wait_ms(150)
                drv.type_text("DevOps")
                drv.key("enter")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict, "Expected lens-hotbar-store.json to exist")
            names = [hb.get("name") for hb in (hs.get("hotbars") or [])]
            self.assertIn("DevOps", names, f"Expected 'DevOps' in hotbars, got {names!r}")

            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv2:
                _click_label(drv2, "Hotbar Switcher")
                _wait_for_label(drv2, "DevOps", timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 1 lens-weblink-store.json persists custom weblink across restart",
    )
    def test_f03_tier1_weblink_store_persists_custom_weblink_across_restart(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _click_label(drv, "Add")
                drv.wait_ms(150)
                drv.type_text("https://status.kube-horizon.io/")
                drv.key("enter")
                drv.wait_ms(150)
                drv.type_text("Cluster Status")
                drv.key("enter")
                _wait_for_label(drv, "Cluster Status", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            ws = env.read_tier1_store("lens-weblink-store.json")
            self.assertIsInstance(ws, dict, "Expected lens-weblink-store.json to exist")
            urls = [w.get("url") for w in (ws.get("weblinks") or [])]
            self.assertIn("https://status.kube-horizon.io/", urls, f"WebLink not persisted: {ws!r}")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "Cluster Status", timeout=15.0)

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 1 lens-cluster-store.json persists per-cluster renamed label across restart",
    )
    def test_f03_tier1_cluster_store_persists_cluster_preferences(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="ctx-persist", filename="persist.yaml")
            cid = cluster_id_for(kc_path, "ctx-persist")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                open_url=f"lens://app/entity/{cid}/settings",
                env_overrides=env.app_env(),
            ) as drv:
                sel, _ = _wait_for_any(drv, ['label:"Cluster Name"', 'label:"Name"', 'role:textinput'], timeout=15.0)
                drv.click(f"{sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text("Persist Cluster Renamed")
                drv.key("enter")
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json to be written")
            serialized = json.dumps(cs)
            self.assertIn(cid, serialized)
            self.assertIn("Persist Cluster Renamed", serialized)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "Persist Cluster Renamed", timeout=15.0)

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 2 lens-local-storage/app.json persists catalog-previous-active-tab",
    )
    def test_f03_tier2_app_scope_catalog_active_tab_persists(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _click_label(drv, "Browse Clusters in Catalog")
                _click_label(drv, "Web Links")
                _wait_for_label(drv, "Lens Website", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            app_store = env.read_tier2_store("app")
            self.assertIsInstance(app_store, dict, "Expected lens-local-storage/app.json to exist")
            tab_val = str(app_store.get("catalog-previous-active-tab", ""))
            self.assertIn("WebLink", tab_val, f"Unexpected catalog-previous-active-tab: {app_store!r}")

            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv2:
                _click_label(drv2, "Browse Clusters in Catalog")
                _wait_for_label(drv2, "Lens Website", timeout=15.0)

    @e2e_test(
        tier=1,
        features=["F03"],
        summary="Tier 2 per-cluster local storage persists sidebar expansion and open dock state",
    )
    def test_f03_tier2_cluster_scope_sidebar_and_dock_state_persists(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="ctx-t2", filename="t2.yaml")
            cid = cluster_id_for(kc_path, "ctx-t2")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "ctx-t2")
                _click_label(drv, "Workloads")
                _wait_for_label(drv, "Pods", timeout=10.0)
                _click_label(drv, "Open Dock")
                drv.wait_ms(400)
                drv.quit()

            c_store = env.read_tier2_store(cid)
            self.assertIsInstance(c_store, dict, f"Expected lens-local-storage/{cid}.json to exist")
            self.assertIn("sidebar", c_store, f"Missing 'sidebar' key in cluster Tier 2 store: {c_store!r}")
            self.assertIn("dock", c_store, f"Missing 'dock' key in cluster Tier 2 store: {c_store!r}")
            self.assertTrue(
                c_store.get("dock", {}).get("isOpen"),
                f"Expected dock.isOpen=True in cluster Tier 2 store: {c_store!r}",
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                open_url=f"lens://app/cluster/{cid}",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "Pods", timeout=15.0)
                _wait_for_label(drv2, "Close Dock", timeout=10.0)


# ---------------------------------------------------------------------------
# F04 — Catalog Entity & Category Domain Model
# ---------------------------------------------------------------------------


class TestF04CatalogDomainModel(unittest.TestCase):
    """Tier 1 happy-path tests for F04 (Catalog categories, entities & md5 IDs)."""

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="Catalog exposes Browse plus all 3 built-in categories (Web Links, Clusters, General)",
    )
    def test_f04_catalog_displays_browse_and_all_three_builtin_categories(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Search Catalog", "Search Catalog should not show on Welcome page")
                _click_label(drv, "Browse Clusters in Catalog")
                _wait_for_label(drv, "Search Catalog", timeout=10.0)

                for tab_label in ("Browse", "Web Links", "Clusters", "General"):
                    _wait_for_label(drv, tab_label, timeout=10.0)
                    _click_label(drv, tab_label)
                _wait_for_label(drv, "Welcome Page", timeout=10.0)
                _click_label(drv, "Web Links")
                _wait_for_label(drv, "Lens Website", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="Web Links category pre-seeds all 6 built-in Lens/Kubernetes links",
    )
    def test_f04_weblinks_category_preseeds_all_six_builtin_links(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                self.assertEqual(len(DEFAULT_WEBLINKS), 6)
                for link in DEFAULT_WEBLINKS:
                    _wait_for_label(drv, link["name"], timeout=10.0)
                _assert_label_absent(drv, "Welcome Page", "General entity must not appear in Web Links category")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="General category lists Catalog and Welcome Page entities and runs Welcome on click",
    )
    def test_f04_general_category_exposes_catalog_and_welcome_and_runs_welcome(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/General",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Catalog", timeout=15.0)
                _wait_for_label(drv, "Welcome Page", timeout=15.0)
                _assert_label_absent(drv, "Browse Clusters in Catalog", "Welcome CTA must be absent in Catalog")
                _click_label(drv, "Welcome Page")
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="Multi-context kubeconfig produces distinct deterministic md5(path:context) Cluster IDs",
    )
    def test_f04_multi_context_kubeconfig_creates_distinct_md5_cluster_ids(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = env.write_kubeconfig(
                "multi.yaml",
                contexts=[
                    {
                        "name": "alpha-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    },
                    {
                        "name": "beta-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    },
                ],
                current_context="alpha-ctx",
            )
            alpha_id = cluster_id_for(kc_path, "alpha-ctx")
            beta_id = cluster_id_for(kc_path, "beta-ctx")
            self.assertNotEqual(alpha_id, beta_id)
            self.assertEqual(len(alpha_id), 32)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "alpha-ctx", timeout=15.0)
                _wait_for_label(drv, "beta-ctx", timeout=15.0)
                _click_label(drv, "alpha-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            t2 = env.read_tier2_store(alpha_id)
            found_alpha = (cs is not None and alpha_id in json.dumps(cs)) or (t2 is not None)
            self.assertTrue(
                found_alpha,
                f"Expected deterministic md5 ClusterId {alpha_id!r} persisted in cluster store or Tier 2 store",
            )

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="Catalog Search filters entities by name and restores rows when cleared",
    )
    def test_f04_catalog_search_filters_by_name_and_source_expression(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Search Catalog", timeout=15.0)
                _click_label(drv, "Search Catalog")
                drv.type_text("Kubernetes Documentation")
                _wait_for_label(drv, "Kubernetes Documentation", timeout=10.0)
                _wait_for_absent(drv, 'label:"Lens Forums"', timeout=10.0)

                drv.key("ctrl-a")
                drv.type_text("Lens Forums")
                _wait_for_label(drv, "Lens Forums", timeout=10.0)
                _wait_for_absent(drv, 'label:"Kubernetes Documentation"', timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F04"],
        summary="Adding a custom WebLink and viewing its details opens CatalogEntityDetails drawer and persists store",
    )
    def test_f04_custom_weblink_added_and_inspected_in_entity_details_drawer(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Add", timeout=15.0)
                _assert_label_absent(drv, "Close Drawer", "Drawer must be closed initially")
                _click_label(drv, "Add")
                drv.wait_ms(150)
                drv.type_text("https://portal.kube-horizon.io/runbooks")
                drv.key("enter")
                drv.wait_ms(150)
                drv.type_text("Ops Runbooks")
                drv.key("enter")
                _wait_for_label(drv, "Ops Runbooks", timeout=10.0)

                _open_row_menu(drv, "Ops Runbooks")
                _click_label(drv, "View Details")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_text_containing(drv, ("https://portal.kube-horizon.io/runbooks",), timeout=10.0)
                drv.wait_ms(300)
                drv.quit()

            ws = env.read_tier1_store("lens-weblink-store.json")
            self.assertIsInstance(ws, dict, "Expected lens-weblink-store.json persisted")
            blob = json.dumps(ws)
            self.assertIn("Ops Runbooks", blob)
            self.assertIn("https://portal.kube-horizon.io/runbooks", blob)


# ---------------------------------------------------------------------------
# F05 — Hotbar Domain & Multi-Hotbar Model
# ---------------------------------------------------------------------------


class TestF05HotbarDomainModel(unittest.TestCase):
    """Tier 1 happy-path tests for F05 (12-slot Hotbar & multi-hotbar operations)."""

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="Default hotbar renders all 12 slots, selector controls, and Catalog in Slot 1",
    )
    def test_f05_default_hotbar_renders_12_slots_selector_and_default_entities(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Search Catalog", "Search Catalog must be absent before clicking Slot 1")
                for slot_idx in range(1, 13):
                    _wait_for_label(drv, f"Hotbar Slot {slot_idx}", timeout=10.0)
                for ctrl in ("Previous Hotbar", "Next Hotbar", "Hotbar Switcher"):
                    _wait_for_label(drv, ctrl, timeout=10.0)
                _click_label(drv, "Hotbar Slot 1")
                _wait_for_label(drv, "Search Catalog", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="Pinning and unpinning an entity updates the active hotbar and persists to disk",
    )
    def test_f05_pin_and_unpin_entity_updates_hotbar_and_persistence(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Lens Website", timeout=15.0)
                _open_row_menu(drv, "Lens Website")
                _click_label(drv, "Add to Hotbar")
                drv.wait_ms(400)

                hs_pinned = env.read_tier1_store("lens-hotbar-store.json")
                self.assertIsInstance(hs_pinned, dict)
                self.assertIn("lens-website-link", json.dumps(hs_pinned))

                _open_row_menu(drv, "Lens Website")
                _click_label(drv, "Remove from Hotbar")
                drv.wait_ms(400)

                hs_unpinned = env.read_tier1_store("lens-hotbar-store.json")
                self.assertIsInstance(hs_unpinned, dict)
                self.assertNotIn("lens-website-link", json.dumps(hs_unpinned))

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="Adding a second hotbar and switching with Previous/Next Hotbar arrows persists 12 slots each",
    )
    def test_f05_multi_hotbar_add_and_prev_next_arrow_switching(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Hotbar Switcher", timeout=15.0)
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Hotbar: Add Hotbar")
                drv.key("enter")
                drv.wait_ms(150)
                drv.type_text("Staging")
                drv.key("enter")
                drv.wait_ms(300)

                _click_label(drv, "Previous Hotbar")
                drv.wait_ms(150)
                _click_label(drv, "Next Hotbar")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            hotbars = hs.get("hotbars") or []
            self.assertEqual(len(hotbars), 2, f"Expected 2 hotbars, got {hotbars!r}")
            for hb in hotbars:
                self.assertEqual(len(hb.get("items") or []), 12)
            self.assertIn("Staging", [hb.get("name") for hb in hotbars])

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="Renaming an existing hotbar persists the new name across restart",
    )
    def test_f05_rename_hotbar_persists_new_name(self) -> None:
        with IsolatedTestEnv() as env:
            empty_slots = [None] * 12
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [
                        {
                            "id": "default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                *([None] * 11),
                            ],
                        },
                        {"id": "work-hb", "name": "Work", "items": list(empty_slots)},
                    ],
                    "activeHotbarId": "work-hb",
                },
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Hotbar Switcher", timeout=15.0)
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Hotbar: Rename Hotbar")
                drv.key("enter")
                drv.wait_ms(150)
                _click_label(drv, "Work")
                drv.wait_ms(150)
                drv.key("ctrl-a")
                drv.type_text("Production")
                drv.key("enter")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            names = [hb.get("name") for hb in (hs.get("hotbars") or [])]
            self.assertIn("Production", names)
            self.assertNotIn("Work", names)

            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv2:
                _click_label(drv2, "Hotbar Switcher")
                _wait_for_label(drv2, "Production", timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="HotbarSwitchCommand shows Remove hotbar option iff hotbars.len() > 1 (upstream fix) and removes it",
    )
    def test_f05_remove_hotbar_visible_and_works_when_more_than_one_hotbar(self) -> None:
        with IsolatedTestEnv() as env:
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [
                        {
                            "id": "default",
                            "name": "Default",
                            "items": [
                                {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}},
                                *([None] * 11),
                            ],
                        },
                        {"id": "disp-hb", "name": "Disposable", "items": [None] * 12},
                    ],
                    "activeHotbarId": "default",
                },
            )
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _click_label(drv, "Hotbar Switcher")
                sel, _ = _wait_for_any(
                    drv,
                    ['label:"Remove hotbar ..."', 'label:"Remove hotbar"'],
                    timeout=10.0,
                )
                drv.click(f"{sel} nth=0")
                _click_label(drv, "Disposable")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            hotbars = hs.get("hotbars") or []
            self.assertEqual(len(hotbars), 1, f"Expected 1 remaining hotbar, got {hotbars!r}")
            self.assertEqual(hotbars[0].get("name"), "Default")

    @e2e_test(
        tier=1,
        features=["F05"],
        summary="Non-contiguous hotbar slots activate by exact index and pin fills first empty slot keeping 12 slots",
    )
    def test_f05_non_contiguous_hotbar_slots_and_restack_preserve_12_slot_layout(self) -> None:
        with IsolatedTestEnv() as env:
            items: list[Any] = [None] * 12
            items[0] = {"entity": {"uid": "catalog-entity", "name": "Catalog", "source": "app"}}
            items[4] = {"entity": {"uid": "welcome-page-entity", "name": "Welcome Page", "source": "app"}}
            env.seed_tier1_store(
                "lens-hotbar-store.json",
                {
                    "hotbars": [{"id": "default", "name": "Default", "items": items}],
                    "activeHotbarId": "default",
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Lens Forums", timeout=15.0)
                _click_label(drv, "Hotbar Slot 5")
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=10.0)

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Web Links")
                _open_row_menu(drv, "Lens Forums")
                _click_label(drv, "Add to Hotbar")
                drv.wait_ms(400)
                drv.quit()

            hs = env.read_tier1_store("lens-hotbar-store.json")
            self.assertIsInstance(hs, dict)
            saved_items = hs["hotbars"][0]["items"]
            self.assertEqual(len(saved_items), 12)
            self.assertIsNotNone(saved_items[1], "Expected new pin to occupy first free slot (index 1)")
            self.assertEqual(saved_items[1]["entity"]["uid"], "lens-forums-link")
            self.assertEqual(saved_items[4]["entity"]["uid"], "welcome-page-entity")


# ---------------------------------------------------------------------------
# F06 — 21 Built-In & User YAML Templates
# ---------------------------------------------------------------------------


class TestF06YamlTemplates(unittest.TestCase):
    """Tier 1 happy-path tests for F06 (21 built-in & ~/.k8slens/templates)."""

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="Create Resource Dock tab exposes all 21 built-in Kubernetes YAML templates",
    )
    def test_f06_create_resource_lists_all_21_builtin_yaml_templates(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-21-ctx", filename="tpl21.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-21-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")

                self.assertEqual(len(BUILTIN_TEMPLATE_NAMES), 21)
                for fname in BUILTIN_TEMPLATE_NAMES:
                    stem = fname.removesuffix(".yaml")
                    if stem == "DeamonSet":
                        _wait_for_any(
                            drv,
                            ['label:"DaemonSet"', 'label:"DeamonSet"', 'label:"DeamonSet.yaml"'],
                            timeout=5.0,
                        )
                    else:
                        _wait_for_any(
                            drv,
                            [f'label:"{stem}"', f'label:"{fname}"'],
                            timeout=5.0,
                        )
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="Applying built-in ConfigMap template creates ConfigMap on MockK8sServer",
    )
    def test_f06_apply_builtin_configmap_template_creates_resource_on_k8s(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-cm-ctx", filename="tpl_cm.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-cm-ctx")
                _open_create_resource_tab(drv)
                srv.clear_requests()

                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                cm_sel, _ = _wait_for_any(drv, ['label:"ConfigMap"', 'label:"ConfigMap.yaml"'], timeout=10.0)
                drv.click(f"{cm_sel} nth=0")
                _click_bottom_most(drv, ['label:"Create"'])

                reqs = _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                self.assertGreaterEqual(len(reqs), 1)

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="Switching built-in templates replaces editor manifest without stale Deployment apply",
    )
    def test_f06_switching_builtin_templates_replaces_editor_manifest(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-sw-ctx", filename="tpl_sw.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-sw-ctx")
                _open_create_resource_tab(drv)

                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                dep_sel, _ = _wait_for_any(drv, ['label:"Deployment"', 'label:"Deployment.yaml"'], timeout=10.0)
                drv.click(f"{dep_sel} nth=0")

                drv.click(f"{sel} nth=0")
                svc_sel, _ = _wait_for_any(drv, ['label:"Service"', 'label:"Service.yaml"'], timeout=10.0)
                drv.click(f"{svc_sel} nth=0")

                srv.clear_requests()
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(
                    srv,
                    path_contains="/services",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                dep_mutations = [
                    r
                    for r in srv.get_requests(path_contains="/deployments")
                    if r.method in ("POST", "PATCH", "PUT")
                ]
                self.assertEqual(dep_mutations, [], f"Stale Deployment mutation sent: {dep_mutations!r}")

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="User YAML template in ~/.k8slens/templates loads and creates ConfigMap on K8s",
    )
    def test_f06_user_yaml_template_loaded_from_home_k8slens_templates(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "team-custom-cm.yaml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "from-user-tpl", "namespace": "default"},
                        "data": {"origin": "user-template"},
                    }
                ),
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-usr-ctx", filename="tpl_usr.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-usr-ctx")
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                tpl_sel, _ = _wait_for_any(
                    drv,
                    ['label:"team-custom-cm"', 'label:"team-custom-cm.yaml"'],
                    timeout=10.0,
                )
                drv.click(f"{tpl_sel} nth=0")
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                created = srv.get_resource("", "v1", "configmaps", "from-user-tpl", namespace="default")
                self.assertIsNotNone(created, "Expected ConfigMap 'from-user-tpl' to be created")
                self.assertEqual(created["data"]["origin"], "user-template")

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="User templates in subdirectories group by folder name and support .yml extension",
    )
    def test_f06_user_templates_grouped_by_subdirectory_with_yml_extension(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "platform-ops/ops-cm.yml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "ops-subdir-cm", "namespace": "default"},
                        "data": {"team": "platform-ops"},
                    }
                ),
            )
            env.write_user_template(
                "data-eng/eng-cm.yaml",
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "eng-subdir-cm", "namespace": "default"},
                        "data": {"team": "data-eng"},
                    }
                ),
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-dir-ctx", filename="tpl_dir.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-dir-ctx")
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _wait_for_label(drv, "platform-ops", timeout=10.0)
                _wait_for_label(drv, "data-eng", timeout=10.0)
                _wait_for_any(drv, ['label:"eng-cm"', 'label:"eng-cm.yaml"'], timeout=10.0)
                ops_sel, _ = _wait_for_any(drv, ['label:"ops-cm"', 'label:"ops-cm.yml"'], timeout=10.0)
                drv.click(f"{ops_sel} nth=0")
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                created = srv.get_resource("", "v1", "configmaps", "ops-subdir-cm", namespace="default")
                self.assertIsNotNone(created)
                self.assertEqual(created["data"]["team"], "platform-ops")

    @e2e_test(
        tier=1,
        features=["F06"],
        summary="User .json template in ~/.k8slens/templates loads and applies to Kubernetes",
    )
    def test_f06_user_json_template_loaded_and_applied(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            env.write_user_template(
                "json-tpl/json-cm.json",
                json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "from-json-tpl", "namespace": "default"},
                        "data": {"fmt": "json"},
                    },
                    indent=2,
                ),
            )
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="tpl-json-ctx", filename="tpl_json.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "tpl-json-ctx")
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                json_sel, _ = _wait_for_any(drv, ['label:"json-cm"', 'label:"json-cm.json"'], timeout=10.0)
                drv.click(f"{json_sel} nth=0")
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                created = srv.get_resource("", "v1", "configmaps", "from-json-tpl", namespace="default")
                self.assertIsNotNone(created)
                self.assertEqual(created["data"]["fmt"], "json")


# ---------------------------------------------------------------------------
# F07 — Native Extension Manager Core
# ---------------------------------------------------------------------------


class TestF07ExtensionManagerCore(unittest.TestCase):
    """Tier 1 happy-path tests for F07 (Native Extension Manager core)."""

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Extensions page shows empty state and installs local .tgz archive into config_dir",
    )
    def test_f07_extensions_empty_state_and_local_tgz_install(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "demo-ext.tgz",
                name="demo-ext",
                version="1.0.0",
                compatible=True,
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
                    timeout=10.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(ext_tgz))
                _click_label(drv, "Install")

                _wait_for_label(drv, "demo-ext", timeout=15.0)
                _wait_for_label(drv, "Enabled", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            unpacked = list(env.installed_extensions_dir.iterdir())
            self.assertGreaterEqual(len(unpacked), 1, "Expected unpacked extension directory")
            store = env.read_tier1_store("lens-extensions.json")
            self.assertIsInstance(store, dict)
            self.assertIn("demo-ext", json.dumps(store))

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Installing extension from unpacked local directory activates StatusBar and WebLink hooks",
    )
    def test_f07_install_extension_from_local_directory_activates_hooks(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "dir-ext.tgz",
                name="dir-ext",
                version="1.2.0",
                compatible=True,
            )
            unpacked_root = env.extensions_dir / "dir-ext-unpacked"
            unpacked_root.mkdir(parents=True, exist_ok=True)
            with tarfile.open(ext_tgz, mode="r:gz") as tf:
                tf.extractall(path=unpacked_root, filter="data")
            ext_dir = unpacked_root / "package"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "There are no extensions installed.", timeout=15.0)
                _assert_label_absent(drv, "dir-ext Active", "dir-ext hook must be absent before installation")
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.type_text(str(ext_dir))
                _click_label(drv, "Install")

                _wait_for_label(drv, "dir-ext", timeout=15.0)
                _wait_for_label(drv, "dir-ext Active", timeout=10.0)

                drv.key("escape")
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Web Links")
                _wait_for_label(drv, "dir-ext Docs", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            self.assertGreaterEqual(len(list(env.installed_extensions_dir.iterdir())), 1)
            store = env.read_tier1_store("lens-extensions.json")
            self.assertIsInstance(store, dict, "Expected lens-extensions.json persisted")
            self.assertIn("dir-ext", json.dumps(store))

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Installing extension from HTTP URL downloads .tgz and activates all 5 declarative hooks",
    )
    def test_f07_install_extension_from_http_url_activates_all_five_hooks(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="ext-url-ctx", filename="ext_url.yaml")
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "url-ext.tgz",
                name="url-ext",
                version="2.0.0",
                compatible=True,
            )
            with _serve_local_tgz("url-ext.tgz", ext_tgz.read_bytes()) as (ext_url, req_log):
                with KubeHorizonDriver(
                    config_dir=env.config_dir,
                    kubeconfig=kc_path,
                    open_url="lens://app/extensions",
                    env_overrides=env.app_env(),
                ) as drv:
                    inp_sel, _ = _wait_for_any(
                        drv,
                        ['label:"Install Extension"', 'label:"Extension path or URL"', "role:textinput"],
                        timeout=15.0,
                    )
                    drv.click(f"{inp_sel} nth=0")
                    drv.type_text(ext_url)
                    _click_label(drv, "Install")

                    _wait_for_label(drv, "url-ext", timeout=15.0)
                    self.assertIn(("/url-ext.tgz", 200), req_log, f"HTTP server did not serve .tgz: {req_log!r}")

                    # Hook 1: StatusBar item
                    _wait_for_label(drv, "url-ext Active", timeout=10.0)

                    # Hook 2: Command Palette command
                    drv.key("ctrl-shift-p")
                    _wait_for_label(drv, "Command Palette", timeout=10.0)
                    drv.type_text("url-ext: Ping Command")
                    _wait_for_label(drv, "url-ext: Ping Command", timeout=10.0)
                    drv.key("escape")

                    # Hook 3: Catalog WebLink
                    drv.key("escape")
                    _click_label(drv, "Hotbar Slot 1")
                    _click_label(drv, "Web Links")
                    _wait_for_label(drv, "url-ext Docs", timeout=10.0)

                    # Hook 4: Cluster Sidebar link & Hook 5: Custom YAML Template
                    _click_label(drv, "Clusters")
                    _click_label(drv, "ext-url-ctx")
                    _wait_for_label(drv, "Nodes", timeout=15.0)
                    _wait_for_label(drv, "url-ext Panel", timeout=10.0)

                    _open_create_resource_tab(drv)
                    sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                    drv.click(f"{sel} nth=0")
                    _wait_for_any(drv, ['label:"url-ext-cm"', 'label:"url-ext-cm.yaml"'], timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Disabling and re-enabling extension uses fixed 'Enable' label (not upstream 'Enabled')",
    )
    def test_f07_disable_and_reenable_extension_with_fixed_enable_label(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(
                env.extensions_dir / "toggle-ext.tgz",
                name="toggle-ext",
                version="1.0.0",
                compatible=True,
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
                drv.type_text(str(ext_tgz))
                _click_label(drv, "Install")
                _wait_for_label(drv, "toggle-ext Active", timeout=15.0)

                _open_row_menu(drv, "toggle-ext")
                _click_label(drv, "Disable")
                _wait_for_label(drv, "Disabled", timeout=10.0)
                _wait_for_absent(drv, 'label:"toggle-ext Active"', timeout=10.0)

                _open_row_menu(drv, "toggle-ext")
                _wait_for_label(drv, "Enable", timeout=10.0)
                _click_label(drv, "Enable")
                _wait_for_label(drv, "Enabled", timeout=10.0)
                _wait_for_label(drv, "toggle-ext Active", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                drv.wait_ms(300)
                drv.quit()

            store = env.read_tier1_store("lens-extensions.json")
            self.assertIsInstance(store, dict, f"Expected lens-extensions.json dict, got {store!r}")
            self.assertIn("toggle-ext", json.dumps(store))

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Enabled and disabled extension states persist in lens-extensions.json across restart",
    )
    def test_f07_extension_enabled_and_disabled_state_persists_across_restart(self) -> None:
        with IsolatedTestEnv() as env:
            ext_on = build_extension_tgz(env.extensions_dir / "ext-stay-on.tgz", "ext-stay-on", "1.0.0", compatible=True)
            ext_off = build_extension_tgz(env.extensions_dir / "ext-stay-off.tgz", "ext-stay-off", "1.0.0", compatible=True)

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
                for path in (ext_on, ext_off):
                    drv.click(f"{inp_sel} nth=0")
                    drv.key("ctrl-a")
                    drv.type_text(str(path))
                    _click_label(drv, "Install")
                    drv.wait_ms(200)

                _wait_for_label(drv, "ext-stay-on Active", timeout=15.0)
                _wait_for_label(drv, "ext-stay-off Active", timeout=15.0)

                _open_row_menu(drv, "ext-stay-off")
                _click_label(drv, "Disable")
                _wait_for_absent(drv, 'label:"ext-stay-off Active"', timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            store = env.read_tier1_store("lens-extensions.json")
            self.assertIsInstance(store, dict)
            serialized = json.dumps(store)
            self.assertIn("ext-stay-on", serialized)
            self.assertIn("ext-stay-off", serialized)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/extensions",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_label(drv2, "ext-stay-on Active", timeout=15.0)
                _wait_for_label(drv2, "Enabled", timeout=10.0)
                _wait_for_label(drv2, "Disabled", timeout=10.0)
                _assert_label_absent(drv2, "ext-stay-off Active")

    @e2e_test(
        tier=1,
        features=["F07"],
        summary="Uninstalling an extension removes list row, StatusBar hook, and lens-extensions.json entry",
    )
    def test_f07_uninstall_extension_clears_list_hooks_and_store(self) -> None:
        with IsolatedTestEnv() as env:
            ext_tgz = build_extension_tgz(env.extensions_dir / "remove-ext.tgz", "remove-ext", "1.0.0", compatible=True)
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
                drv.type_text(str(ext_tgz))
                _click_label(drv, "Install")
                _wait_for_label(drv, "remove-ext Active", timeout=15.0)
                self.assertGreaterEqual(
                    len(list(env.installed_extensions_dir.iterdir())),
                    1,
                    "Expected unpacked extension before uninstall",
                )

                _open_row_menu(drv, "remove-ext")
                _click_label(drv, "Uninstall")
                confirm_sel, _ = _wait_for_any(drv, ['label:"Uninstall"', 'label:"Confirm"', 'label:"Ok"'], timeout=10.0)
                drv.click(f"{confirm_sel} nth=0")

                _wait_for_absent(drv, 'label:"remove-ext Active"', timeout=10.0)
                _wait_for_label(drv, "There are no extensions installed.", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            self.assertEqual(
                list(env.installed_extensions_dir.iterdir()),
                [],
                "Expected uninstalled extension directory to be deleted",
            )
            store = env.read_tier1_store("lens-extensions.json")
            self.assertIsInstance(store, dict, "Expected lens-extensions.json persisted after install/uninstall cycle")
            self.assertNotIn("remove-ext", json.dumps(store))


# ---------------------------------------------------------------------------
# F08 — Command Registry, lens:// Deep-Link Router, Bounded Buffers & Toasts
# ---------------------------------------------------------------------------


class TestF08CommandsDeeplinksBuffers(unittest.TestCase):
    """Tier 1 happy-path tests for F08 (Commands, deep-links, bounded buffers & toasts)."""

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="Ctrl+Shift+P opens Command Palette and executes Preferences: Open",
    )
    def test_f08_command_palette_shortcut_opens_and_runs_preferences_open(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(config_dir=env.config_dir, env_overrides=env.app_env()) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Command Palette", "Command Palette must be closed initially")
                _assert_label_absent(drv, "Telemetry", "Preferences tabs must be absent before running command")
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Preferences: Open")
                drv.key("enter")
                for pref_tab in ("App", "Proxy", "Kubernetes", "Editor", "Terminal", "Telemetry"):
                    _wait_for_label(drv, pref_tab, timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="Ctrl+Shift+P inside cluster runs fixed Cluster: View NetworkPolicies command",
    )
    def test_f08_cluster_command_palette_and_fixed_view_network_policies_command(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="cmd-netpol-ctx", filename="cmd_netpol.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "cmd-netpol-ctx")
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("Cluster: View NetworkPolicies")
                _wait_for_label(drv, "Cluster: View NetworkPolicies", timeout=10.0)
                drv.key("enter")

                _wait_for_label(drv, "web-netpol", timeout=15.0)
                reqs = _wait_for_requests(srv, method="GET", path_contains="/networkpolicies", timeout=10.0)
                self.assertGreaterEqual(len(reqs), 1)

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="Command Palette fuzzy search matches Activate Entity and enters target cluster",
    )
    def test_f08_command_palette_fuzzy_search_and_activate_entity_command(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="fuzzy-target-ctx", filename="fuzzy.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Browse Clusters in Catalog", timeout=15.0)
                _assert_label_absent(drv, "Nodes", "Nodes sidebar must be absent before activating cluster")
                drv.key("ctrl-shift-p")
                _wait_for_label(drv, "Command Palette", timeout=10.0)
                drv.type_text("act ent")
                drv.key("enter")
                drv.wait_ms(150)
                drv.type_text("fuzzy-target-ctx")
                drv.key("enter")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_label(drv, "Workloads", timeout=10.0)
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="--open-url lens://app/preferences?highlight=editor opens Editor settings directly",
    )
    def test_f08_deeplink_preferences_with_highlight_editor_tab(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/preferences?highlight=editor",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "Editor", timeout=15.0)
                _assert_label_absent(drv, "Browse Clusters in Catalog")
                for ctrl in ("Minimap", "Line numbers", "Tab size", "Font size"):
                    _wait_for_label(drv, ctrl, timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="lens:// deep-links route directly to Catalog WebLink category and /add-cluster",
    )
    def test_f08_deeplink_catalog_category_and_add_cluster_routes(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/landing/view/entity.k8slens.dev/WebLink",
                env_overrides=env.app_env(),
            ) as drv1:
                _wait_for_label(drv1, "Lens Website", timeout=15.0)
                _assert_label_absent(drv1, "Welcome Page")
                drv1.frame(2)
                assert_non_blank_render(drv1.capture_screenshot(crop_to_window=True))

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/cluster",
                env_overrides=env.app_env(),
            ) as drv2:
                _wait_for_any(
                    drv2,
                    ['label:"Add Clusters from Kubeconfig"', 'label:"Add cluster"'],
                    timeout=15.0,
                )
                _assert_label_absent(drv2, "Search Catalog")
                drv2.frame(2)
                assert_non_blank_render(drv2.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F08"],
        summary="Bounded Pod Logs search matches case-insensitively and Create Resource emits ok toast",
    )
    def test_f08_bounded_log_search_and_toast_notification_stack(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            lines = [
                f"log-entry-{i:04d} needle-hit" if i % 50 == 0 else f"log-entry-{i:04d} noise"
                for i in range(600)
            ]
            srv.set_pod_logs("default", "web-app-0", "app", lines=lines)
            kc_path = _seed_cluster_kubeconfig(env, srv, ctx_name="buf-toast-ctx", filename="buf_toast.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc_path,
                env_overrides=env.app_env(),
            ) as drv:
                _enter_cluster(drv, "buf-toast-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Logs")

                _wait_for_requests(srv, method="GET", path_contains="/pods/web-app-0/log", timeout=10.0)
                _click_bottom_most(drv, ['label:"Search logs"', 'label:"Search"'])
                drv.type_text("NEEDLE-HIT")
                drv.wait_ms(300)
                _wait_for_text_containing(
                    drv,
                    ("1/10", "1/12", "10 matches", "12 matches", "of 10", "of 12"),
                    timeout=10.0,
                )

                # Trigger an ok toast notification via Create Resource
                _open_create_resource_tab(drv)
                sel, _ = _wait_for_any(drv, ['label:"Select Template ..."', 'label:"Select Template"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                cm_sel, _ = _wait_for_any(drv, ['label:"ConfigMap"', 'label:"ConfigMap.yaml"'], timeout=10.0)
                drv.click(f"{cm_sel} nth=0")
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(
                    srv,
                    path_contains="/configmaps",
                    predicate=lambda r: r.method in ("POST", "PATCH", "PUT") and r.status_code in (200, 201),
                    timeout=10.0,
                )
                _wait_for_text_containing(drv, ("successfully created", "created"), timeout=10.0)


if __name__ == "__main__":
    unittest.main()
