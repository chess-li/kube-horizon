"""Tier 2 opaque-box E2E edge/boundary/error tests for Kubernetes Backend F09-F15.

Covers kubeconfig ignore globs, binary/UTF-8 & 2MiB/32MiB guards, overlap dedup,
invalid YAML paste & active current-context delete (F09); 401/TLS/offline/exec/
proxy errors & unknown distro fallback (F10); RBAC 403 namespace fallback, SSRR
sidebar pruning, PSP removal, per-ns watch fallback & incomplete SSRR (F11);
Watch 410 in-stream & HTTP recovery, 401/404 halt, 500 retry & missing-uid skip
(F12); RFC 6902 422/edit-version, HNC anchor-first delete ordering, SA 404,
unserved CRD, PDB 429 eviction block & bad base64 / missing previous logs (F13);
port-forward conflicts, invalid ports, 404/orphan service & disconnect cleanup
(F14); Prometheus 4xx no-retry, 5xx 5x retry, over-limit warning, hiddenMetrics
& zero-node/no-service fallback (F15).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import socket
import time
import unittest
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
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


def _is_watch_request(req: RecordedRequest) -> bool:
    vals = req.query_params().get("watch") or []
    return any(v.lower() in ("true", "1", "yes") for v in vals)


def _extract_promql_query(req: RecordedRequest) -> str:
    """Extract canonical PromQL ``query`` expression ignoring start/end/step & MIME boundaries."""
    q_vals = req.query_params().get("query")
    if q_vals and q_vals[0]:
        return " ".join(q_vals[0].split())

    ctype = _header_ci(req, "content-type")
    ctype_lower = ctype.lower()
    if req.body:
        if "multipart/form-data" in ctype_lower:
            m_b = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', ctype, flags=re.IGNORECASE)
            if m_b:
                boundary = (m_b.group(1) or m_b.group(2)).encode("latin1")
                for part in req.body.split(b"--" + boundary):
                    if b"\r\n\r\n" in part:
                        hdr_b, val_b = part.split(b"\r\n\r\n", 1)
                    elif b"\n\n" in part:
                        hdr_b, val_b = part.split(b"\n\n", 1)
                    else:
                        continue
                    hdr_txt = hdr_b.decode("utf-8", errors="replace")
                    if re.search(r'name="query"|name=query(?:\s|;|$)', hdr_txt, flags=re.IGNORECASE):
                        val_txt = val_b.rstrip(b"\r\n").decode("utf-8", errors="replace")
                        return " ".join(val_txt.split())
        elif "application/x-www-form-urlencoded" in ctype_lower:
            parsed = urllib.parse.parse_qs(req.body_text(), keep_blank_values=True)
            if parsed.get("query"):
                return " ".join(parsed["query"][0].split())
        elif "application/json" in ctype_lower:
            with contextlib.suppress(json.JSONDecodeError):
                obj = json.loads(req.body_text())
                if isinstance(obj, dict) and "query" in obj:
                    return " ".join(str(obj["query"]).split())
        else:
            parsed = urllib.parse.parse_qs(req.body_text(), keep_blank_values=True)
            if parsed.get("query"):
                return " ".join(parsed["query"][0].split())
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
                f"Timed out after {timeout:.1f}s waiting for >= {min_count} requests "
                f"(method={method!r}, path_contains={path_contains!r}); saw {len(last)}; "
                f"tail={[(r.method, r.path, r.query, r.status_code) for r in srv.recorded_requests[-12:]]}"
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


def _write_single_kc(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "edge-ctx",
    filename: str = "edge.yaml",
    **extra: Any,
) -> Path:
    ctx: dict[str, Any] = {
        "name": ctx_name,
        "server": srv.url,
        "ca_cert_b64": srv.ca_cert_b64,
        "token": srv.token,
    }
    ctx.update(extra)
    return env.write_kubeconfig(filename, contexts=[ctx], current_context=ctx_name)


def _open_catalog_clusters(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "Browse Clusters in Catalog")
    _click_label(drv, "Clusters")


def _connect_cluster(drv: KubeHorizonDriver, ctx_name: str, wait_label: str = "Nodes") -> None:
    _open_catalog_clusters(drv)
    _wait_for_label(drv, ctx_name, timeout=15.0)
    _click_label(drv, ctx_name)
    _wait_for_label(drv, wait_label, timeout=15.0)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def _hold_local_port() -> Iterator[int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    port = int(sock.getsockname()[1])
    try:
        yield port
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# F09 Edges — Ignore Globs, Binary/Size Guards, Dedup, Paste & Active Delete
# ---------------------------------------------------------------------------


class TestF09KubeconfigSyncEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F09."""

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Watched directory ignores *.lock, *.swp, and .DS_Store files while syncing valid kubeconfigs",
    )
    def test_f09_edge_ignore_lock_swp_and_ds_store_files_in_watched_dir(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            _write_single_kc(env, srv, ctx_name="valid-ctx", filename="valid.yaml")
            env.write_ignored_file("config.lock")
            env.write_ignored_file("config.swp")
            env.write_ignored_file(".DS_Store")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=env.kubeconfigs_dir,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _wait_for_label(drv, "valid-ctx", timeout=15.0)
                drv.wait_ms(400)
                _assert_label_absent(drv, "ignored-ctx")
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json persisted for valid-ctx")
            blob = json.dumps(cs)
            self.assertIn("valid-ctx", blob)
            self.assertNotIn("ignored-ctx", blob)

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Binary non-UTF8 file in watched kubeconfig directory is skipped without crashing",
    )
    def test_f09_edge_skip_binary_non_utf8_file_without_crash(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            _write_single_kc(env, srv, ctx_name="utf8-ok-ctx", filename="valid.yaml")
            env.write_binary_file("bad.bin")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=env.kubeconfigs_dir,
                env_overrides=env.app_env(),
            ) as drv:
                self.assertTrue(drv.windows().get("ok"))
                _open_catalog_clusters(drv)
                _wait_for_label(drv, "utf8-ok-ctx", timeout=15.0)
                _assert_label_absent(drv, "bad.bin")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv.stderr_text())
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json persisted for utf8-ok-ctx")
            blob = json.dumps(cs)
            self.assertIn("utf8-ok-ctx", blob)
            self.assertNotIn("bad.bin", blob)

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Oversized >2 MiB dir file and >32 MiB single file are skipped safely without OOM or crash",
    )
    def test_f09_edge_skip_oversized_2mib_dir_file_and_32mib_single_file(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            _write_single_kc(env, srv, ctx_name="small-dir-ctx", filename="valid.yaml", subdir="dir_cap")
            env.write_oversized_file("huge_dir.yaml", 2 * 1024 * 1024 + 4096, subdir="dir_cap")
            huge_single = env.write_oversized_file("huge_single.yaml", 32 * 1024 * 1024 + 4096)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=env.kubeconfigs_dir / "dir_cap",
                env_overrides=env.app_env(),
            ) as drv1:
                self.assertTrue(drv1.windows().get("ok"))
                _open_catalog_clusters(drv1)
                _wait_for_label(drv1, "small-dir-ctx", timeout=15.0)
                _assert_label_absent(drv1, "huge_dir.yaml")
                drv1.frame(2)
                assert_non_blank_render(drv1.capture_screenshot(crop_to_window=True))
                self.assertNotIn("panicked at", drv1.stderr_text())
                drv1.quit()

            cs1 = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs1, dict, "Expected lens-cluster-store.json persisted for small-dir-ctx")
            blob1 = json.dumps(cs1)
            self.assertIn("small-dir-ctx", blob1)
            self.assertNotIn("huge_dir", blob1)

            with IsolatedTestEnv() as env2:
                with KubeHorizonDriver(
                    config_dir=env2.config_dir,
                    kubeconfig=huge_single,
                    env_overrides=env2.app_env(),
                ) as drv2:
                    self.assertTrue(drv2.windows().get("ok"))
                    _open_catalog_clusters(drv2)
                    _wait_for_label(drv2, "Search Catalog", timeout=10.0)
                    drv2.wait_ms(400)
                    _assert_label_absent(drv2, "huge_single.yaml")
                    drv2.frame(2)
                    assert_non_blank_render(drv2.capture_screenshot(crop_to_window=True))
                    self.assertNotIn("panicked at", drv2.stderr_text())

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Overlapping file and parent-directory sync deduplicates exact md5(path:context) ClusterId",
    )
    def test_f09_edge_overlapping_file_and_parent_dir_sync_deduplicates_cluster_id(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            shared = _write_single_kc(env, srv, ctx_name="dup-ctx", filename="shared.yaml")
            expected_id = cluster_id_for(shared, "dup-ctx")
            env.seed_tier1_store(
                "lens-user-store.json",
                {
                    "preferences": {
                        "syncKubeconfigEntries": {
                            str(env.kubeconfigs_dir): {},
                            str(shared): {},
                        }
                    }
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=shared,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                found = _wait_for_label(drv, "dup-ctx", timeout=15.0)
                visible = [el for el in (found.get("elements") or []) if _element_matches_selector(el, 'label:"dup-ctx"')]
                self.assertEqual(len(visible), 1, f"Duplicate Catalog rows for overlapping sync: {visible!r}")
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            matching_ids = [c for c in (cs.get("clusters") or []) if c.get("id") == expected_id]
            self.assertEqual(len(matching_ids), 1)

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Pasting invalid YAML or zero-context kubeconfig disables Add cluster and writes no file",
    )
    def test_f09_edge_pasted_yaml_invalid_syntax_and_zero_contexts_blocks_submit(self) -> None:
        with IsolatedTestEnv() as env:
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/cluster",
                env_overrides=env.app_env(),
            ) as drv:
                ed_sel, ed_idx, _ = _find_bottom_most_element(
                    drv,
                    ['label:"Kubeconfig"', "role:multilinetextinput", "role:textinput"],
                    timeout=15.0,
                    require_enabled=True,
                )
                drv.click(f"{ed_sel} nth={ed_idx}")
                drv.type_text("apiVersion: v1\nkind: Config\nclusters: [unclosed\n")
                drv.wait_ms(650)
                _wait_for_text_containing(
                    drv,
                    ("KubeConfig Yaml Validation Errors", "Validation Errors", "invalid"),
                    timeout=10.0,
                )
                _, _, add_el = _find_bottom_most_element(drv, ['label:"Add cluster"'], require_enabled=False)
                self.assertTrue(add_el.get("disabled", False), f"Expected disabled Add button: {add_el!r}")

                drv.click(f"{ed_sel} nth={ed_idx}")
                drv.key("ctrl-a")
                drv.type_text(dump_yaml({"apiVersion": "v1", "kind": "Config", "clusters": [], "contexts": [], "users": []}))
                drv.wait_ms(650)
                _, _, add_el2 = _find_bottom_most_element(drv, ['label:"Add cluster"'], require_enabled=False)
                self.assertTrue(add_el2.get("disabled", False), f"Expected disabled Add button for 0 contexts: {add_el2!r}")
                drv.quit()

            self.assertEqual(list(env.internal_kubeconfigs_dir.iterdir()), [])

    @e2e_test(
        tier=2,
        features=["F09"],
        summary="Deleting active current-context disables submit until replacement current-context is chosen",
    )
    def test_f09_edge_delete_active_current_context_requires_replacement_selection(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "active_del.yaml",
                contexts=[
                    {"name": "active-ctx", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "backup-ctx", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="active-ctx",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "active-ctx", timeout=15.0)
                _open_row_menu(drv, "active-ctx")
                del_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Delete"'], timeout=10.0)
                drv.click(f"{del_sel} nth=0")

                confirm_sel, reply = _wait_for_any(
                    drv,
                    ['label:"Delete Context"', 'label:"Remove Cluster"'],
                    timeout=10.0,
                )
                els = [el for el in (reply.get("elements") or []) if _element_matches_selector(el, confirm_sel)]
                self.assertTrue(
                    els[0].get("disabled", False),
                    f"Delete confirm must stay disabled until replacement current-context is selected: {els[0]!r}",
                )

                repl_sel, _ = _wait_for_any(drv, ['label:"Select new context..."', 'label:"Select context"'], timeout=10.0)
                drv.click(f"{repl_sel} nth=0")
                _click_label(drv, "backup-ctx")
                drv.click(f"{confirm_sel} nth=0")
                drv.wait_ms(400)
                drv.quit()

            rewritten = kc.read_text(encoding="utf-8")
            self.assertNotIn("active-ctx", rewritten)
            self.assertIn("current-context: backup-ctx", rewritten)


# ---------------------------------------------------------------------------
# F10 Edges — 401, Untrusted TLS, Offline, Exec Error, Bad Proxy & Unknown Distro
# ---------------------------------------------------------------------------


class TestF10MultiClusterAuthTlsEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F10."""

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="401 invalid bearer token renders ClusterStatus access-denied error, Reconnect, and Manage Proxy Settings",
    )
    def test_f10_edge_401_invalid_credentials_shows_access_denied_and_reconnect(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, token="real-secret"
        ) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "bad_tok.yaml",
                contexts=[
                    {
                        "name": "bad-tok-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": "wrong-token",
                    }
                ],
                current_context="bad-tok-ctx",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _click_label(drv, "bad-tok-ctx")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/version",
                    predicate=lambda r: r.status_code == 401,
                    timeout=12.0,
                )
                _wait_for_label(drv, "Reconnect", timeout=12.0)
                _wait_for_label(drv, "Manage Proxy Settings", timeout=10.0)
                _assert_label_absent(drv, "Nodes")

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="Untrusted self-signed CA is rejected by default and connects when allowUntrustedCAs is enabled",
    )
    def test_f10_edge_untrusted_tls_ca_rejected_by_default_and_allowed_with_flag(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "untrusted.yaml",
                contexts=[
                    {
                        "name": "untrusted-tls-ctx",
                        "server": srv.url,
                        "token": srv.token,
                        "insecure_skip_tls_verify": False,
                    }
                ],
                current_context="untrusted-tls-ctx",
            )
            # (a) Default allowUntrustedCAs = false rejects self-signed CA
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv1:
                _open_catalog_clusters(drv1)
                _click_label(drv1, "untrusted-tls-ctx")
                _wait_for_label(drv1, "Reconnect", timeout=12.0)
                _assert_label_absent(drv1, "Nodes")

            # (b) Setting allowUntrustedCAs = true allows connection
            env.seed_tier1_store("lens-user-store.json", {"preferences": {"allowUntrustedCAs": True}})
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv2:
                _connect_cluster(drv2, "untrusted-tls-ctx")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/version",
                    predicate=lambda r: r.status_code == 200,
                    timeout=10.0,
                )

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="Unreachable dead TCP API server displays offline ClusterStatus and Reconnect recovers once cluster is reachable",
    )
    def test_f10_edge_unreachable_server_shows_offline_and_recovers_on_reconnect(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, token="server-initial-reject"
        ) as srv:
            srv.seed_default_cluster()
            dead_port = _free_local_port()
            kc = env.write_kubeconfig(
                "offline_and_recover.yaml",
                contexts=[
                    {
                        "name": "offline-ctx",
                        "server": f"https://127.0.0.1:{dead_port}",
                        "insecure_skip_tls_verify": True,
                        "token": "offline-tok",
                    },
                    {
                        "name": "recover-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": "client-recover-tok",
                    },
                ],
                current_context="offline-ctx",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                # (a) Unreachable dead TCP port displays offline status + Reconnect with zero Nodes
                _open_catalog_clusters(drv)
                _click_label(drv, "offline-ctx")
                _wait_for_label(drv, "Reconnect", timeout=15.0)
                _assert_label_absent(drv, "Nodes")
                _click_label(drv, "Reconnect")
                _wait_for_label(drv, "Reconnect", timeout=12.0)
                _assert_label_absent(drv, "Nodes")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

                # (b) Real Reconnect recovery cycle on recover-ctx
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "recover-ctx")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/version",
                    predicate=lambda r: r.status_code == 401,
                    timeout=12.0,
                )
                _wait_for_label(drv, "Reconnect", timeout=12.0)
                _assert_label_absent(drv, "Nodes")

                # Restore valid server auth token and click Reconnect -> cluster recovers cleanly
                srv.token = "client-recover-tok"
                _click_label(drv, "Reconnect")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/version",
                    predicate=lambda r: r.status_code == 200,
                    timeout=12.0,
                )
                _wait_for_label(drv, "Nodes", timeout=15.0)
                self.assertTrue(drv.windows().get("ok"))
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="Exec credential plugin exiting non-zero runs helper, surfaces ClusterStatus error, and sends zero 200 calls",
    )
    def test_f10_edge_exec_credential_plugin_nonzero_exit_surfaces_error(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(use_tls=True, require_auth=True) as srv:
            srv.seed_default_cluster()
            kc = env.write_exec_plugin_kubeconfig(
                "bad-exec.yaml",
                server_url=srv.url,
                ca_b64=srv.ca_cert_b64,
                exit_code=1,
                context_name="bad-exec-ctx",
            )
            # Instrument helper script to record genuine invocation before failing with exit 1
            exec_marker = env.root / "exec_plugin_invoked.txt"
            helper_path = kc.parent / f"{kc.stem}_exec_helper.sh"
            helper_path.write_text(
                f"#!/bin/sh\necho EXEC_INVOKED > {shlex.quote(str(exec_marker))}\n"
                "echo 'exec credential plugin failed with code 1' >&2\nexit 1\n",
                encoding="utf-8",
            )
            os.chmod(helper_path, 0o755)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _click_label(drv, "bad-exec-ctx")
                self.assertIn("EXEC_INVOKED", _wait_for_file(exec_marker, timeout=12.0))
                _wait_for_label(drv, "Reconnect", timeout=12.0)
                _assert_label_absent(drv, "Nodes")
                ok_reqs = [r for r in srv.recorded_requests if r.status_code == 200]
                self.assertEqual(ok_reqs, [], f"Expected zero authenticated 200 calls on failed exec plugin: {ok_reqs!r}")
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="Broken per-cluster httpsProxy reports connection error and Manage Proxy Settings opens Proxy tab",
    )
    def test_f10_edge_invalid_per_cluster_https_proxy_reports_error_and_link(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="bad-proxy-ctx", filename="bad_proxy.yaml")
            cid = cluster_id_for(kc, "bad-proxy-ctx")
            dead_proxy_port = _free_local_port()
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "bad-proxy-ctx",
                            "preferences": {"httpsProxy": f"http://127.0.0.1:{dead_proxy_port}"},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _click_label(drv, "bad-proxy-ctx")
                _wait_for_label(drv, "Manage Proxy Settings", timeout=15.0)
                _assert_label_absent(drv, "Nodes")
                _assert_label_absent(drv, "Proxy")
                _click_label(drv, "Manage Proxy Settings")
                _wait_for_label(drv, "Proxy", timeout=10.0)
                drv.frame(2)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=2,
        features=["F10"],
        summary="Unknown custom distro string and absent default namespace connect cleanly using fallback UID",
    )
    def test_f10_edge_unknown_distro_and_missing_default_namespace_fallback(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(git_version="v1.31.0-acme-custom.9") as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "namespaces", "default")
            kc = _write_single_kc(env, srv, ctx_name="custom-distro-ctx", filename="custom_distro.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "custom-distro-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                self.assertNotIn("panicked at", drv.stderr_text())
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            blob = json.dumps(cs).lower()
            self.assertTrue("custom" in blob or "unknown" in blob, f"Expected custom/unknown distro metadata: {cs!r}")


# ---------------------------------------------------------------------------
# F11 Edges — RBAC 403 Namespace Fallback, SSRR Pruning & Discovery Removal
# ---------------------------------------------------------------------------


class TestF11RbacDiscoveryEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F11."""

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="403 on GET /api/v1/namespaces falls back to kubeconfig context namespace and namespaced watch",
    )
    def test_f11_edge_namespace_list_403_falls_back_to_context_namespace(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=False, global_watch=False, forbid_list_namespaces=True)
            kc = _write_single_kc(
                env, srv, ctx_name="ns403-ctx", filename="ns403.yaml", namespace="production"
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ns403-ctx", wait_label="Workloads")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces",
                    predicate=lambda r: r.status_code == 403,
                    timeout=10.0,
                )
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/production/pods",
                    timeout=12.0,
                )

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="403 namespace listing with no context namespace prompts user, then succeeds with accessibleNamespaces",
    )
    def test_f11_edge_namespace_list_403_with_no_context_ns_uses_accessible_namespaces(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=False, global_watch=False, forbid_list_namespaces=True)
            kc = _write_single_kc(env, srv, ctx_name="ns-denied-ctx", filename="ns_denied.yaml")
            cid = cluster_id_for(kc, "ns-denied-ctx")

            # (a) Empty accessibleNamespaces surfaces namespace-forbidden prompt
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv1:
                _open_catalog_clusters(drv1)
                _click_label(drv1, "ns-denied-ctx")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces",
                    predicate=lambda r: r.status_code == 403,
                    timeout=12.0,
                )
                _wait_for_text_containing(
                    drv1,
                    ("Accessible Namespaces", "forbidden", "403", "no accessible namespaces"),
                    timeout=12.0,
                )
                _assert_label_absent(
                    drv1,
                    "Nodes",
                    "Cluster sidebar must not open when namespace listing returns 403 and accessibleNamespaces is empty",
                )

            # (b) Seeding accessibleNamespaces allows connecting cleanly
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "ns-denied-ctx",
                            "accessibleNamespaces": ["default", "production"],
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv2:
                _connect_cluster(drv2, "ns-denied-ctx", wait_label="Workloads")
                _click_label(drv2, "Workloads")
                _click_label(drv2, "Pods")
                _click_label(drv2, "Namespace Filter")
                _wait_for_label(drv2, "default", timeout=10.0)
                _wait_for_label(drv2, "production", timeout=10.0)
                _assert_label_absent(drv2, "kube-system")

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="Restricted SSRR rules (pods-only) prune forbidden sidebar groups and redirect start route to Workloads",
    )
    def test_f11_edge_ssrr_restricted_rules_prunes_sidebar_and_redirects_to_workloads(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=False,
                allowed_rules=[
                    {"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["pods"]},
                ],
            )
            kc = _write_single_kc(env, srv, ctx_name="pods-only-ctx", filename="pods_only.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pods-only-ctx", wait_label="Workloads")
                _wait_for_requests(srv, method="POST", path_contains="/selfsubjectrulesreviews", timeout=12.0)
                _click_label(drv, "Workloads")
                _wait_for_label(drv, "Pods", timeout=10.0)
                _assert_label_absent(drv, "Nodes")
                _assert_label_absent(drv, "Access Control")
                _assert_label_absent(drv, "Storage")

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="Removing policy/v1beta1/podsecuritypolicies from API discovery hides Pod Security Policies cleanly",
    )
    def test_f11_edge_psp_removed_from_discovery_hides_pod_security_policies(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.remove_resource_from_discovery("policy", "v1beta1", "podsecuritypolicies")
            kc = _write_single_kc(env, srv, ctx_name="no-psp-ctx", filename="no_psp.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "no-psp-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/apis", timeout=12.0)
                _click_label(drv, "Access Control")
                _wait_for_label(drv, "Service Accounts", timeout=10.0)
                _wait_for_label(drv, "Roles", timeout=10.0)
                _assert_label_absent(drv, "Pod Security Policies")
                psp_404s = [r for r in srv.get_requests(path_contains="podsecuritypolicies") if r.status_code == 404]
                self.assertEqual(psp_404s, [])

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="Denied cluster-wide global watch SSAR falls back to per-namespace ConfigMaps watches",
    )
    def test_f11_edge_global_watch_denied_falls_back_to_per_namespace_watches(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=False, global_watch=False, forbid_list_namespaces=False)
            kc = _write_single_kc(env, srv, ctx_name="no-gw-ctx", filename="no_gw.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "no-gw-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                ns_watches = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/",
                    predicate=lambda r: r.path.endswith("/configmaps") and _is_watch_request(r),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(ns_watches), 1)
                cluster_watches = [
                    r
                    for r in srv.get_requests("GET", "/api/v1/configmaps")
                    if r.path == "/api/v1/configmaps" and _is_watch_request(r)
                ]
                self.assertEqual(cluster_watches, [], f"Global watch used despite SSAR denial: {cluster_watches!r}")

    @e2e_test(
        tier=2,
        features=["F11"],
        summary="SSRR response with status.incomplete=true completes cluster activation without hanging",
    )
    def test_f11_edge_ssrr_incomplete_true_handled_gracefully(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(
                is_admin=False,
                global_watch=True,
                incomplete=True,
                allowed_rules=[
                    {
                        "verbs": ["get", "list", "watch"],
                        "apiGroups": ["", "apps"],
                        "resources": ["pods", "deployments", "nodes", "namespaces"],
                    }
                ],
            )
            kc = _write_single_kc(env, srv, ctx_name="ssrr-inc-ctx", filename="ssrr_inc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ssrr-inc-ctx")
                ssrr_reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(ssrr_reqs), 1)
                _click_label(drv, "Workloads")
                _wait_for_label(drv, "Pods", timeout=12.0)
                self.assertNotIn("panicked at", drv.stderr_text())


# ---------------------------------------------------------------------------
# F12 Edges — Watch 410 (In-Stream & HTTP), 401/404 Halt, 500 Retry, Bad Event
# ---------------------------------------------------------------------------


class TestF12LazyWatchEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F12."""

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="In-stream 410 Gone watch ERROR triggers post-410 full non-watch list reload and re-establishes watch",
    )
    def test_f12_edge_watch_410_gone_in_stream_triggers_full_reload_and_rewatch(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "configmaps",
                {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "post-410-cm", "namespace": "default"}},
                namespace="default",
            )
            srv.set_watch_error("configmaps", 410, once=True, as_http_status=False)
            kc = _write_single_kc(env, srv, ctx_name="w410-stream-ctx", filename="w410_stream.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w410-stream-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_label(drv, "post-410-cm", timeout=15.0)

                watches = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=_is_watch_request,
                    min_count=2,
                    timeout=12.0,
                )
                first_watch_ts = watches[0].timestamp
                all_lists = [
                    r for r in srv.get_requests("GET", "/configmaps") if not _is_watch_request(r) and r.status_code == 200
                ]
                post_410_reloads = [r for r in all_lists if r.timestamp >= first_watch_ts]
                self.assertTrue(
                    len(post_410_reloads) >= 1 or len(all_lists) >= 2,
                    f"Expected full non-watch list reload strictly after in-stream 410 Gone "
                    f"(first_watch_ts={first_watch_ts}, lists={[(r.timestamp, r.query) for r in all_lists]!r})",
                )

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="Direct HTTP 410 Gone watch status triggers post-410 list reload and recovers Secrets view",
    )
    def test_f12_edge_watch_410_gone_http_status_recovers_with_reload(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("secrets", 410, once=True, as_http_status=True)
            kc = _write_single_kc(env, srv, ctx_name="w410-http-ctx", filename="w410_http.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w410-http-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Secrets")
                _wait_for_label(drv, "app-secret", timeout=15.0)
                w410 = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/secrets",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 410,
                    timeout=10.0,
                )
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/secrets",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 200,
                    timeout=12.0,
                )
                all_lists = [
                    r for r in srv.get_requests("GET", "/secrets") if not _is_watch_request(r) and r.status_code == 200
                ]
                post_410_reloads = [r for r in all_lists if r.timestamp >= w410[0].timestamp]
                self.assertTrue(
                    len(post_410_reloads) >= 1 or len(all_lists) >= 2,
                    f"Expected non-watch list reload after HTTP 410 watch error "
                    f"(w410_ts={w410[0].timestamp}, lists={[(r.timestamp, r.query) for r in all_lists]!r})",
                )

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="Watch HTTP 401 Unauthorized halts watch loop cleanly without infinite retry storm",
    )
    def test_f12_edge_watch_401_unauthorized_halts_watch_loop(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("configmaps", 401, once=False)
            kc = _write_single_kc(env, srv, ctx_name="w401-ctx", filename="w401.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w401-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 401,
                    timeout=10.0,
                )
                time.sleep(3.0)
                w401s = [
                    r for r in srv.get_requests("GET", "/configmaps") if _is_watch_request(r) and r.status_code == 401
                ]
                self.assertLessEqual(len(w401s), 2, f"Watch 401 looped aggressively ({len(w401s)} attempts)")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="Watch HTTP 404 NotFound halts watch loop cleanly without crashing or spinning",
    )
    def test_f12_edge_watch_404_not_found_halts_watch_loop(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("ingresses", 404, once=False)
            kc = _write_single_kc(env, srv, ctx_name="w404-ctx", filename="w404.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w404-ctx")
                _click_label(drv, "Network")
                _click_label(drv, "Ingresses")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/ingresses",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 404,
                    timeout=10.0,
                )
                time.sleep(3.0)
                w404s = [
                    r for r in srv.get_requests("GET", "/ingresses") if _is_watch_request(r) and r.status_code == 404
                ]
                self.assertLessEqual(len(w404s), 2, f"Watch 404 looped aggressively ({len(w404s)} attempts)")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="Transient Watch HTTP 500 retries after backoff and delivers subsequent live objects",
    )
    def test_f12_edge_watch_500_transient_retries_and_recovers(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_watch_error("configmaps", 500, once=True)
            kc = _write_single_kc(env, srv, ctx_name="w500-ctx", filename="w500.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w500-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 500,
                    timeout=10.0,
                )
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=lambda r: _is_watch_request(r) and r.status_code == 200,
                    timeout=12.0,
                )
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "recovered-cm", "namespace": "default"}},
                    namespace="default",
                )
                _wait_for_label(drv, "recovered-cm", timeout=12.0)

    @e2e_test(
        tier=2,
        features=["F12"],
        summary="Malformed watch event missing metadata.uid is skipped safely while subsequent valid event renders",
    )
    def test_f12_edge_watch_malformed_event_missing_uid_skipped_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="w-nouid-ctx", filename="w_nouid.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "w-nouid-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(srv, method="GET", path_contains="/configmaps", predicate=_is_watch_request, timeout=10.0)

                srv.emit_watch_event(
                    "configmaps",
                    "ADDED",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "broken-no-uid", "namespace": "default"}},
                    preserve_raw=True,
                )
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "good-after-broken", "namespace": "default"}},
                    namespace="default",
                )
                _wait_for_label(drv, "good-after-broken", timeout=12.0)
                _assert_label_absent(drv, "broken-no-uid")
                self.assertNotIn("panicked at", drv.stderr_text())


# ---------------------------------------------------------------------------
# F13 Edges — 422/Edit Drift, HNC Anchor Ordering, SA 404, Unserved CRD, PDB 429
# ---------------------------------------------------------------------------


class TestF13KubeCrudPatchEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F13."""

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="Edit Resource handles RFC 6902 HTTP 422 atomic conflict rollback and non-default k8slens-edit-resource-version",
    )
    def test_f13_edge_rfc6902_patch_422_conflict_and_edit_resource_version_drift(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # (a) Seed ConfigMap for invalid YAML + concurrent RFC 6902 HTTP 422 rollback
            srv.put_resource(
                "",
                "v1",
                "configmaps",
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "conflict-cm", "namespace": "default"},
                    "data": {"alpha": "v1", "beta": "keep"},
                },
                namespace="default",
            )
            # (b) Register 2-version CRD (v1 preferred + v1beta1 edit target) to genuinely test k8slens-edit-resource-version
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "items.versioned.example.io"},
                    "spec": {
                        "group": "versioned.example.io",
                        "scope": "Namespaced",
                        "names": {"kind": "Item", "plural": "items", "singular": "item"},
                        "versions": [
                            {"name": "v1", "served": True, "storage": True},
                            {"name": "v1beta1", "served": True, "storage": False},
                        ],
                    },
                },
                served=True,
            )
            item_meta = {
                "name": "versioned-item",
                "namespace": "default",
                "labels": {"k8slens-edit-resource-version": "v1beta1"},
            }
            srv.put_resource(
                "versioned.example.io",
                "v1",
                "items",
                {"apiVersion": "versioned.example.io/v1", "kind": "Item", "metadata": dict(item_meta), "spec": {"val": "before"}},
                namespace="default",
            )
            srv.put_resource(
                "versioned.example.io",
                "v1beta1",
                "items",
                {"apiVersion": "versioned.example.io/v1beta1", "kind": "Item", "metadata": dict(item_meta), "spec": {"val": "before"}},
                namespace="default",
            )

            kc = _write_single_kc(env, srv, ctx_name="edit-edge-ctx", filename="edit_edge.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "edit-edge-ctx")

                # Part (a): Invalid YAML disables Save + concurrent mutation triggers RFC 6902 HTTP 422 rollback
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_label(drv, "conflict-cm", timeout=15.0)
                _open_row_menu(drv, "conflict-cm")
                _click_label(drv, "Edit")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/default/configmaps/conflict-cm",
                    predicate=lambda r: not _is_watch_request(r) and r.status_code == 200,
                    timeout=10.0,
                )

                ed_sel, ed_idx, _ = _find_bottom_most_element(
                    drv,
                    ['label:"YAML Editor"', "role:multilinetextinput", "role:textinput"],
                    require_enabled=True,
                )
                drv.click(f"{ed_sel} nth={ed_idx}")
                drv.key("ctrl-a")
                drv.type_text("apiVersion: v1\nkind: ConfigMap\nmetadata: [broken\n")
                drv.wait_ms(300)
                _, _, save_el = _find_bottom_most_element(drv, ['label:"Save"'], require_enabled=False)
                self.assertTrue(save_el.get("disabled", False), f"Save must be disabled on invalid YAML: {save_el!r}")

                # Concurrently remove data.alpha on server so RFC 6902 replace /data/alpha triggers HTTP 422
                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "conflict-cm", "namespace": "default"},
                        "data": {"beta": "keep"},
                    },
                    namespace="default",
                )
                drv.click(f"{ed_sel} nth={ed_idx}")
                drv.key("ctrl-a")
                drv.type_text(
                    dump_yaml(
                        {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "conflict-cm", "namespace": "default"},
                            "data": {"alpha": "v1-conflicting", "beta": "keep"},
                        }
                    )
                )
                _click_bottom_most(drv, ['label:"Save"'])
                conflict_patches = _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/api/v1/namespaces/default/configmaps/conflict-cm",
                    predicate=lambda r: r.status_code == 422,
                    timeout=10.0,
                )
                self.assertIn(
                    "application/json-patch+json",
                    _header_ci(conflict_patches[-1], "content-type"),
                )
                _wait_for_text_containing(drv, ("422", "unprocessable", "invalid", "failed", "error"), timeout=10.0)
                cm_after = srv.get_resource("", "v1", "configmaps", "conflict-cm", namespace="default")
                self.assertIsNotNone(cm_after)
                self.assertEqual(cm_after.get("data"), {"beta": "keep"}, "HTTP 422 conflict must leave server object unmodified")

                # Part (b): Non-default k8slens-edit-resource-version=v1beta1 routes Edit/PATCH to v1beta1
                _click_label(drv, "Custom Resources")
                grp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"versioned.example.io"', 'label:"versioned\u200b.example\u200b.io"'],
                    timeout=10.0,
                )
                drv.click(f"{grp_sel} nth=0")
                _click_label(drv, "Item")
                _wait_for_label(drv, "versioned-item", timeout=15.0)
                _open_row_menu(drv, "versioned-item")
                _click_label(drv, "Edit")

                ed2_sel, ed2_idx, _ = _find_bottom_most_element(
                    drv,
                    ['label:"YAML Editor"', "role:multilinetextinput", "role:textinput"],
                    require_enabled=True,
                )
                drv.click(f"{ed2_sel} nth={ed2_idx}")
                drv.key("ctrl-a")
                drv.type_text(
                    dump_yaml(
                        {
                            "apiVersion": "versioned.example.io/v1beta1",
                            "kind": "Item",
                            "metadata": dict(item_meta),
                            "spec": {"val": "after-v1beta1"},
                        }
                    )
                )
                _click_bottom_most(drv, ['label:"Save"'])
                ver_patches = _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/apis/versioned.example.io/v1beta1/namespaces/default/items/versioned-item",
                    predicate=lambda r: r.status_code == 200,
                    timeout=10.0,
                )
                self.assertIn(
                    "application/json-patch+json",
                    _header_ci(ver_patches[-1], "content-type"),
                )
                updated_item = srv.get_resource("versioned.example.io", "v1beta1", "items", "versioned-item", namespace="default")
                self.assertIsNotNone(updated_item)
                self.assertEqual(updated_item["spec"]["val"], "after-v1beta1")

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="Deleting HNC subnamespace issues DELETE SubnamespaceAnchor strictly before DELETE Namespace",
    )
    def test_f13_edge_hnc_subnamespace_delete_anchor_before_namespace_order(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="hnc-del-ctx", filename="hnc_del.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "hnc-del-ctx")
                _click_label(drv, "Namespaces")
                _wait_for_label(drv, "team-child", timeout=15.0)
                srv.clear_requests()

                _open_row_menu(drv, "team-child")
                _click_label(drv, "Delete")
                confirm_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Delete"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{confirm_sel} nth=0")

                _wait_for_requests(
                    srv,
                    method="DELETE",
                    path_contains="/api/v1/namespaces/team-child",
                    timeout=12.0,
                )
                del_reqs = srv.get_requests(method="DELETE")
                anchor_indices = [
                    i for i, r in enumerate(del_reqs)
                    if "subnamespaceanchors" in r.path and "team-child" in r.path
                ]
                ns_indices = [
                    i for i, r in enumerate(del_reqs)
                    if r.path == "/api/v1/namespaces/team-child"
                ]
                self.assertTrue(anchor_indices, f"Expected DELETE SubnamespaceAnchor before Namespace: {[(r.method, r.path) for r in del_reqs]!r}")
                self.assertTrue(ns_indices, f"Expected DELETE Namespace team-child: {[(r.method, r.path) for r in del_reqs]!r}")
                self.assertLess(
                    anchor_indices[0],
                    ns_indices[0],
                    f"HNC SubnamespaceAnchor MUST be deleted strictly before Namespace (anchor={anchor_indices[0]}, ns={ns_indices[0]})",
                )
                self.assertIsNone(srv.get_resource("", "v1", "namespaces", "team-child"))

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="ServiceAccount without token Secret surfaces 404 No secret found error notification",
    )
    def test_f13_edge_service_account_missing_token_secret_returns_404_error(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_sa_token_present("default", "default", False)
            kc = _write_single_kc(env, srv, ctx_name="sa-notoken-ctx", filename="sa_notoken.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "sa-notoken-ctx")
                _click_label(drv, "Access Control")
                _click_label(drv, "Service Accounts")
                _wait_for_requests(srv, method="GET", path_contains="/serviceaccounts", timeout=12.0)
                _wait_for_label(drv, "default", timeout=15.0)
                _open_row_menu(drv, "default")
                _click_label(drv, "Kubeconfig")
                _wait_for_text_containing(drv, ("No secret found", "404", "failed", "error"), timeout=10.0)
                _assert_label_absent(drv, "Copy to clipboard")

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="Unserved CRD preferred version (served=False) displays not-served warning without crashing",
    )
    def test_f13_edge_unserved_crd_preferred_version_displays_not_served_warning(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.register_crd(
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "gadgets.legacy.example.io"},
                    "spec": {
                        "group": "legacy.example.io",
                        "scope": "Namespaced",
                        "names": {"kind": "Gadget", "plural": "gadgets", "singular": "gadget"},
                        "versions": [{"name": "v1alpha1", "served": False, "storage": True}],
                    },
                },
                served=False,
            )
            kc = _write_single_kc(env, srv, ctx_name="unserved-crd-ctx", filename="unserved_crd.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "unserved-crd-ctx")
                _click_label(drv, "Custom Resources")
                _wait_for_requests(srv, method="GET", path_contains="/customresourcedefinitions", timeout=12.0)
                grp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"legacy.example.io"', 'label:"legacy\u200b.example\u200b.io"'],
                    timeout=10.0,
                )
                drv.click(f"{grp_sel} nth=0")
                _click_label(drv, "Gadget")
                _wait_for_text_containing(drv, ("not served", "Failed to load", "404"), timeout=12.0)
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="Pod eviction blocked by PDB (disruptionsAllowed=0 -> 429) surfaces error and preserves pod",
    )
    def test_f13_edge_pod_eviction_blocked_by_pdb_429_preserves_pod(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.patch_resource(
                "policy",
                "v1",
                "poddisruptionbudgets",
                "web-app-pdb",
                {"status": {"disruptionsAllowed": 0}},
                "application/merge-patch+json",
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="pdb-blocked-ctx", filename="pdb_blocked.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pdb-blocked-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Evict")
                ev_sel, _ = _wait_for_any(drv, ['label:"Evict"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{ev_sel} nth=0")

                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/eviction",
                    predicate=lambda r: r.status_code == 429,
                    timeout=10.0,
                )
                _wait_for_text_containing(drv, ("disruption", "429", "error", "failed"), timeout=10.0)
                self.assertIsNotNone(srv.get_resource("", "v1", "pods", "web-app-0", namespace="default"))

    @e2e_test(
        tier=2,
        features=["F13"],
        summary="Invalid Secret base64 hides reveal eye toggle safely and missing previous pod logs 400 halts polling",
    )
    def test_f13_edge_secret_invalid_base64_and_pod_logs_missing_previous_400(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "secrets",
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "type": "Opaque",
                    "metadata": {"name": "bad-b64-secret", "namespace": "default"},
                    "data": {"corrupt": "!!!not-base64!!!"},
                },
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="b64-log400-ctx", filename="b64_log400.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "b64-log400-ctx")
                # (a) Invalid base64 Secret Drawer
                _click_label(drv, "Config")
                _click_label(drv, "Secrets")
                _click_label(drv, "bad-b64-secret")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_label(drv, "corrupt", timeout=10.0)
                _assert_label_absent(drv, "Reveal secret value")
                _click_label(drv, "Close Drawer")

                # (b) Missing previous container logs -> HTTP 400
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Logs")
                _click_bottom_most(drv, ['label:"app"'])
                _click_label(drv, "sidecar")
                prev_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Show previous terminated container"', 'label:"Previous"'],
                    timeout=10.0,
                )
                drv.click(f"{prev_sel} nth=0")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("container") == ["sidecar"]
                    and r.query_params().get("previous") == ["true"]
                    and r.status_code == 400,
                    timeout=10.0,
                )
                self.assertNotIn("panicked at", drv.stderr_text())


# ---------------------------------------------------------------------------
# F14 Edges — Port Conflicts, Out-of-Range Port, 404 Pod, Orphan Svc, Cleanup
# ---------------------------------------------------------------------------


class TestF14PortForwardEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F14."""

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Local port already bound marks port-forward Disabled and surfaces address-in-use error toast",
    )
    def test_f14_edge_local_port_already_in_use_marks_disabled_and_notifies(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, _hold_local_port() as busy_port:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-busy-ctx", filename="pf_busy.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-busy-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_requests(srv, method="GET", path_contains="/pods", timeout=12.0)
                _click_label(drv, "web-app-0")
                _click_label(drv, "Forward...")
                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(busy_port))
                _click_label(drv, "Start")
                _wait_for_text_containing(drv, ("in use", "Disabled", "Failed", "Error"), timeout=12.0)

                _click_label(drv, "Close Drawer")
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _assert_label_absent(drv, "Active", "Conflicting port-forward must not enter Active state")
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Out-of-range port 70000 and negative port are rejected in PortForwardDialog with 0 K8s calls",
    )
    def test_f14_edge_invalid_port_out_of_range_rejected(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-inv-ctx", filename="pf_inv.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-inv-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_requests(srv, method="GET", path_contains="/pods", timeout=12.0)
                _click_label(drv, "web-app-0")
                _click_label(drv, "Forward...")
                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                srv.clear_requests()

                for bad_port in ("70000", "-5", "abc"):
                    drv.click(f"{port_sel} nth=0")
                    drv.key("ctrl-a")
                    drv.type_text(bad_port)
                    drv.wait_ms(200)
                    _, _, start_el = _find_bottom_most_element(drv, ['label:"Start"'], require_enabled=False)
                    self.assertTrue(
                        start_el.get("disabled", False),
                        f"Expected Start button disabled for invalid port {bad_port!r}: {start_el!r}",
                    )

                self.assertEqual(srv.get_requests(path_contains="/portforward"), [])

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Saved port-forward targeting a deleted 404 pod degrades to Disabled with error notification",
    )
    def test_f14_edge_target_pod_deleted_404_transitions_forward_disabled(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "pods", "web-app-0", namespace="default")
            kc = _write_single_kc(env, srv, ctx_name="pf-404-ctx", filename="pf_404.yaml")
            cid = cluster_id_for(kc, "pf-404-ctx")
            env.seed_tier2_store(
                cid,
                {
                    "port_forwards": [
                        {
                            "kind": "pod",
                            "namespace": "default",
                            "name": "web-app-0",
                            "port": 8080,
                            "forwardPort": _free_local_port(),
                            "protocol": "http",
                            "status": "Active",
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-404-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/pods", timeout=12.0)
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _wait_for_label(drv, "Disabled", timeout=12.0)
                _assert_label_absent(drv, "Active", "Deleted pod forward must not stay Active")
                self.assertTrue(drv.windows().get("ok"))

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Forwarding a Service with zero backing Endpoints/Pods surfaces error without crash",
    )
    def test_f14_edge_service_without_backing_pods_reports_error(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "services",
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "orphan-svc", "namespace": "default"},
                    "spec": {
                        "selector": {"app": "does-not-exist"},
                        "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
                    },
                },
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="pf-orphan-ctx", filename="pf_orphan.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-orphan-ctx")
                _click_label(drv, "Network")
                _click_label(drv, "Services")
                _wait_for_requests(srv, method="GET", path_contains="/services", timeout=12.0)
                _click_label(drv, "orphan-svc")
                _click_label(drv, "Forward...")
                srv.clear_requests()
                _click_label(drv, "Start")
                _wait_for_text_containing(drv, ("No pod", "no endpoints", "Failed", "Error", "Disabled"), timeout=10.0)
                self.assertEqual(srv.get_requests(path_contains="/portforward"), [])

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Auto-restarting persisted port-forwards degrades conflicting port to Disabled while healthy forward starts Active",
    )
    def test_f14_edge_persisted_port_forward_conflict_on_restart_degrades_gracefully(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv, _hold_local_port() as busy_port:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-mix-ctx", filename="pf_mix.yaml")
            cid = cluster_id_for(kc, "pf-mix-ctx")
            env.seed_tier2_store(
                cid,
                {
                    "port_forwards": [
                        {
                            "kind": "pod",
                            "namespace": "default",
                            "name": "web-app-0",
                            "port": 8080,
                            "forwardPort": busy_port,
                            "protocol": "http",
                            "status": "Active",
                        },
                        {
                            "kind": "pod",
                            "namespace": "default",
                            "name": "web-app-0",
                            "port": 8080,
                            "forwardPort": 0,
                            "protocol": "http",
                            "status": "Active",
                        },
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-mix-ctx")
                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _wait_for_label(drv, "Disabled", timeout=12.0)
                _wait_for_label(drv, "Active", timeout=12.0)

    @e2e_test(
        tier=2,
        features=["F14"],
        summary="Disconnecting cluster closes active port-forward listener and releases TCP port immediately",
    )
    def test_f14_edge_cluster_disconnect_cleans_up_active_port_forwards(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-clean-ctx", filename="pf_clean.yaml")
            local_port = _free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-clean-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _click_label(drv, "Forward...")
                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(local_port))
                _click_label(drv, "Start")
                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)

                _click_label(drv, "Close Drawer")
                _click_label(drv, "pf-clean-ctx")
                _click_label(drv, "Disconnect")
                _wait_for_label(drv, "Search Catalog", timeout=12.0)

                # Port must be cleanly re-bindable with zero EADDRINUSE leak
                rebound = False
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                            s.bind(("127.0.0.1", local_port))
                            rebound = True
                            break
                    except OSError:
                        time.sleep(0.15)
                self.assertTrue(rebound, f"Port {local_port} remained bound after cluster Disconnect")


# ---------------------------------------------------------------------------
# F15 Edges — 4xx No-Retry, Flaky/Persistent 500, Over-Limit, Hidden & 0-Nodes
# ---------------------------------------------------------------------------


class TestF15PrometheusMetricsEdges(unittest.TestCase):
    """Tier 2 edge/boundary tests for F15."""

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Prometheus HTTP 400 and 403 errors fail immediately with zero retries per canonical PromQL query",
    )
    def test_f15_edge_http_400_and_403_fail_immediately_without_retry(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("http_400")
            kc = _write_single_kc(env, srv, ctx_name="prom-4xx-ctx", filename="prom_4xx.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-4xx-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 400,
                    timeout=12.0,
                )
                time.sleep(2.5)
                q400 = [r for r in srv.get_requests(path_contains="query_range") if r.status_code == 400]
                counts_400 = Counter((r.path, _extract_promql_query(r)) for r in q400)
                self.assertGreaterEqual(len(counts_400), 1)
                self.assertTrue(
                    all(cnt == 1 for cnt in counts_400.values()),
                    f"HTTP 400 Prometheus queries must NOT retry: {counts_400!r}",
                )

                srv.clear_requests()
                srv.set_prometheus_mode("http_403")
                _click_label(drv, "Nodes")
                _click_label(drv, "worker-0")
                _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 403,
                    timeout=12.0,
                )
                time.sleep(2.5)
                q403 = [r for r in srv.get_requests(path_contains="query_range") if r.status_code == 403]
                counts_403 = Counter((r.path, _extract_promql_query(r)) for r in q403)
                self.assertGreaterEqual(len(counts_403), 1)
                self.assertTrue(
                    all(cnt == 1 for cnt in counts_403.values()),
                    f"HTTP 403 Prometheus queries must NOT retry: {counts_403!r}",
                )

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Prometheus flaky_500 retries the same failed PromQL query and recovers to HTTP 200 within 5 attempts",
    )
    def test_f15_edge_flaky_500_retries_linearly_and_recovers_within_5_attempts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("flaky_500", fail_count=2)
            kc = _write_single_kc(env, srv, ctx_name="prom-flaky-ctx", filename="prom_flaky.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-flaky-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 500,
                    min_count=2,
                    timeout=12.0,
                )

                # Verify that at least one canonical PromQL query that received HTTP 500
                # genuinely retried and subsequently succeeded with HTTP 200.
                deadline = time.monotonic() + 15.0
                recovered_same_query = False
                while time.monotonic() < deadline:
                    all_qr = srv.get_requests(path_contains="query_range")
                    first_500_by_key: dict[tuple[str, str], float] = {}
                    for r in all_qr:
                        q = _extract_promql_query(r)
                        if not q:
                            continue
                        key = (r.path, q)
                        if r.status_code == 500 and key not in first_500_by_key:
                            first_500_by_key[key] = r.timestamp
                    for r in all_qr:
                        q = _extract_promql_query(r)
                        if not q:
                            continue
                        key = (r.path, q)
                        if r.status_code == 200 and key in first_500_by_key and r.timestamp >= first_500_by_key[key]:
                            recovered_same_query = True
                            break
                    if recovered_same_query:
                        break
                    time.sleep(0.15)
                self.assertTrue(
                    recovered_same_query,
                    "Expected at least one failed (HTTP 500) PromQL query to retry and subsequently recover with HTTP 200",
                )

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Persistent Prometheus HTTP 500 retries then halts after 5 attempts and renders no-metrics fallback",
    )
    def test_f15_edge_persistent_500_stops_after_5_retries_and_shows_no_metrics(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("http_500")
            kc = _write_single_kc(env, srv, ctx_name="prom-500-ctx", filename="prom_500.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-500-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 500,
                    min_count=2,
                    timeout=12.0,
                )
                time.sleep(11.5)
                q500 = [r for r in srv.get_requests(path_contains="query_range") if r.status_code == 500]
                per_query = Counter((r.path, _extract_promql_query(r)) for r in q500)
                self.assertGreaterEqual(len(per_query), 1)
                self.assertGreaterEqual(
                    max(per_query.values()),
                    2,
                    f"Expected persistent 500 to retry (>=2 attempts per query), got {per_query!r}",
                )
                self.assertTrue(
                    all(cnt <= 5 for cnt in per_query.values()),
                    f"Persistent 500 exceeded 5-attempt cap: {per_query!r}",
                )

                # Confirm retries halted after exhausting the 5-attempt cap
                srv.clear_requests()
                time.sleep(2.0)
                trailing = [r for r in srv.get_requests(path_contains="query_range") if r.status_code == 500]
                self.assertEqual(trailing, [], f"Retries continued after 5-attempt cap: {trailing!r}")

                _wait_for_text_containing(
                    drv,
                    ("no metrics", "metrics are not available", "no data", "unavailable"),
                    timeout=10.0,
                )
                self.assertNotIn("panicked at", drv.stderr_text())

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Prometheus over_limit values display 'Specified limits are higher than node capacity!' warning",
    )
    def test_f15_edge_cpu_memory_limits_exceeding_capacity_shows_over_limit_warning(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.set_prometheus_mode("over_limit")
            kc = _write_single_kc(env, srv, ctx_name="prom-over-ctx", filename="prom_over.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-over-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 200,
                    timeout=12.0,
                )
                _wait_for_text_containing(drv, ("Specified limits are higher than node capacity",), timeout=12.0)

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Configured hiddenMetrics suppresses Cluster and Pod Prometheus queries until Reset restores them",
    )
    def test_f15_edge_hidden_metrics_suppresses_queries_and_charts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prom-hide-ctx", filename="prom_hide.yaml")
            cid = cluster_id_for(kc, "prom-hide-ctx")
            env.seed_tier1_store(
                "lens-cluster-store.json",
                {
                    "clusters": [
                        {
                            "id": cid,
                            "kubeConfigPath": str(kc),
                            "contextName": "prom-hide-ctx",
                            "preferences": {"hiddenMetrics": ["Cluster", "Pod"]},
                        }
                    ]
                },
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-hide-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/nodes", timeout=12.0)
                _click_label(drv, "Cluster")
                drv.wait_ms(1200)
                self.assertEqual(
                    srv.get_requests(path_contains="query_range"),
                    [],
                    "Hidden Cluster metrics should suppress query_range requests",
                )

                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                drv.wait_ms(1000)
                self.assertEqual(
                    srv.get_requests(path_contains="query_range"),
                    [],
                    "Hidden Pod metrics should suppress query_range requests",
                )
                _click_label(drv, "Close Drawer")

                # Reset hiddenMetrics in Entity Settings -> Metrics and verify query_range resumes
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _open_row_menu(drv, "prom-hide-ctx")
                _click_label(drv, "Settings")
                _click_label(drv, "Metrics")
                _click_label(drv, "Reset")
                drv.wait_ms(400)
                drv.key("escape")

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "prom-hide-ctx")
                _wait_for_label(drv, "Cluster", timeout=15.0)
                _click_label(drv, "Cluster")
                resumed = _wait_for_requests(
                    srv,
                    path_contains="query_range",
                    predicate=lambda r: r.status_code == 200,
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(resumed), 1)

    @e2e_test(
        tier=2,
        features=["F15"],
        summary="Cluster with zero Prometheus services and zero Nodes renders 'No Nodes Available.' cleanly",
    )
    def test_f15_edge_no_prometheus_service_and_zero_nodes_empty_state(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            srv.delete_resource("", "v1", "services", "prometheus", namespace="lens-metrics")
            srv.delete_resource("", "v1", "nodes", "master-0")
            srv.delete_resource("", "v1", "nodes", "worker-0")
            kc = _write_single_kc(env, srv, ctx_name="prom-nonodes-ctx", filename="prom_nonodes.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-nonodes-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/api/v1/nodes", timeout=12.0)
                _click_label(drv, "Cluster")
                _wait_for_text_containing(drv, ("No Nodes Available",), timeout=12.0)
                self.assertNotIn("panicked at", drv.stderr_text())


if __name__ == "__main__":
    unittest.main()
