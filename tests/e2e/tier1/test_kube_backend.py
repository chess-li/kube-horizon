"""Tier 1 opaque-box E2E tests for Kubernetes Backend features F09-F15.

Validates Kubeconfig Sync & File Watcher (F09), Multi-Cluster Connection, Auth,
TLS, Proxy & 19-Distro Metadata (F10), RBAC Discovery (SSAR/SSRR) & API Version
Fallback (F11), Lazy Watch Multiplexer & Memory-Safe Reflector (F12), Complete
K8s Resource CRUD, RFC 6902 Patch & Operational APIs (F13), Port-Forward Manager
Engine (F14), and Prometheus Metrics Engine across 5 providers & 12 resource
types (F15).
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import socket
import stat
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from tests.e2e.harness import (
    IsolatedTestEnv,
    KubeHorizonDriver,
    MockK8sServer,
    RecordedRequest,
    assert_non_blank_render,
    cluster_id_for,
    dump_yaml,
    e2e_test,
    generate_tls_ca_and_leaf,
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


def _is_watch_request(req: RecordedRequest) -> bool:
    vals = req.query_params().get("watch") or []
    return any(v.lower() in ("true", "1", "yes") for v in vals)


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


def _wait_for_absent(drv: KubeHorizonDriver, selector: str, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        reply = drv.find(selector, timeout=min(5.0, max(0.5, deadline - time.monotonic())))
        visible = [el for el in (reply.get("elements") or []) if el.get("visible", True)]
        if reply.get("ok") and not visible:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {selector!r} to disappear; last_reply={reply!r}")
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


def _write_single_kc(
    env: IsolatedTestEnv,
    srv: MockK8sServer,
    ctx_name: str = "k8s-ctx",
    filename: str = "kc.yaml",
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


def _open_terminal_tab(drv: KubeHorizonDriver) -> None:
    _click_label(drv, "New Dock Tab")
    sel, _ = _wait_for_any(drv, ['label:"Terminal session"', 'label:"Terminal"'], timeout=10.0)
    drv.click(f"{sel} nth=0")
    drv.wait_ms(400)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _probe_tcp_port(port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _prom_query_text(req: RecordedRequest) -> str:
    parts = [req.query]
    if req.body:
        parts.append(req.body_text())
    return " ".join(parts)


# ---------------------------------------------------------------------------
# F09 — Kubeconfig Sync & File Watcher
# ---------------------------------------------------------------------------


class TestF09KubeconfigSyncAndWatcher(unittest.TestCase):
    """Tier 1 happy-path tests for F09 (Kubeconfig sync, watch, paste & delete)."""

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Explicit --kubeconfig single-context file registers cluster with deterministic md5 ID",
    )
    def test_f09_sync_explicit_kubeconfig_file_registers_catalog_cluster(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prod-eu", filename="single.yaml")
            expected_id = cluster_id_for(kc, "prod-eu")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _wait_for_label(drv, "prod-eu", timeout=15.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict, "Expected lens-cluster-store.json persisted")
            clusters = cs.get("clusters") or []
            matched = [c for c in clusters if c.get("id") == expected_id]
            self.assertEqual(len(matched), 1, f"Expected cluster {expected_id!r} in store: {clusters!r}")
            self.assertEqual(matched[0].get("contextName"), "prod-eu")

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Multi-context kubeconfig splits all 3 contexts into distinct Catalog entities and IDs",
    )
    def test_f09_sync_multi_context_kubeconfig_splits_all_contexts(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            ctx_names = ("ctx-alpha", "ctx-beta", "ctx-gamma")
            kc = env.write_kubeconfig(
                "multi.yaml",
                contexts=[
                    {
                        "name": name,
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "token": srv.token,
                    }
                    for name in ctx_names
                ],
                current_context="ctx-alpha",
            )
            expected_ids = {cluster_id_for(kc, n) for n in ctx_names}
            self.assertEqual(len(expected_ids), 3)

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                for name in ctx_names:
                    _wait_for_label(drv, name, timeout=15.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            stored_ids = {c.get("id") for c in (cs.get("clusters") or [])}
            self.assertTrue(expected_ids.issubset(stored_ids), f"Missing IDs: {expected_ids - stored_ids}")

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Directory kubeconfig watcher dynamically adds and removes clusters on filesystem change",
    )
    def test_f09_sync_directory_hot_watches_added_and_removed_kubeconfig(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            _write_single_kc(env, srv, ctx_name="initial-ctx", filename="initial.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=env.kubeconfigs_dir,
                env_overrides=env.app_env(),
            ) as drv:
                _open_catalog_clusters(drv)
                _wait_for_label(drv, "initial-ctx", timeout=15.0)

                added = _write_single_kc(env, srv, ctx_name="hot-ctx", filename="hot-added.yaml")
                _wait_for_label(drv, "hot-ctx", timeout=15.0)

                added.unlink()
                _wait_for_absent(drv, 'label:"hot-ctx"', timeout=15.0)

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Default ~/.kube auto-sync discovers isolated HOME/.kube/config when enabled",
    )
    def test_f09_sync_default_home_kube_dir_when_enabled(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            home_kc = env.home_dir / ".kube" / "config"
            home_kc.parent.mkdir(parents=True, exist_ok=True)
            home_kc.write_text(
                dump_yaml(
                    {
                        "apiVersion": "v1",
                        "kind": "Config",
                        "current-context": "home-default-ctx",
                        "clusters": [
                            {
                                "name": "home-default-ctx",
                                "cluster": {"server": srv.url, "certificate-authority-data": srv.ca_cert_b64},
                            }
                        ],
                        "contexts": [
                            {
                                "name": "home-default-ctx",
                                "context": {"cluster": "home-default-ctx", "user": "home-u"},
                            }
                        ],
                        "users": [{"name": "home-u", "user": {"token": srv.token}}],
                    }
                ),
                encoding="utf-8",
            )
            expected_id = cluster_id_for(home_kc, "home-default-ctx")
            env_map: dict[str, str | None] = {
                **env.app_env(),
                "KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC": None,
            }
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=None,
                disable_default_kube_sync=False,
                env_overrides=env_map,
            ) as drv:
                _open_catalog_clusters(drv)
                _wait_for_label(drv, "home-default-ctx", timeout=15.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            self.assertIn(expected_id, {c.get("id") for c in (cs.get("clusters") or [])})

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Adding pasted 2-context kubeconfig YAML saves standalone 0o600 file in config/kubeconfigs",
    )
    def test_f09_add_cluster_from_pasted_yaml_saves_standalone_0600_file(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            pasted_yaml = dump_yaml(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "current-context": "pasted-a",
                    "clusters": [
                        {"name": "pasted-cluster", "cluster": {"server": srv.url, "certificate-authority-data": srv.ca_cert_b64}}
                    ],
                    "contexts": [
                        {"name": "pasted-a", "context": {"cluster": "pasted-cluster", "user": "pasted-user"}},
                        {"name": "pasted-b", "context": {"cluster": "pasted-cluster", "user": "pasted-user"}},
                    ],
                    "users": [{"name": "pasted-user", "user": {"token": srv.token}}],
                }
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                open_url="lens://app/cluster",
                env_overrides=env.app_env(),
            ) as drv:
                _click_bottom_most(
                    drv,
                    ['label:"Kubeconfig"', "role:multilinetextinput", "role:textinput"],
                    timeout=15.0,
                )
                drv.type_text(pasted_yaml)
                drv.wait_ms(650)  # > 500ms validation debounce
                _click_label(drv, "Add clusters")

                _wait_for_label(drv, "pasted-a", timeout=15.0)
                _wait_for_label(drv, "pasted-b", timeout=15.0)
                drv.quit()

            saved_files = [p for p in env.internal_kubeconfigs_dir.iterdir() if p.is_file()]
            self.assertEqual(len(saved_files), 1, f"Expected 1 standalone internal kubeconfig: {saved_files!r}")
            mode = stat.S_IMODE(saved_files[0].stat().st_mode)
            self.assertEqual(mode, 0o600, f"Expected mode 0o600 on internal kubeconfig, got {oct(mode)}")
            content = saved_files[0].read_text(encoding="utf-8")
            self.assertIn("pasted-a", content)
            self.assertIn("pasted-b", content)
            self.assertFalse((env.home_dir / ".kube" / "config").exists())

    @e2e_test(
        tier=1,
        features=["F09"],
        summary="Deleting non-current context rewrites multi-context kubeconfig safely preserving remaining context",
    )
    def test_f09_delete_cluster_context_rewrites_multi_context_file_safely(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = env.write_kubeconfig(
                "rewrite.yaml",
                contexts=[
                    {"name": "keep-ctx", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                    {"name": "drop-ctx", "server": srv.url, "ca_cert_b64": srv.ca_cert_b64, "token": srv.token},
                ],
                current_context="keep-ctx",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url="lens://app/landing/view/entity.k8slens.dev/KubernetesCluster",
                env_overrides=env.app_env(),
            ) as drv:
                _wait_for_label(drv, "drop-ctx", timeout=15.0)
                _open_row_menu(drv, "drop-ctx")
                del_sel, _ = _wait_for_any(drv, ['label:"Remove"', 'label:"Delete"'], timeout=10.0)
                drv.click(f"{del_sel} nth=0")
                confirm_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Delete Context"', 'label:"Remove"', 'label:"Delete"'],
                    timeout=10.0,
                )
                drv.click(f"{confirm_sel} nth=0")
                _wait_for_absent(drv, 'label:"drop-ctx"', timeout=15.0)
                _wait_for_label(drv, "keep-ctx", timeout=10.0)
                drv.quit()

            rewritten = kc.read_text(encoding="utf-8")
            self.assertNotIn("drop-ctx", rewritten)
            self.assertIn("keep-ctx", rewritten)
            self.assertIn("current-context: keep-ctx", rewritten)


# ---------------------------------------------------------------------------
# F10 — Multi-Cluster Connection, Auth, TLS, Proxy & 19-Distro Metadata
# ---------------------------------------------------------------------------


class TestF10MultiClusterAuthTlsMetadata(unittest.TestCase):
    """Tier 1 happy-path tests for F10."""

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Connects TLS cluster using custom CA and Bearer token, verifying Authorization header on /version",
    )
    def test_f10_connect_tls_ca_and_bearer_token_cluster(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, token="tok-f10-bearer"
        ) as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="tls-bearer-ctx", filename="tls_bearer.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "tls-bearer-ctx")
                _wait_for_label(drv, "Cluster", timeout=10.0)
                ver_reqs = _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                self.assertTrue(
                    all(r.status_code == 200 for r in ver_reqs),
                    f"Expected 200 on /version, got {[(r.status_code, r.headers) for r in ver_reqs]!r}",
                )
                self.assertTrue(
                    all(_header_ci(r, "authorization") == "Bearer tok-f10-bearer" for r in ver_reqs),
                    f"Expected Bearer tok-f10-bearer on /version requests: {[r.headers for r in ver_reqs]!r}",
                )

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Connects cluster with HTTP Basic Auth and OpenSSL client certificate/key PEM material",
    )
    def test_f10_connect_basic_auth_and_client_cert_cluster(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, basic_auth=("ops-admin", "s3cr3t!")
        ) as srv:
            srv.seed_default_cluster()
            _ca, client_crt, client_key, _ = generate_tls_ca_and_leaf(env.root / "client_tls")
            cert_b64 = base64.b64encode(client_crt.read_bytes()).decode("ascii")
            key_b64 = base64.b64encode(client_key.read_bytes()).decode("ascii")
            kc = env.write_kubeconfig(
                "basic_cert.yaml",
                contexts=[
                    {
                        "name": "basic-cert-ctx",
                        "server": srv.url,
                        "ca_cert_b64": srv.ca_cert_b64,
                        "username": "ops-admin",
                        "password": "s3cr3t!",
                        "client_cert_b64": cert_b64,
                        "client_key_b64": key_b64,
                    }
                ],
                current_context="basic-cert-ctx",
            )
            expected_basic = "Basic " + base64.b64encode(b"ops-admin:s3cr3t!").decode("ascii")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "basic-cert-ctx")
                ver_reqs = _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                self.assertTrue(
                    any(
                        r.status_code == 200 and _header_ci(r, "authorization") == expected_basic
                        for r in ver_reqs
                    ),
                    f"Expected Basic auth 200 on /version, got {[(r.status_code, _header_ci(r, 'authorization')) for r in ver_reqs]!r}",
                )

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Connects using relative exec credential plugin and relative certificate-authority path",
    )
    def test_f10_connect_exec_credential_plugin_and_relative_ca_path(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(
            use_tls=True, require_auth=True, token="exec-tok-42"
        ) as srv:
            srv.seed_default_cluster()
            assert srv.ca_cert_path is not None
            rel_ca = env.kubeconfigs_dir / "rel-ca.crt"
            shutil.copyfile(srv.ca_cert_path, rel_ca)
            kc = env.write_exec_plugin_kubeconfig(
                "exec.yaml",
                server_url=srv.url,
                token="exec-tok-42",
                relative_command=True,
                ca_cert_path="rel-ca.crt",
                context_name="exec-ctx",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "exec-ctx")
                ver_reqs = _wait_for_requests(srv, method="GET", path_contains="/version", timeout=10.0)
                self.assertTrue(
                    any(
                        r.status_code == 200 and _header_ci(r, "authorization") == "Bearer exec-tok-42"
                        for r in ver_reqs
                    ),
                    f"Expected exec Bearer token on /version: {[r.headers for r in ver_reqs]!r}",
                )

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Detects cluster version, node count, default namespace UID, and k3s vs OpenShift distros",
    )
    def test_f10_detect_cluster_metadata_version_nodes_and_distros(self) -> None:
        with (
            IsolatedTestEnv() as env,
            MockK8sServer(git_version="v1.31.2+k3s1") as srv_k3s,
            MockK8sServer(git_version="v1.30.2+openshift1", distribution_hints={"openshift": True}) as srv_os,
        ):
            srv_k3s.seed_default_cluster()
            srv_os.seed_default_cluster()
            kc = env.write_kubeconfig(
                "distros.yaml",
                contexts=[
                    {"name": "k3s-cluster", "server": srv_k3s.url, "ca_cert_b64": srv_k3s.ca_cert_b64, "token": srv_k3s.token},
                    {"name": "os-cluster", "server": srv_os.url, "ca_cert_b64": srv_os.ca_cert_b64, "token": srv_os.token},
                ],
                current_context="k3s-cluster",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "k3s-cluster")
                _wait_for_requests(srv_k3s, method="GET", path_contains="/version", timeout=10.0)
                _wait_for_requests(srv_k3s, method="GET", path_contains="/api/v1/nodes", timeout=10.0)

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "os-cluster")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_requests(srv_os, method="GET", path_contains="/version", timeout=10.0)
                _wait_for_requests(srv_os, method="GET", path_contains="/apis", timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            blob = json.dumps(cs).lower()
            self.assertIn("v1.31.2+k3s1", blob)
            self.assertIn("k3s", blob)
            self.assertIn("openshift", blob)

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Per-cluster defaultNamespace persists in lens-cluster-store.json and scopes 0o600 temp kubeconfig",
    )
    def test_f10_per_cluster_default_namespace_and_temp_kubeconfig_0600(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="defns-ctx", filename="defns.yaml")
            cid = cluster_id_for(kc, "defns-ctx")
            kc_path_out = env.root / "kc_path.txt"

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings#terminal",
                env_overrides=env.app_env(),
            ) as drv:
                # Never match the Entity Settings left-sidebar "Namespace" tab; target Default Namespace input only
                ns_sel, _ = _wait_for_any(drv, ['label:"Default Namespace"', "role:textinput"], timeout=15.0)
                drv.click(f"{ns_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text("production")
                drv.key("enter")
                drv.wait_ms(400)

                drv.key("escape")
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "defns-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)

                # Open cluster Terminal and inspect the injected 0o600 temp KUBECONFIG
                _open_terminal_tab(drv)
                drv.type_text(f'echo "$KUBECONFIG" > "{kc_path_out}"\n')
                temp_kc_str = _wait_for_file(kc_path_out, timeout=12.0).strip()
                self.assertTrue(temp_kc_str, "Expected non-empty KUBECONFIG inside cluster terminal")
                temp_kc = Path(temp_kc_str)
                self.assertTrue(temp_kc.is_file(), f"Temp kubeconfig does not exist: {temp_kc}")
                self.assertEqual(
                    stat.S_IMODE(temp_kc.stat().st_mode),
                    0o600,
                    f"Expected 0o600 permissions on temp kubeconfig {temp_kc}",
                )
                self.assertIn(
                    "production",
                    temp_kc.read_text(encoding="utf-8"),
                    f"Expected defaultNamespace 'production' inside temp kubeconfig {temp_kc}",
                )
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            matched = [c for c in (cs.get("clusters") or []) if c.get("id") == cid]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0].get("preferences", {}).get("defaultNamespace"), "production")

    @e2e_test(
        tier=1,
        features=["F10"],
        summary="Disconnecting active cluster halts watch traffic and navigates back to Catalog",
    )
    def test_f10_disconnect_cluster_stops_watchers_and_returns_to_catalog(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="disc-ctx", filename="disc.yaml")
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "disc-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/api/v1/nodes", timeout=10.0)

                _click_label(drv, "disc-ctx")
                _click_label(drv, "Disconnect")
                _wait_for_label(drv, "Search Catalog", timeout=15.0)

                srv.clear_requests()
                time.sleep(2.0)
                post_disc_watches = [r for r in srv.recorded_requests if _is_watch_request(r)]
                self.assertEqual(
                    post_disc_watches,
                    [],
                    f"Expected zero new watch requests after disconnect: {post_disc_watches!r}",
                )


# ---------------------------------------------------------------------------
# F11 — RBAC Discovery (SSAR/SSRR) & API Version Fallback
# ---------------------------------------------------------------------------


class TestF11RbacDiscoveryAndApiFallback(unittest.TestCase):
    """Tier 1 happy-path tests for F11."""

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="SelfSubjectAccessReview evaluates isAdmin (kube-system create *) and global watch on connect",
    )
    def test_f11_ssar_evaluates_is_admin_and_global_watch_on_connect(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=True, global_watch=True)
            kc = _write_single_kc(env, srv, ctx_name="ssar-ctx", filename="ssar.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ssar-ctx")
                ssar_reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                    min_count=2,
                    timeout=12.0,
                )
                attrs = [r.body_json().get("spec", {}).get("resourceAttributes", {}) for r in ssar_reqs]
                has_admin_probe = any(
                    a.get("namespace") == "kube-system" and a.get("verb") == "create"
                    for a in attrs
                )
                has_global_watch_probe = any(
                    a.get("verb") == "watch" and not a.get("namespace")
                    for a in attrs
                )
                self.assertTrue(has_admin_probe, f"Missing kube-system isAdmin SSAR probe: {attrs!r}")
                self.assertTrue(has_global_watch_probe, f"Missing cluster-wide global watch SSAR probe: {attrs!r}")

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="SelfSubjectRulesReview runs on connect and populates all 11 Appendix A top-level sidebar groups",
    )
    def test_f11_ssrr_populates_resources_to_show_and_sidebar_entries(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=True, global_watch=True)
            kc = _write_single_kc(env, srv, ctx_name="ssrr-ctx", filename="ssrr.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ssrr-ctx")
                ssrr_reqs = _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(ssrr_reqs), 1)
                for sidebar_item in (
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
                ):
                    _wait_for_label(drv, sidebar_item, timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="Namespace listing populates allowed namespaces in Namespace Filter dropdown",
    )
    def test_f11_namespace_listing_populates_allowed_namespaces_filter(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_rbac(is_admin=True, global_watch=True, forbid_list_namespaces=False)
            kc = _write_single_kc(env, srv, ctx_name="ns-list-ctx", filename="ns_list.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ns-list-ctx")
                ns_reqs = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces",
                    predicate=lambda r: r.status_code == 200,
                    timeout=10.0,
                )
                self.assertGreaterEqual(len(ns_reqs), 1)

                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "Namespace Filter")
                for ns in ("default", "kube-system", "production"):
                    _wait_for_label(drv, ns, timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="API discovery queries /api and /apis and navigates preferred apps/v1, batch/v1, networking.k8s.io/v1",
    )
    def test_f11_api_discovery_queries_core_and_named_groups(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="disc-api-ctx", filename="disc_api.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "disc-api-ctx")
                _wait_for_requests(srv, method="GET", path_contains="/api", predicate=lambda r: r.path == "/api" and r.status_code == 200, timeout=10.0)
                _wait_for_requests(srv, method="GET", path_contains="/apis", predicate=lambda r: r.path == "/apis" and r.status_code == 200, timeout=10.0)

                _click_label(drv, "Workloads")
                _click_label(drv, "Deployments")
                _wait_for_requests(srv, method="GET", path_contains="/apis/apps/v1", predicate=lambda r: "deployments" in r.path, timeout=10.0)

                _click_label(drv, "Cron Jobs")
                _wait_for_requests(srv, method="GET", path_contains="/apis/batch/v1", predicate=lambda r: "cronjobs" in r.path, timeout=10.0)

                _click_label(drv, "Network")
                _click_label(drv, "Ingresses")
                _wait_for_requests(srv, method="GET", path_contains="/apis/networking.k8s.io/v1", predicate=lambda r: "ingresses" in r.path, timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="Ingress API version negotiates fallback to extensions/v1beta1 and renders web-ingress",
    )
    def test_f11_fallback_api_version_ingress_extensions_v1beta1(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_fallback_api_version("ingresses", "networking.k8s.io/v1", "extensions/v1beta1")
            kc = _write_single_kc(env, srv, ctx_name="fb-ing-ctx", filename="fb_ing.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "fb-ing-ctx")
                _click_label(drv, "Network")
                _click_label(drv, "Ingresses")
                _wait_for_label(drv, "web-ingress", timeout=15.0)
                reqs = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/apis/extensions/v1beta1",
                    predicate=lambda r: "ingresses" in r.path and r.status_code == 200,
                    timeout=10.0,
                )
                self.assertGreaterEqual(len(reqs), 1)

    @e2e_test(
        tier=1,
        features=["F11"],
        summary="PodDisruptionBudget API version negotiates fallback to policy/v1beta1 and renders web-app-pdb",
    )
    def test_f11_fallback_api_version_pdb_policy_v1beta1(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_fallback_api_version("poddisruptionbudgets", "policy/v1", "policy/v1beta1")
            kc = _write_single_kc(env, srv, ctx_name="fb-pdb-ctx", filename="fb_pdb.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "fb-pdb-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Pod Disruption Budgets")
                _wait_for_label(drv, "web-app-pdb", timeout=15.0)
                reqs = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/apis/policy/v1beta1",
                    predicate=lambda r: "poddisruptionbudgets" in r.path and r.status_code == 200,
                    timeout=10.0,
                )
                self.assertGreaterEqual(len(reqs), 1)


# ---------------------------------------------------------------------------
# F12 — Lazy Watch Multiplexer & Memory-Safe Reflector
# ---------------------------------------------------------------------------


class TestF12LazyWatchMultiplexer(unittest.TestCase):
    """Tier 1 happy-path tests for F12."""

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Lazy watchers do not start for unopened views and start only when Config Maps view opens",
    )
    def test_f12_lazy_watchers_only_start_on_view_open(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="lazy-w-ctx", filename="lazy_w.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "lazy-w-ctx")
                drv.wait_ms(800)
                cm_watches_before = [r for r in srv.get_requests("GET", "/configmaps") if _is_watch_request(r)]
                np_watches_before = [r for r in srv.get_requests("GET", "/networkpolicies") if _is_watch_request(r)]
                self.assertEqual(cm_watches_before, [], "ConfigMap watch started eagerly before view opened")
                self.assertEqual(np_watches_before, [], "NetworkPolicy watch started eagerly before view opened")

                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=_is_watch_request,
                    timeout=10.0,
                )
                np_watches_after = [r for r in srv.get_requests("GET", "/networkpolicies") if _is_watch_request(r)]
                self.assertEqual(np_watches_after, [], "Unopened NetworkPolicy view should still have 0 watches")

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Watch stream reflects live ADDED, MODIFIED, and DELETED events in Config Maps table",
    )
    def test_f12_watch_live_added_modified_deleted_updates_table(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="live-w-ctx", filename="live_w.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "live-w-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(srv, method="GET", path_contains="/configmaps", predicate=_is_watch_request, timeout=10.0)

                srv.put_resource(
                    "",
                    "v1",
                    "configmaps",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "watch-live-cm", "namespace": "default"},
                        "data": {"k": "v1"},
                    },
                    namespace="default",
                )
                _wait_for_label(drv, "watch-live-cm", timeout=12.0)

                srv.patch_resource(
                    "",
                    "v1",
                    "configmaps",
                    "watch-live-cm",
                    {"data": {"k": "v2", "k2": "added"}},
                    "application/merge-patch+json",
                    namespace="default",
                )
                drv.wait_ms(300)
                _wait_for_label(drv, "watch-live-cm", timeout=10.0)

                srv.delete_resource("", "v1", "configmaps", "watch-live-cm", namespace="default")
                _wait_for_absent(drv, 'label:"watch-live-cm"', timeout=12.0)

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Reference-counted watch multiplexer avoids spawning duplicate concurrent pod watches on Drawer open/close",
    )
    def test_f12_watch_reference_counting_no_duplicate_streams(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="refcnt-ctx", filename="refcnt.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "refcnt-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _wait_for_requests(srv, method="GET", path_contains="/pods", predicate=_is_watch_request, timeout=10.0)
                baseline_watches = len([r for r in srv.get_requests("GET", "/pods") if _is_watch_request(r)])

                _click_label(drv, "web-app-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _click_label(drv, "Close Drawer")
                _click_label(drv, "web-app-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)

                after_watches = len([r for r in srv.get_requests("GET", "/pods") if _is_watch_request(r)])
                self.assertEqual(
                    after_watches,
                    baseline_watches,
                    f"Opening/closing Details Drawer spawned duplicate pod watches: {baseline_watches} -> {after_watches}",
                )

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Switching active cluster drops watchers on Cluster A and starts watchers on Cluster B",
    )
    def test_f12_cluster_switch_drops_inactive_cluster_watchers(self) -> None:
        with (
            IsolatedTestEnv() as env,
            MockK8sServer() as srv_a,
            MockK8sServer() as srv_b,
        ):
            srv_a.seed_default_cluster()
            srv_b.seed_default_cluster()
            kc = env.write_kubeconfig(
                "two_clusters.yaml",
                contexts=[
                    {"name": "cluster-a", "server": srv_a.url, "ca_cert_b64": srv_a.ca_cert_b64, "token": srv_a.token},
                    {"name": "cluster-b", "server": srv_b.url, "ca_cert_b64": srv_b.ca_cert_b64, "token": srv_b.token},
                ],
                current_context="cluster-a",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "cluster-a")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(srv_a, method="GET", path_contains="/configmaps", predicate=_is_watch_request, timeout=10.0)

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "cluster-b")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _wait_for_requests(srv_b, method="GET", path_contains="/version", timeout=10.0)

                srv_a.clear_requests()
                time.sleep(1.5)
                stale_a_watches = [r for r in srv_a.recorded_requests if _is_watch_request(r)]
                self.assertEqual(stale_a_watches, [], f"Inactive Cluster A received stale watch traffic: {stale_a_watches!r}")

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Ingest strips managedFields/last-applied-configuration and Edit fetches full object YAML on demand",
    )
    def test_f12_ingest_strips_managed_fields_and_fetches_full_yaml_on_demand(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.put_resource(
                "",
                "v1",
                "configmaps",
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": "bloated-cm",
                        "namespace": "default",
                        "annotations": {
                            "kubectl.kubernetes.io/last-applied-configuration": '{"apiVersion":"v1","kind":"ConfigMap","data":{"blob":"' + ("Z" * 4096) + '"}}',
                        },
                        "managedFields": [
                            {
                                "manager": "kubectl-client-side-apply",
                                "operation": "Update",
                                "apiVersion": "v1",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {"f:data": {"f:key": {}}},
                            }
                        ],
                    },
                    "data": {"key": "compact-ok"},
                },
                namespace="default",
            )
            kc = _write_single_kc(env, srv, ctx_name="strip-mf-ctx", filename="strip_mf.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "strip-mf-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_label(drv, "bloated-cm", timeout=15.0)

                srv.clear_requests()
                _open_row_menu(drv, "bloated-cm")
                _click_label(drv, "Edit")
                full_gets = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/default/configmaps/bloated-cm",
                    predicate=lambda r: r.status_code == 200 and not _is_watch_request(r),
                    timeout=10.0,
                )
                self.assertGreaterEqual(len(full_gets), 1)

    @e2e_test(
        tier=1,
        features=["F12"],
        summary="Watch BOOKMARK event advances tracked resourceVersion for seamless watch reconnect",
    )
    def test_f12_watch_bookmark_advances_resource_version(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="bmk-ctx", filename="bmk.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "bmk-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_requests(srv, method="GET", path_contains="/configmaps", predicate=_is_watch_request, timeout=10.0)

                srv.clear_requests()
                srv.emit_watch_event(
                    "configmaps",
                    "BOOKMARK",
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"resourceVersion": "77777"},
                    },
                )
                time.sleep(0.3)
                srv.close_watches("configmaps")

                rewatches = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/configmaps",
                    predicate=lambda r: _is_watch_request(r)
                    and any(int(v) >= 77777 for v in r.query_params().get("resourceVersion", []) if v.isdigit()),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(rewatches), 1)


# ---------------------------------------------------------------------------
# F13 — Complete K8s Resource CRUD, Patch & Operational APIs
# ---------------------------------------------------------------------------


class TestF13KubeCrudPatchAndOps(unittest.TestCase):
    """Tier 1 happy-path tests for F13."""

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="Multi-document YAML in Create Resource applies both ConfigMap and Service to K8s API",
    )
    def test_f13_create_multi_doc_yaml_apply_and_verify_created_resources(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="multidoc-ctx", filename="multidoc.yaml")
            multidoc = (
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: multi-cm\n  namespace: default\n"
                "data:\n  env: prod\n---\n"
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: multi-svc\n  namespace: default\n"
                "spec:\n  ports:\n    - port: 8080\n      targetPort: 8080\n"
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "multidoc-ctx")
                _click_label(drv, "New Dock Tab")
                sel, _ = _wait_for_any(drv, ['label:"Create resource"', 'label:"Create Resource"'], timeout=10.0)
                drv.click(f"{sel} nth=0")
                _click_bottom_most(drv, ['label:"YAML Editor"', "role:multilinetextinput", "role:textinput"])
                drv.key("ctrl-a")
                drv.type_text(multidoc)
                _click_bottom_most(drv, ['label:"Create"'])

                _wait_for_requests(srv, path_contains="/configmaps", predicate=lambda r: r.method in ("POST", "PATCH", "PUT"), timeout=10.0)
                _wait_for_requests(srv, path_contains="/services", predicate=lambda r: r.method in ("POST", "PATCH", "PUT"), timeout=10.0)
                self.assertIsNotNone(srv.get_resource("", "v1", "configmaps", "multi-cm", namespace="default"))
                self.assertIsNotNone(srv.get_resource("", "v1", "services", "multi-svc", namespace="default"))

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="Edit Resource sends RFC 6902 application/json-patch+json PATCH and updates ConfigMap",
    )
    def test_f13_edit_resource_rfc6902_json_patch_mutation(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="patch-ctx", filename="patch.yaml")
            updated_yaml = dump_yaml(
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "app-config", "namespace": "default"},
                    "data": {"APP_ENV": "staging-patched", "LOG_LEVEL": "debug"},
                }
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "patch-ctx")
                _click_label(drv, "Config")
                _click_label(drv, "Config Maps")
                _wait_for_label(drv, "app-config", timeout=15.0)
                _open_row_menu(drv, "app-config")
                _click_label(drv, "Edit")

                _click_bottom_most(drv, ['label:"YAML Editor"', "role:multilinetextinput", "role:textinput"])
                drv.key("ctrl-a")
                drv.type_text(updated_yaml)
                _click_bottom_most(drv, ['label:"Save"'])

                patches = _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/api/v1/namespaces/default/configmaps/app-config",
                    timeout=10.0,
                )
                ct = _header_ci(patches[-1], "content-type")
                self.assertIn("application/json-patch+json", ct, f"Expected RFC 6902 Content-Type, got {ct!r}")
                ops = patches[-1].body_json()
                self.assertIsInstance(ops, list)
                self.assertGreaterEqual(len(ops), 1)
                self.assertIn(ops[0].get("op"), ("add", "replace", "remove"))
                cm = srv.get_resource("", "v1", "configmaps", "app-config", namespace="default")
                self.assertIsNotNone(cm)
                self.assertEqual(cm["data"]["APP_ENV"], "staging-patched")

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="Deployment Scale/Restart and CronJob Trigger/Suspend issue exact K8s subresource & patch calls",
    )
    def test_f13_workload_scale_restart_and_cronjob_trigger_suspend(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="wk-ops-ctx", filename="wk_ops.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "wk-ops-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Deployments")
                _wait_for_label(drv, "web-app", timeout=15.0)

                # Scale Deployment default/web-app -> 5
                _open_row_menu(drv, "web-app")
                _click_label(drv, "Scale")
                inp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Desired number of replicas"', "role:spinbutton", "role:textinput"],
                    timeout=10.0,
                )
                drv.click(f"{inp_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text("5")
                _click_bottom_most(drv, ['label:"Scale"'])
                _wait_for_requests(
                    srv,
                    path_contains="/apis/apps/v1/namespaces/default/deployments/web-app/scale",
                    predicate=lambda r: r.method in ("PUT", "PATCH") and r.status_code == 200,
                    timeout=10.0,
                )
                dep = srv.get_resource("apps", "v1", "deployments", "web-app", namespace="default")
                self.assertIsNotNone(dep)
                self.assertEqual(dep["spec"]["replicas"], 5)

                # Restart Deployment default/web-app
                _open_row_menu(drv, "web-app")
                _click_label(drv, "Restart")
                confirm_sel, _ = _wait_for_any(drv, ['label:"Restart"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{confirm_sel} nth=0")
                _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/apis/apps/v1/namespaces/default/deployments/web-app",
                    predicate=lambda r: "restartedAt" in r.body_text(),
                    timeout=10.0,
                )

                # CronJob Trigger & Suspend
                _click_label(drv, "Cron Jobs")
                _wait_for_label(drv, "nightly-backup", timeout=15.0)
                _open_row_menu(drv, "nightly-backup")
                _click_label(drv, "Trigger")
                trig_sel, _ = _wait_for_any(drv, ['label:"Trigger"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{trig_sel} nth=0")
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/apis/batch/v1/namespaces/default/jobs",
                    predicate=lambda r: r.status_code in (200, 201),
                    timeout=10.0,
                )

                _open_row_menu(drv, "nightly-backup")
                _click_label(drv, "Suspend")
                _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/apis/batch/v1/namespaces/default/cronjobs/nightly-backup",
                    timeout=10.0,
                )
                cj = srv.get_resource("batch", "v1", "cronjobs", "nightly-backup", namespace="default")
                self.assertIsNotNone(cj)
                self.assertTrue(cj["spec"].get("suspend"))

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="Built-in Node Cordon/Uncordon/Drain and Pod Evict issue exact K8s API mutations",
    )
    def test_f13_node_cordon_uncordon_drain_and_pod_evict(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="node-pod-ops", filename="node_pod_ops.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "node-pod-ops")
                _click_label(drv, "Nodes")
                _wait_for_label(drv, "worker-0", timeout=15.0)

                # Cordon
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Cordon")
                _wait_for_requests(srv, method="PATCH", path_contains="/api/v1/nodes/worker-0", timeout=10.0)
                node = srv.get_resource("", "v1", "nodes", "worker-0")
                self.assertIsNotNone(node)
                self.assertTrue(node["spec"].get("unschedulable"))

                # Uncordon
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Uncordon")
                _wait_for_requests(srv, method="PATCH", path_contains="/api/v1/nodes/worker-0", min_count=2, timeout=10.0)
                node2 = srv.get_resource("", "v1", "nodes", "worker-0")
                self.assertIsNotNone(node2)
                self.assertFalse(node2["spec"].get("unschedulable"))

                # Evict crashloop-pod first
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "crashloop-pod", timeout=15.0)
                _open_row_menu(drv, "crashloop-pod")
                _click_label(drv, "Evict")
                ev_sel, _ = _wait_for_any(drv, ['label:"Evict"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{ev_sel} nth=0")
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/api/v1/namespaces/default/pods/crashloop-pod/eviction",
                    predicate=lambda r: r.status_code in (200, 201),
                    timeout=10.0,
                )
                self.assertIsNone(srv.get_resource("", "v1", "pods", "crashloop-pod", namespace="default"))

                # Drain worker-0 (use decoded query_params() to support percent-encoded fieldSelector)
                _click_label(drv, "Nodes")
                _open_row_menu(drv, "worker-0")
                _click_label(drv, "Drain")
                dr_sel, _ = _wait_for_any(drv, ['label:"Drain"', 'label:"Confirm"'], timeout=10.0)
                drv.click(f"{dr_sel} nth=0")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/pods",
                    predicate=lambda r: any(
                        "spec.nodeName=worker-0" in v for v in r.query_params().get("fieldSelector", [])
                    ),
                    timeout=10.0,
                )
                _wait_for_requests(
                    srv,
                    method="POST",
                    path_contains="/eviction",
                    min_count=2,
                    timeout=10.0,
                )

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="Pod Logs fetches timestamps, tailLines, previous container logs, and switches containers",
    )
    def test_f13_pod_logs_fetch_timestamps_previous_and_container_switch(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            srv.set_pod_logs(
                "default",
                "web-app-0",
                "app",
                lines=["LOG_ALPHA_1", "LOG_ALPHA_2"],
                previous_lines=["PREV_CRASH_LINE"],
            )
            srv.set_pod_logs("default", "web-app-0", "sidecar", lines=["SIDECAR_ONLY_LOG"])
            kc = _write_single_kc(env, srv, ctx_name="logs-f13-ctx", filename="logs_f13.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "logs-f13-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _wait_for_label(drv, "web-app-0", timeout=15.0)
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Logs")

                app_reqs = _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("timestamps") == ["true"],
                    timeout=10.0,
                )
                self.assertIn("tailLines", app_reqs[0].query_params())
                _wait_for_text_containing(drv, ("LOG_ALPHA_1",), timeout=10.0)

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
                    predicate=lambda r: r.query_params().get("previous") == ["true"],
                    timeout=10.0,
                )
                _wait_for_text_containing(drv, ("PREV_CRASH_LINE",), timeout=10.0)
                drv.click(f"{prev_sel} nth=0")

                _click_bottom_most(drv, ['label:"app"'])
                _click_label(drv, "sidecar")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/log",
                    predicate=lambda r: r.query_params().get("container") == ["sidecar"],
                    timeout=10.0,
                )
                _wait_for_text_containing(drv, ("SIDECAR_ONLY_LOG",), timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F13"],
        summary="IngressClass Set as default, ServiceAccount Kubeconfig, and Dynamic CRD JSONPath columns work",
    )
    def test_f13_ingress_class_default_sa_kubeconfig_and_dynamic_crd_jsonpath(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            # Unset default on nginx initially so Set as default performs a real mutation
            srv.patch_resource(
                "networking.k8s.io",
                "v1",
                "ingressclasses",
                "nginx",
                {"metadata": {"annotations": {"ingressclass.kubernetes.io/is-default-class": "false"}}},
                "application/merge-patch+json",
            )
            kc = _write_single_kc(env, srv, ctx_name="ic-sa-crd-ctx", filename="ic_sa_crd.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "ic-sa-crd-ctx")

                # (a) IngressClass Set as default
                _click_label(drv, "Network")
                _click_label(drv, "Ingress Classes")
                _wait_for_label(drv, "nginx", timeout=15.0)
                _open_row_menu(drv, "nginx")
                _click_label(drv, "Set as default")
                _wait_for_requests(
                    srv,
                    method="PATCH",
                    path_contains="/ingressclasses/nginx",
                    timeout=10.0,
                )
                ic = srv.get_resource("networking.k8s.io", "v1", "ingressclasses", "nginx")
                self.assertIsNotNone(ic)
                self.assertEqual(
                    ic["metadata"]["annotations"].get("ingressclass.kubernetes.io/is-default-class"),
                    "true",
                )

                # (b) ServiceAccount Kubeconfig generator
                _click_label(drv, "Access Control")
                _click_label(drv, "Service Accounts")
                _wait_for_label(drv, "default", timeout=15.0)
                _open_row_menu(drv, "default")
                _click_label(drv, "Kubeconfig")
                _wait_for_label(drv, "Copy to clipboard", timeout=10.0)
                drv.key("escape")

                # (c) Dynamic CRD & JSONPath printer columns
                _click_label(drv, "Custom Resources")
                grp_sel, _ = _wait_for_any(
                    drv,
                    ['label:"example.kube-horizon.io"', 'label:"example\u200b.kube-horizon\u200b.io"'],
                    timeout=10.0,
                )
                drv.click(f"{grp_sel} nth=0")
                _click_label(drv, "Widget")
                _wait_for_label(drv, "alpha-widget", timeout=15.0)
                _wait_for_text_containing(drv, ("Ready",), timeout=10.0)
                _click_label(drv, "alpha-widget")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_for_text_containing(drv, ("https://alpha.widgets.local",), timeout=10.0)


# ---------------------------------------------------------------------------
# F14 — Port-Forward Manager Engine
# ---------------------------------------------------------------------------


class TestF14PortForwardManager(unittest.TestCase):
    """Tier 1 happy-path tests for F14."""

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Pod port-forward on explicit local port activates and proxies live TCP HTTP traffic",
    )
    def test_f14_pod_port_forward_explicit_local_port_starts_and_proxies(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-pod-ctx", filename="pf_pod.yaml")
            local_port = _free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-pod-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _click_label(drv, "Forward...")

                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(local_port))
                _click_label(drv, "Start")

                pf_reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/default/pods/web-app-0/portforward",
                    predicate=lambda r: "ports" in r.query_params(),
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(pf_reqs), 1)

                _click_label(drv, "Close Drawer")
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _wait_for_label(drv, "Active", timeout=10.0)
                _wait_for_text_containing(drv, (str(local_port),), timeout=10.0)

                with socket.create_connection(("127.0.0.1", local_port), timeout=5.0) as sock:
                    sock.settimeout(5.0)
                    sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    resp = sock.recv(4096)
                self.assertIn(b"200 OK", resp, f"Expected proxied HTTP 200 OK via port-forward, got {resp!r}")

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Pod port-forward with local port 0 assigns random ephemeral port and persists in Tier 2 store",
    )
    def test_f14_pod_port_forward_random_port_zero_assigns_ephemeral_port(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-zero-ctx", filename="pf_zero.yaml")
            cid = cluster_id_for(kc, "pf-zero-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-zero-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _click_label(drv, "Forward...")
                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text("0")
                _click_label(drv, "Start")

                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)
                drv.wait_ms(400)
                drv.quit()

            t2 = env.read_tier2_store(cid)
            self.assertIsInstance(t2, dict, f"Expected Tier 2 store for {cid}")
            forwards = t2.get("port_forwards") or []
            self.assertEqual(len(forwards), 1, f"Expected 1 persisted port forward: {forwards!r}")
            assigned = int(forwards[0].get("forwardPort", 0))
            self.assertGreater(assigned, 0)
            self.assertLessEqual(assigned, 65535)

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Service port-forward resolves backing pod endpoints and enters Active state",
    )
    def test_f14_service_port_forward_lifecycle_resolves_target_and_forwards(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-svc-ctx", filename="pf_svc.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-svc-ctx")
                _click_label(drv, "Network")
                _click_label(drv, "Services")
                _click_label(drv, "web-svc")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _click_label(drv, "Forward...")
                _click_label(drv, "Start")

                _wait_for_requests(srv, path_contains="/portforward", timeout=12.0)
                _click_label(drv, "Close Drawer")
                _click_label(drv, "Port Forwarding")
                _wait_for_label(drv, "web-svc", timeout=10.0)
                _wait_for_label(drv, "Active", timeout=10.0)

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Port-forward Stop closes local TCP listener (Disabled) and Start re-opens it (Active)",
    )
    def test_f14_port_forward_stop_and_start_toggles_status(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-toggle-ctx", filename="pf_toggle.yaml")
            local_port = _free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-toggle-ctx")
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
                self.assertTrue(_probe_tcp_port(local_port), f"Expected port {local_port} listening while Active")

                _click_label(drv, "Close Drawer")
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Stop")
                _wait_for_label(drv, "Disabled", timeout=10.0)
                self.assertFalse(_probe_tcp_port(local_port, timeout=1.0), f"Port {local_port} should be closed when Disabled")

                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Start")
                _wait_for_label(drv, "Active", timeout=10.0)
                self.assertTrue(_probe_tcp_port(local_port), f"Port {local_port} should listen again after Start")

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Editing port-forward updates local port and https protocol in table and Tier 2 storage",
    )
    def test_f14_port_forward_edit_port_and_https_protocol_persists(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-edit-ctx", filename="pf_edit.yaml")
            cid = cluster_id_for(kc, "pf-edit-ctx")
            port1 = _free_local_port()
            port2 = _free_local_port()
            if port2 == port1:
                port2 = _free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "pf-edit-ctx")
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _click_label(drv, "Forward...")
                port_sel, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(port1))
                _click_label(drv, "Start")
                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)

                _click_label(drv, "Close Drawer")
                _click_label(drv, "Network")
                _click_label(drv, "Port Forwarding")
                _open_row_menu(drv, "web-app-0")
                _click_label(drv, "Edit")
                port_sel2, _ = _wait_for_any(drv, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv.click(f"{port_sel2} nth=0")
                drv.key("ctrl-a")
                drv.type_text(str(port2))
                proto_sel, _ = _wait_for_any(drv, ['label:"https"', 'label:"HTTPS"'], timeout=10.0)
                drv.click(f"{proto_sel} nth=0")
                save_sel, _ = _wait_for_any(drv, ['label:"Modify"', 'label:"Save"', 'label:"Start"'], timeout=10.0)
                drv.click(f"{save_sel} nth=0")

                _wait_for_text_containing(drv, (str(port2),), timeout=10.0)
                drv.wait_ms(400)
                drv.quit()

            t2 = env.read_tier2_store(cid)
            self.assertIsInstance(t2, dict)
            forwards = t2.get("port_forwards") or []
            self.assertEqual(len(forwards), 1)
            self.assertEqual(int(forwards[0].get("forwardPort", 0)), port2)
            self.assertEqual(str(forwards[0].get("protocol", "")).lower(), "https")

    @e2e_test(
        tier=1,
        features=["F14"],
        summary="Active port-forward auto-restarts on cluster relaunch and clears on Remove",
    )
    def test_f14_port_forward_persisted_auto_restart_and_remove(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer() as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="pf-auto-ctx", filename="pf_auto.yaml")
            cid = cluster_id_for(kc, "pf-auto-ctx")
            local_port = _free_local_port()

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv1:
                _connect_cluster(drv1, "pf-auto-ctx")
                _click_label(drv1, "Workloads")
                _click_label(drv1, "Pods")
                _click_label(drv1, "web-app-0")
                _click_label(drv1, "Forward...")
                port_sel, _ = _wait_for_any(drv1, ['label:"Local port"', "role:spinbutton", "role:textinput"], timeout=10.0)
                drv1.click(f"{port_sel} nth=0")
                drv1.key("ctrl-a")
                drv1.type_text(str(local_port))
                _click_label(drv1, "Start")
                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)
                drv1.wait_ms(400)
                drv1.quit()

            t2_before = env.read_tier2_store(cid)
            self.assertIsInstance(t2_before, dict, f"Expected Tier 2 store persisted after Start for {cid}")
            self.assertEqual(len(t2_before.get("port_forwards") or []), 1)

            srv.clear_requests()
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv2:
                _connect_cluster(drv2, "pf-auto-ctx")
                _wait_for_requests(srv, path_contains="/pods/web-app-0/portforward", timeout=12.0)
                _click_label(drv2, "Network")
                _click_label(drv2, "Port Forwarding")
                _wait_for_label(drv2, "Active", timeout=10.0)

                _open_row_menu(drv2, "web-app-0")
                _click_label(drv2, "Remove")
                _wait_for_absent(drv2, 'label:"web-app-0"', timeout=10.0)
                drv2.wait_ms(400)
                drv2.quit()

            t2_after = env.read_tier2_store(cid)
            self.assertIsInstance(t2_after, dict, f"Expected Tier 2 store present after Remove for {cid}")
            self.assertEqual(t2_after.get("port_forwards") or [], [])


# ---------------------------------------------------------------------------
# F15 — Prometheus Metrics Engine (5 Providers + 12 Resource Types)
# ---------------------------------------------------------------------------


class TestF15PrometheusMetricsEngine(unittest.TestCase):
    """Tier 1 happy-path tests for F15."""

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Auto-detects lens-metrics/prometheus provider and fetches Cluster Overview metrics",
    )
    def test_f15_auto_detect_lens_provider_and_cluster_overview_queries(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prom-lens-ctx", filename="prom_lens.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-lens-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv,
                    method="GET",
                    path_contains="/api/v1/namespaces/lens-metrics/services",
                    timeout=12.0,
                )
                prom_reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/lens-metrics/services/prometheus",
                    predicate=lambda r: "/proxy/" in r.path and "query_range" in r.path and r.status_code == 200,
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(prom_reqs), 1)
                drv.frame(3)
                assert_non_blank_render(drv.capture_screenshot(crop_to_window=True))

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Auto-detects both helm and helm14 Prometheus providers via labelSelector and queries Service Proxy",
    )
    def test_f15_auto_detect_helm_and_helm14_providers(self) -> None:
        with (
            IsolatedTestEnv() as env,
            MockK8sServer(prometheus_provider="helm") as srv_helm,
            MockK8sServer(prometheus_provider="helm14") as srv_helm14,
        ):
            srv_helm.seed_default_cluster()
            srv_helm14.seed_default_cluster()
            kc = env.write_kubeconfig(
                "prom_helm_pair.yaml",
                contexts=[
                    {"name": "prom-helm-ctx", "server": srv_helm.url, "ca_cert_b64": srv_helm.ca_cert_b64, "token": srv_helm.token},
                    {"name": "prom-helm14-ctx", "server": srv_helm14.url, "ca_cert_b64": srv_helm14.ca_cert_b64, "token": srv_helm14.token},
                ],
                current_context="prom-helm-ctx",
            )

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                # (a) helm provider
                _connect_cluster(drv, "prom-helm-ctx")
                _click_label(drv, "Cluster")
                helm_reqs = _wait_for_requests(
                    srv_helm,
                    path_contains="/api/v1/namespaces/monitoring/services/prometheus-server",
                    predicate=lambda r: "/proxy/" in r.path and "query_range" in r.path and r.status_code == 200,
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(helm_reqs), 1)

                # (b) helm14 provider
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "prom-helm14-ctx")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _click_label(drv, "Cluster")
                helm14_reqs = _wait_for_requests(
                    srv_helm14,
                    path_contains="/api/v1/namespaces/monitoring/services/prometheus-server",
                    predicate=lambda r: "/proxy/" in r.path and "query_range" in r.path and r.status_code == 200,
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(helm14_reqs), 1)

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Auto-detects operator and stacklight Prometheus providers across two clusters",
    )
    def test_f15_auto_detect_operator_and_stacklight_providers(self) -> None:
        with (
            IsolatedTestEnv() as env,
            MockK8sServer(prometheus_provider="operator") as srv_op,
            MockK8sServer(prometheus_provider="stacklight") as srv_sl,
        ):
            srv_op.seed_default_cluster()
            srv_sl.seed_default_cluster()
            kc = env.write_kubeconfig(
                "prom_two.yaml",
                contexts=[
                    {"name": "prom-op", "server": srv_op.url, "ca_cert_b64": srv_op.ca_cert_b64, "token": srv_op.token},
                    {"name": "prom-sl", "server": srv_sl.url, "ca_cert_b64": srv_sl.ca_cert_b64, "token": srv_sl.token},
                ],
                current_context="prom-op",
            )
            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-op")
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv_op,
                    path_contains="/api/v1/namespaces/monitoring/services/prometheus-operated",
                    predicate=lambda r: "query_range" in r.path and r.status_code == 200,
                    timeout=12.0,
                )

                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "prom-sl")
                _wait_for_label(drv, "Nodes", timeout=15.0)
                _click_label(drv, "Cluster")
                _wait_for_requests(
                    srv_sl,
                    path_contains="/api/v1/namespaces/stacklight/services/prometheus-server",
                    predicate=lambda r: "query_range" in r.path and r.status_code == 200,
                    timeout=12.0,
                )

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Manual Prometheus address with custom path prefix queries exact Service Proxy prefix and persists",
    )
    def test_f15_manual_prometheus_address_and_prefix_configuration(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="operator") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prom-manual-ctx", filename="prom_manual.yaml")
            cid = cluster_id_for(kc, "prom-manual-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                open_url=f"lens://app/entity/{cid}/settings#metrics",
                env_overrides=env.app_env(),
            ) as drv:
                addr_sel, _ = _wait_for_any(
                    drv,
                    ['label:"Prometheus service address"', 'label:"Service address"', "role:textinput"],
                    timeout=15.0,
                )
                drv.click(f"{addr_sel} nth=0")
                drv.key("ctrl-a")
                drv.type_text("monitoring/prometheus-operated:9090/custom-prom")
                drv.key("enter")
                drv.wait_ms(400)

                drv.key("escape")
                _click_label(drv, "Hotbar Slot 1")
                _click_label(drv, "Clusters")
                _click_label(drv, "prom-manual-ctx")
                _wait_for_label(drv, "Cluster", timeout=15.0)
                _click_label(drv, "Cluster")

                reqs = _wait_for_requests(
                    srv,
                    path_contains="/api/v1/namespaces/monitoring/services/prometheus-operated:9090/proxy/custom-prom/api/v1/query_range",
                    predicate=lambda r: r.status_code == 200,
                    timeout=12.0,
                )
                self.assertGreaterEqual(len(reqs), 1)
                drv.quit()

            cs = env.read_tier1_store("lens-cluster-store.json")
            self.assertIsInstance(cs, dict)
            self.assertIn("custom-prom", json.dumps(cs))

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Cluster Overview Master/Worker and CPU/Memory switchers persist selection in Tier 2 store",
    )
    def test_f15_cluster_overview_node_role_and_metric_type_switchers(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prom-sw-ctx", filename="prom_sw.yaml")
            cid = cluster_id_for(kc, "prom-sw-ctx")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-sw-ctx")
                _click_label(drv, "Cluster")
                _wait_for_requests(srv, path_contains="/proxy/api/v1/query_range", timeout=12.0)

                _click_label(drv, "Master")
                _click_label(drv, "Memory")
                drv.wait_ms(400)
                drv.quit()

            all_prom = [_prom_query_text(r).lower() for r in srv.get_requests(path_contains="query_range")]
            joined = " ".join(all_prom)
            self.assertTrue("cpu" in joined or "memory" in joined, f"Expected CPU/Memory PromQL queries: {all_prom!r}")

            t2 = env.read_tier2_store(cid)
            self.assertIsInstance(t2, dict)
            ov = t2.get("cluster_overview") or {}
            self.assertEqual(str(ov.get("metricType", "")).lower(), "memory")
            self.assertEqual(str(ov.get("metricNodeRole", "")).lower(), "master")

    @e2e_test(
        tier=1,
        features=["F15"],
        summary="Opening Node, Pod, Deployment, Namespace, PVC, and Ingress drawers queries resource metrics",
    )
    def test_f15_resource_metrics_across_workload_storage_and_network_drawers(self) -> None:
        with IsolatedTestEnv() as env, MockK8sServer(prometheus_provider="lens") as srv:
            srv.seed_default_cluster()
            kc = _write_single_kc(env, srv, ctx_name="prom-res-ctx", filename="prom_res.yaml")

            with KubeHorizonDriver(
                config_dir=env.config_dir,
                kubeconfig=kc,
                env_overrides=env.app_env(),
            ) as drv:
                _connect_cluster(drv, "prom-res-ctx")

                def _wait_drawer_metric(prev_count: int) -> int:
                    reqs_now = _wait_for_requests(
                        srv,
                        path_contains="query_range",
                        predicate=lambda r: r.status_code == 200,
                        min_count=prev_count + 1,
                        timeout=12.0,
                    )
                    return len(reqs_now)

                # Node
                n_seen = len([r for r in srv.get_requests(path_contains="query_range") if r.status_code == 200])
                _click_label(drv, "Nodes")
                _click_label(drv, "worker-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                n_seen = _wait_drawer_metric(n_seen)
                _click_label(drv, "Close Drawer")

                # Pod
                _click_label(drv, "Workloads")
                _click_label(drv, "Pods")
                _click_label(drv, "web-app-0")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                n_seen = _wait_drawer_metric(n_seen)
                _click_label(drv, "Close Drawer")

                # Deployment
                _click_label(drv, "Deployments")
                _click_label(drv, "web-app")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                n_seen = _wait_drawer_metric(n_seen)
                _click_label(drv, "Close Drawer")

                # Namespace
                _click_label(drv, "Namespaces")
                _click_label(drv, "default")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                n_seen = _wait_drawer_metric(n_seen)
                _click_label(drv, "Close Drawer")

                # PVC
                _click_label(drv, "Storage")
                _click_label(drv, "Persistent Volume Claims")
                _click_label(drv, "data-pvc")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                n_seen = _wait_drawer_metric(n_seen)
                _click_label(drv, "Close Drawer")

                # Ingress
                _click_label(drv, "Network")
                _click_label(drv, "Ingresses")
                _click_label(drv, "web-ingress")
                _wait_for_label(drv, "Close Drawer", timeout=10.0)
                _wait_drawer_metric(n_seen)

                reqs = [r for r in srv.get_requests(path_contains="query_range") if r.status_code == 200]
                corpus = " ".join(_prom_query_text(r) for r in reqs)
                for expected_fragment in ("node_", "container_", "kubelet_volume_stats", "nginx_ingress_controller"):
                    self.assertIn(
                        expected_fragment,
                        corpus,
                        f"Missing PromQL fragment {expected_fragment!r} across resource drawers",
                    )


if __name__ == "__main__":
    unittest.main()
