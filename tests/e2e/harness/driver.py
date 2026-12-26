"""GPUI `GPUI_KIT_DRIVER=stdin` automation client, CLI runner, X11 capture & test registry.

Implements the exact ``gpui-kit 1.1.0`` stdin/stdout wire protocol:
  - Client -> App (``stdin``): plain-text single-line commands
    (``windows``, ``target``, ``find``, ``click``, ``type``, ``key``, ``wait``,
    ``frame``, ``resize``, ``appearance``, ``quit``).
  - App -> Client (``stdout``): single-line JSON replies
    (``{"ok":true,...}`` or ``{"ok":false,"error":"..."}``).

Note on Linux ``gpui-kit 1.1.0`` exit-code trap:
  - Any single ``{"ok":false,...}`` reply causes the driver runtime to exit ``1``
    on ``quit``. Therefore ``wait_for()`` polls via ``find`` (which returns
    ``ok:true, count:0`` without failing), ``click()`` calls ``wait_for()`` and
    checks visibility/enabled state first, and ``capture_screenshot()`` ALWAYS
    captures directly from X11 via ``Xlib + PIL`` (never calling ``screenshot``).
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import math
import os
import select
import statistics
import subprocess
import sys
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from typing import Any, Callable, TypeVar

from PIL import Image
from Xlib import X, display as xlib_display


REPO_ROOT: Path = Path(__file__).resolve().parents[3]
DEFAULT_DISPLAY: str = ":99"
DEFAULT_VK_DRIVER_FILES: str = "/usr/share/vulkan/icd.d/lvp_icd.json"

ALL_FEATURE_IDS: tuple[str, ...] = tuple(f"F{i:02d}" for i in range(1, 35))
_FEATURE_ID_SET: frozenset[str] = frozenset(ALL_FEATURE_IDS)

_F = TypeVar("_F", bound=Callable[..., Any])


# ---------------------------------------------------------------------------
# Feature Attribution Decorator & Test Registry Discovery
# ---------------------------------------------------------------------------


def e2e_test(
    tier: int,
    features: list[str] | tuple[str, ...],
    summary: str = "",
) -> Callable[[_F], _F]:
    """Tag a unittest test method with its E2E tier (1..4) and F01–F34 feature IDs."""
    if tier not in (1, 2, 3, 4):
        raise ValueError(f"Invalid E2E tier {tier!r}; must be an integer in (1, 2, 3, 4)")
    if not features:
        raise ValueError("features must be a non-empty list/tuple of F01..F34 IDs")
    normalized: list[str] = []
    for fid in features:
        if not isinstance(fid, str) or fid not in _FEATURE_ID_SET:
            raise ValueError(f"Unknown feature ID {fid!r}; expected one of F01..F34")
        if fid not in normalized:
            normalized.append(fid)

    def _decorator(fn: _F) -> _F:
        setattr(fn, "_e2e_tier", int(tier))
        setattr(fn, "_e2e_features", tuple(normalized))
        setattr(fn, "_e2e_summary", str(summary))
        return fn

    return _decorator


def collect_test_registry(base_dir: Path | None = None) -> dict[str, Any]:
    """Discover all ``@e2e_test``-tagged and untagged ``test_*`` methods across tiers 1..4."""
    default_root = (REPO_ROOT / "tests" / "e2e").resolve()
    e2e_root = Path(base_dir) if base_dir is not None else default_root
    is_custom_base = base_dir is not None and e2e_root.resolve() != default_root
    tests: list[dict[str, Any]] = []
    untagged: list[str] = []
    mismatched_tiers: list[str] = []
    import_errors: list[str] = []
    by_tier: dict[int, list[dict[str, Any]]] = {1: [], 2: [], 3: [], 4: []}
    feature_counts: dict[str, dict[int, int]] = {
        fid: {1: 0, 2: 0, 3: 0, 4: 0} for fid in ALL_FEATURE_IDS
    }

    loader = unittest.TestLoader()
    for tier_num in (1, 2, 3, 4):
        tier_dir = e2e_root / f"tier{tier_num}"
        if not tier_dir.is_dir():
            continue
        for py_file in sorted(tier_dir.glob("test_*.py")):
            mod_name = f"tests.e2e.tier{tier_num}.{py_file.stem}"
            try:
                if is_custom_base:
                    path_hash = hashlib.sha1(str(py_file.resolve()).encode("utf-8")).hexdigest()[:12]
                    load_name = f"_kh_e2e_custom_{path_hash}_tier{tier_num}_{py_file.stem}"
                    spec = importlib.util.spec_from_file_location(load_name, str(py_file))
                    if spec is None or spec.loader is None:
                        raise ImportError(f"Could not create module spec for {py_file}")
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[load_name] = mod
                    try:
                        spec.loader.exec_module(mod)
                    finally:
                        sys.modules.pop(load_name, None)
                else:
                    mod = importlib.import_module(mod_name)
            except Exception as exc:
                import_errors.append(f"{mod_name}: {exc}")
                continue
            for attr_name in dir(mod):
                obj = getattr(mod, attr_name)
                if (
                    isinstance(obj, type)
                    and issubclass(obj, unittest.TestCase)
                    and obj is not unittest.TestCase
                    and obj.__module__ == mod.__name__
                ):
                    for method_name in loader.getTestCaseNames(obj):
                        method = getattr(obj, method_name)
                        test_id = f"{mod_name}.{obj.__name__}.{method_name}"
                        t_tier = getattr(method, "_e2e_tier", None)
                        t_features = getattr(method, "_e2e_features", None)
                        t_summary = getattr(method, "_e2e_summary", "")
                        if t_tier is None or t_features is None:
                            untagged.append(test_id)
                            continue
                        if int(t_tier) != tier_num:
                            mismatched_tiers.append(
                                f"{test_id} tagged tier={t_tier} inside tier{tier_num}/"
                            )
                        record = {
                            "tier": int(t_tier),
                            "file_tier": tier_num,
                            "features": tuple(t_features),
                            "summary": str(t_summary),
                            "module": mod_name,
                            "class_name": obj.__name__,
                            "method_name": method_name,
                            "test_id": test_id,
                        }
                        tests.append(record)
                        by_tier[int(t_tier)].append(record)
                        for fid in t_features:
                            if fid in feature_counts:
                                feature_counts[fid][int(t_tier)] += 1

    return {
        "tests": tests,
        "by_tier": by_tier,
        "feature_counts": feature_counts,
        "untagged": untagged,
        "mismatched_tiers": mismatched_tiers,
        "import_errors": import_errors,
    }


# ---------------------------------------------------------------------------
# Binary Resolution (Fail-Loud, Zero Stubs) & CLI Execution
# ---------------------------------------------------------------------------


def _validate_executable(path: Path, label: str, build_hint: str) -> Path:
    if not path.exists():
        raise AssertionError(
            f"{label} binary not found at {path}. Build it first with `{build_hint}` "
            f"or set the corresponding environment variable."
        )
    if not path.is_file():
        raise AssertionError(f"{label} path is not a regular file: {path}")
    if not os.access(path, os.X_OK):
        raise AssertionError(f"{label} binary is not executable: {path}")
    return path


def resolve_driver_binary() -> Path:
    """Resolve the driver-enabled ``kube-horizon`` binary; raises AssertionError if missing."""
    raw = os.environ.get("KUBE_HORIZON_BIN")
    path = Path(raw).expanduser() if raw else (REPO_ROOT / "target" / "debug" / "kube-horizon")
    return _validate_executable(
        path,
        label="Kube Horizon driver",
        build_hint="cargo build -p kh-app --features driver",
    )


def resolve_release_binary() -> Path:
    """Resolve the clean ``--release`` ``kube-horizon`` binary; raises AssertionError if missing."""
    raw = os.environ.get("KUBE_HORIZON_RELEASE_BIN")
    path = Path(raw).expanduser() if raw else (REPO_ROOT / "target" / "release" / "kube-horizon")
    return _validate_executable(
        path,
        label="Kube Horizon release",
        build_hint="cargo build --release -p kh-app",
    )


def run_cli(
    args: list[str],
    env_overrides: dict[str, str | None] | None = None,
    use_release: bool = False,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Run ``kube-horizon`` CLI arguments synchronously and return CompletedProcess."""
    binary = resolve_release_binary() if use_release else resolve_driver_binary()
    env = os.environ.copy()
    env.setdefault("DISPLAY", DEFAULT_DISPLAY)
    env.setdefault("VK_DRIVER_FILES", DEFAULT_VK_DRIVER_FILES)
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)
    return subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


# ---------------------------------------------------------------------------
# X11 Screenshot Capture (Pure Python Xlib + PIL) & Visual Theme Verification
# ---------------------------------------------------------------------------


def capture_x11_image(
    display: str = DEFAULT_DISPLAY,
    crop_to_window: bool = False,
) -> Image.Image:
    """Capture the live X11 framebuffer on ``display`` as an RGB ``PIL.Image.Image``.

    Uses ``X.ZPixmap`` raw ``BGRX`` decoding verified on Xvfb 24-bit TrueColor.
    When ``crop_to_window=True``, crops to the largest viewable top-level child
    window under the X11 root (falling back to full root if none exist).
    """
    dpy = xlib_display.Display(display)
    try:
        screen = dpy.screen()
        root = screen.root
        geom = root.get_geometry()
        width, height = int(geom.width), int(geom.height)
        raw = root.get_image(0, 0, width, height, X.ZPixmap, 0xFFFFFFFF)
        data = raw.data if isinstance(raw.data, bytes) else raw.data.encode("latin1")
        img = Image.frombytes("RGB", (width, height), data, "raw", "BGRX")

        if crop_to_window:
            best_box: tuple[int, int, int, int] | None = None
            best_area = 0
            try:
                children = root.query_tree().children
            except Exception:
                children = []
            for win in children:
                try:
                    attrs = win.get_attributes()
                    if attrs.map_state != X.IsViewable:
                        continue
                    wg = win.get_geometry()
                    x0 = max(0, int(wg.x))
                    y0 = max(0, int(wg.y))
                    x1 = min(width, int(wg.x) + int(wg.width))
                    y1 = min(height, int(wg.y) + int(wg.height))
                    area = max(0, x1 - x0) * max(0, y1 - y0)
                    if area > best_area and (x1 - x0) >= 64 and (y1 - y0) >= 64:
                        best_area = area
                        best_box = (x0, y0, x1, y1)
                except Exception:
                    continue
            if best_box is not None:
                img = img.crop(best_box)
        return img
    finally:
        dpy.close()


def _sample_rgb_pixels(img: Image.Image, max_samples: int = 8000) -> list[tuple[int, int, int]]:
    rgb = img.convert("RGB")
    w, h = rgb.size
    if w <= 0 or h <= 0:
        return []
    step_x = max(1, int(math.sqrt((w * h) / max_samples)))
    step_y = step_x
    pixels = rgb.load()
    out: list[tuple[int, int, int]] = []
    for y in range(0, h, step_y):
        for x in range(0, w, step_x):
            p = pixels[x, y]
            out.append((int(p[0]), int(p[1]), int(p[2])))
    return out


def _luminance(rgb: tuple[int, int, int]) -> float:
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def assert_non_blank_render(img: Image.Image) -> None:
    """Assert that a captured frame is a genuine non-blank rendered UI image."""
    w, h = img.size
    if w <= 0 or h <= 0:
        raise AssertionError(f"Captured image has invalid dimensions: {w}x{h}")
    samples = _sample_rgb_pixels(img)
    if not samples:
        raise AssertionError("Captured image produced zero pixel samples")
    distinct_colors = len(set(samples))
    lums = [_luminance(p) for p in samples]
    lum_stdev = statistics.pstdev(lums) if len(lums) > 1 else 0.0
    non_black_frac = sum(1 for (r, g, b) in samples if (r + g + b) > 15) / len(samples)

    if distinct_colors < 4 or lum_stdev <= 2.0 or non_black_frac < 0.05:
        raise AssertionError(
            f"Captured frame appears blank/uniform: size={w}x{h}, "
            f"distinct_colors={distinct_colors}, lum_stdev={lum_stdev:.2f}, "
            f"non_black_frac={non_black_frac:.3f}"
        )


def assert_theme_palette(img: Image.Image, expected: str = "dark") -> None:
    """Assert captured image matches Lens Dark (#1e2124..#36393e) or Lens Light (#e2e2e2..#ffffff)."""
    if expected not in ("dark", "light"):
        raise ValueError(f"expected theme must be 'dark' or 'light', got {expected!r}")
    assert_non_blank_render(img)

    rgb = img.convert("RGB")
    w, h = rgb.size
    # Sample interior region excluding TopBar (40px) and StatusBar (21px) when tall enough
    top = 40 if h > 140 else 0
    bottom = h - 21 if h > 140 else h
    interior = rgb.crop((0, top, w, bottom))
    samples = _sample_rgb_pixels(interior)
    lums = [_luminance(p) for p in samples]
    median_lum = statistics.median(lums)
    mean_lum = statistics.fmean(lums)

    if expected == "dark":
        dark_chrome_frac = sum(1 for lum in lums if 18.0 <= lum <= 90.0) / len(lums)
        pure_black_frac = sum(1 for (r, g, b) in samples if r < 10 and g < 10 and b < 10) / len(samples)
        if median_lum >= 95.0:
            raise AssertionError(
                f"Expected Lens Dark palette (median_lum < 95), got median_lum={median_lum:.1f}, "
                f"mean_lum={mean_lum:.1f}, dark_chrome_frac={dark_chrome_frac:.3f}"
            )
        if dark_chrome_frac < 0.25:
            raise AssertionError(
                f"Image lacks Lens Dark UI chrome surfaces (need dark_chrome_frac >= 0.25): "
                f"median_lum={median_lum:.1f}, pure_black_frac={pure_black_frac:.3f}, "
                f"dark_chrome_frac={dark_chrome_frac:.3f}"
            )
        if pure_black_frac > 0.50 or median_lum < 12.0:
            raise AssertionError(
                f"Image is near-black blank rather than Lens Dark UI chrome "
                f"(need pure_black_frac <= 0.50 and median_lum >= 12.0): "
                f"median_lum={median_lum:.1f}, pure_black_frac={pure_black_frac:.3f}, "
                f"dark_chrome_frac={dark_chrome_frac:.3f}"
            )
    else:
        light_surface_frac = sum(1 for lum in lums if lum >= 190.0) / len(lums)
        if median_lum <= 170.0 or light_surface_frac < 0.35:
            raise AssertionError(
                f"Expected Lens Light palette (median_lum > 170, light_frac >= 0.35), "
                f"got median_lum={median_lum:.1f}, mean_lum={mean_lum:.1f}, "
                f"light_surface_frac={light_surface_frac:.3f}"
            )


# ---------------------------------------------------------------------------
# GPUI_KIT_DRIVER=stdin Client (Exact gpui-kit 1.1.0 Wire Protocol)
# ---------------------------------------------------------------------------


def _escape_quoted_arg(text: str) -> str:
    # gpui-kit 1.1.0 command parser only unescapes \n and \t (decoding \r as literal 'r'),
    # so normalize CRLF -> LF and strip bare CR before escaping.
    normalized = text.replace("\r\n", "\n").replace("\r", "")
    escaped = (
        normalized.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


class KubeHorizonDriver:
    """Context manager driving ``kube-horizon`` via ``GPUI_KIT_DRIVER=stdin``."""

    def __init__(
        self,
        config_dir: str | Path,
        kubeconfig: str | Path | None = None,
        disable_default_kube_sync: bool = True,
        open_url: str | None = None,
        extra_args: list[str] | None = None,
        env_overrides: dict[str, str | None] | None = None,
        size: str = "1280x800",
        binary_path: str | Path | None = None,
        display: str = DEFAULT_DISPLAY,
        startup_timeout: float = 15.0,
    ) -> None:
        self.config_dir = Path(config_dir)
        self.kubeconfig = Path(kubeconfig) if kubeconfig is not None else None
        self.disable_default_kube_sync = bool(disable_default_kube_sync)
        self.open_url = open_url
        self.extra_args = list(extra_args or [])
        self.env_overrides = dict(env_overrides or {})
        self.size = size
        self.display = display
        self.startup_timeout = float(startup_timeout)

        if binary_path is not None:
            self.binary_path = _validate_executable(
                Path(binary_path),
                label="Explicit driver binary",
                build_hint="provide a valid executable binary_path",
            )
        else:
            self.binary_path = resolve_driver_binary()

        self.proc: subprocess.Popen[bytes] | None = None
        self._stdout_buf = bytearray()
        self._stdout_logs: deque[str] = deque(maxlen=200)
        self._stderr_lines: deque[str] = deque(maxlen=200)
        self._stderr_thread: threading.Thread | None = None
        self._closed = False

    def _drain_stderr(self, stream: Any) -> None:
        try:
            for raw_line in iter(stream.readline, b""):
                self._stderr_lines.append(raw_line.decode("utf-8", errors="replace").rstrip("\r\n"))
        except Exception:
            pass

    def stderr_text(self) -> str:
        return "\n".join(self._stderr_lines)

    def start(self) -> KubeHorizonDriver:
        if self.proc is not None:
            return self
        self._closed = False
        self._stdout_buf.clear()
        self._stdout_logs.clear()
        self._stderr_lines.clear()

        cmd: list[str] = [
            str(self.binary_path),
            "--config-dir",
            str(self.config_dir),
        ]
        if self.kubeconfig is not None:
            cmd.extend(["--kubeconfig", str(self.kubeconfig)])
        if self.disable_default_kube_sync:
            cmd.append("--disable-default-kube-sync")
        if self.open_url:
            cmd.extend(["--open-url", self.open_url])
        cmd.extend(self.extra_args)

        env = os.environ.copy()
        env["GPUI_KIT_DRIVER"] = "stdin"
        env["GPUI_KIT_DRIVER_SIZE"] = self.size
        env["DISPLAY"] = self.display
        env.setdefault("VK_DRIVER_FILES", DEFAULT_VK_DRIVER_FILES)
        env["KUBE_HORIZON_CONFIG_DIR"] = str(self.config_dir)
        if self.disable_default_kube_sync:
            env["KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC"] = "1"
        for k, v in self.env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(self.proc.stderr,),
            name=f"kh-driver-stderr-{self.proc.pid}",
            daemon=True,
        )
        self._stderr_thread.start()

        # Verify driver is ready by querying windows (waits up to startup_timeout for first window)
        try:
            reply = self.send("windows", timeout=self.startup_timeout)
            if not reply.get("ok"):
                raise RuntimeError(
                    f"Driver startup 'windows' failed: {reply!r}\nstderr:\n{self.stderr_text()}"
                )
        except Exception:
            self.close()
            raise
        return self

    def __enter__(self) -> KubeHorizonDriver:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _read_next_line(self, deadline: float) -> str | None:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            nl_idx = self._stdout_buf.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._stdout_buf[:nl_idx])
                del self._stdout_buf[: nl_idx + 1]
                return raw_line.decode("utf-8", errors="replace")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for driver JSON reply on stdout")

            ready, _, _ = select.select([fd], [], [], min(0.2, remaining))
            if not ready:
                if self.proc.poll() is not None:
                    # Drain any trailing bytes before reporting EOF
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        chunk = b""
                    if chunk:
                        self._stdout_buf.extend(chunk)
                        continue
                    if self._stdout_buf:
                        rem = bytes(self._stdout_buf)
                        self._stdout_buf.clear()
                        return rem.decode("utf-8", errors="replace")
                    return None
                continue

            chunk = os.read(fd, 4096)
            if not chunk:
                if self._stdout_buf:
                    rem = bytes(self._stdout_buf)
                    self._stdout_buf.clear()
                    return rem.decode("utf-8", errors="replace")
                return None
            self._stdout_buf.extend(chunk)

    def send(self, cmd: str, timeout: float = 10.0) -> dict[str, Any]:
        """Send a plain-text single-line gpui-kit driver command and parse its JSON reply."""
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("KubeHorizonDriver is not running")
        line_cmd = cmd.strip()
        if not line_cmd or line_cmd.startswith("#") or "\n" in line_cmd or "\r" in line_cmd:
            raise ValueError(f"Driver command must be a non-empty single-line non-comment command: {cmd!r}")

        try:
            self.proc.stdin.write((line_cmd + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except OSError as exc:
            try:
                self.proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass
            if self._stderr_thread is not None:
                self._stderr_thread.join(timeout=0.5)
            raise RuntimeError(
                f"Failed writing driver command {line_cmd!r} (rc={self.proc.poll()}): {exc}\n"
                f"stderr:\n{self.stderr_text()}"
            ) from exc

        deadline = time.monotonic() + timeout
        try:
            while True:
                line = self._read_next_line(deadline)
                if line is None:
                    try:
                        self.proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        pass
                    if self._stderr_thread is not None:
                        self._stderr_thread.join(timeout=0.5)
                    rc = self.proc.poll()
                    raise RuntimeError(
                        f"Driver process closed stdout (EOF, rc={rc}) while executing {line_cmd!r}\n"
                        f"stdout_logs: {list(self._stdout_logs)[-10:]}\n"
                        f"stderr:\n{self.stderr_text()}"
                    )
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.startswith("{"):
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, dict) and "ok" in parsed:
                            return parsed
                    except json.JSONDecodeError:
                        pass
                self._stdout_logs.append(stripped)
        except TimeoutError as exc:
            raise RuntimeError(
                f"Timeout ({timeout:.1f}s) waiting for reply to {line_cmd!r} (rc={self.proc.poll()})\n"
                f"stdout_logs: {list(self._stdout_logs)[-10:]}\n"
                f"stderr:\n{self.stderr_text()}"
            ) from exc

    # ---- High-Level Driver Operations ----

    def windows(self) -> dict[str, Any]:
        return self.send("windows")

    def target(self, window_ref: int | str) -> dict[str, Any]:
        if isinstance(window_ref, int):
            return self.send(f"target {window_ref}")
        return self.send(f"target {_escape_quoted_arg(window_ref)}")

    def find(self, selector: str, timeout: float = 10.0) -> dict[str, Any]:
        return self.send(f"find {selector}", timeout=timeout)

    def wait_for(
        self,
        selector: str,
        timeout: float = 15.0,
        poll_interval: float = 0.15,
    ) -> dict[str, Any]:
        """Poll ``find <selector>`` until >= 1 visible element matches (never trips ok:false)."""
        deadline = time.monotonic() + timeout
        last_reply: dict[str, Any] = {}
        while True:
            remaining = deadline - time.monotonic()
            call_timeout = max(0.1, min(10.0, remaining))
            try:
                last_reply = self.find(selector, timeout=call_timeout)
            except RuntimeError as exc:
                if isinstance(exc.__cause__, TimeoutError):
                    raise TimeoutError(
                        f"Timed out after {timeout:.1f}s waiting for visible selector {selector!r}: {exc}"
                    ) from exc
                raise
            if last_reply.get("ok") and int(last_reply.get("count", 0)) > 0:
                elements = last_reply.get("elements") or []
                if any(el.get("visible", True) for el in elements):
                    return last_reply
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out after {timeout:.1f}s waiting for visible selector {selector!r}; "
                    f"last_reply={last_reply!r}\nstderr:\n{self.stderr_text()}"
                )
            time.sleep(min(poll_interval, max(0.01, remaining)))

    def click(
        self,
        selector: str,
        timeout: float = 10.0,
        button: str | None = None,
        count: int | None = None,
        mods: str | None = None,
        poll_interval: float = 0.15,
    ) -> dict[str, Any]:
        """Poll ``find`` until the target element is visible, unambiguous, and enabled before clicking."""
        deadline = time.monotonic() + timeout
        last_reply: dict[str, Any] = {}
        has_nth = "nth=" in selector
        while True:
            remaining = deadline - time.monotonic()
            call_timeout = max(0.1, min(10.0, remaining))
            try:
                last_reply = self.find(selector, timeout=call_timeout)
            except RuntimeError as exc:
                if isinstance(exc.__cause__, TimeoutError):
                    raise TimeoutError(
                        f"Timed out after {timeout:.1f}s waiting to click {selector!r}: {exc}"
                    ) from exc
                raise

            elements = (last_reply.get("elements") or []) if last_reply.get("ok") else []
            visible_els = [el for el in elements if el.get("visible", True)]

            if visible_els:
                target_el = visible_els[0]
                is_ambiguous = len(visible_els) > 1 and not has_nth
                is_disabled = bool(target_el.get("disabled", False))
                if not is_ambiguous and not is_disabled:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if is_disabled:
                        raise RuntimeError(
                            f"Cannot click {selector!r}: target element remained disabled after "
                            f"{timeout:.1f}s: {target_el!r}"
                        )
                    raise RuntimeError(
                        f"Cannot click {selector!r}: ambiguous match ({len(visible_els)} visible "
                        f"elements matched without nth=): {visible_els!r}"
                    )
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out after {timeout:.1f}s waiting for visible selector {selector!r} "
                        f"to click; last_reply={last_reply!r}\nstderr:\n{self.stderr_text()}"
                    )
            time.sleep(min(poll_interval, max(0.01, remaining)))

        parts = ["click", selector]
        if button:
            parts.append(button)
        if count is not None:
            parts.append(f"count={int(count)}")
        if mods:
            parts.append(f"mods={mods}")
        reply = self.send(" ".join(parts), timeout=timeout)
        if not reply.get("ok"):
            raise RuntimeError(
                f"Driver click({selector!r}) failed: {reply!r}\nstderr:\n{self.stderr_text()}"
            )
        return reply

    def type_text(self, text: str, delay_ms: int | None = None) -> dict[str, Any]:
        """Type text using properly double-quoted and escaped ``type`` command."""
        quoted = _escape_quoted_arg(text)
        cmd = f"type delay={int(delay_ms)} {quoted}" if delay_ms is not None else f"type {quoted}"
        reply = self.send(cmd)
        if not reply.get("ok"):
            raise RuntimeError(f"Driver type_text failed: {reply!r}\nstderr:\n{self.stderr_text()}")
        return reply

    def key(self, combo: str) -> dict[str, Any]:
        """Send a gpui-kit keystroke combo (e.g., ``ctrl-shift-p``, ``escape``, ``enter``)."""
        reply = self.send(f"key {combo}")
        if not reply.get("ok"):
            raise RuntimeError(f"Driver key({combo!r}) failed: {reply!r}\nstderr:\n{self.stderr_text()}")
        return reply

    def wait_ms(self, ms: int) -> dict[str, Any]:
        return self.send(f"wait {int(ms)}", timeout=max(10.0, ms / 1000.0 + 5.0))

    def frame(self, n: int = 1) -> dict[str, Any]:
        return self.send(f"frame {int(n)}")

    def resize(self, width: int, height: int) -> dict[str, Any]:
        return self.send(f"resize {int(width)} {int(height)}")

    def appearance(self, mode: str) -> dict[str, Any]:
        if mode not in ("light", "dark"):
            raise ValueError(f"appearance mode must be 'light' or 'dark', got {mode!r}")
        return self.send(f"appearance {mode}")

    def quit(self) -> dict[str, Any]:
        """Gracefully quit the app via driver ``quit`` command and reap the process."""
        if self.proc is None or self._closed:
            return {"ok": True}
        reply: dict[str, Any] = {"ok": True}
        try:
            if self.proc.poll() is None:
                reply = self.send("quit", timeout=5.0)
        except Exception:
            reply = {"ok": False, "error": "quit command failed during shutdown"}
        finally:
            self.close(send_quit=False)
        return reply

    def close(self, send_quit: bool = True) -> None:
        if self._closed:
            return
        proc = self.proc
        if proc is None:
            self._closed = True
            return
        if send_quit and proc.poll() is None:
            try:
                self.send("quit", timeout=3.0)
            except Exception:
                pass
        self._closed = True
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except OSError:
                pass
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=1.0)
            self._stderr_thread = None
        self.proc = None

    # ---- Visual Capture & Assertions (X11 Only — Never Calls `screenshot` Driver Cmd) ----

    def capture_screenshot(
        self,
        out_path: str | Path | None = None,
        crop_to_window: bool = True,
    ) -> Image.Image:
        img = capture_x11_image(display=self.display, crop_to_window=crop_to_window)
        if out_path is not None:
            dest = Path(out_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            img.save(dest)
        return img

    @staticmethod
    def assert_non_blank_render(img: Image.Image) -> None:
        assert_non_blank_render(img)

    @staticmethod
    def assert_theme_palette(img: Image.Image, expected: str = "dark") -> None:
        assert_theme_palette(img, expected=expected)
