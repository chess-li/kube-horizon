"""Clean ``--release`` `< 500 MB` Resident Memory (RSS) & Leak Acceptance Gate.

Reads authentic Linux kernel memory accounting directly from ``/proc/<pid>/status``,
``/proc/<pid>/smaps_rollup``, and (on threshold violation) ``/proc/<pid>/smaps``.
Enforces static ELF & non-driver verification on the release binary before launch
so memory is always measured on a clean production ``--release`` build.
"""

from __future__ import annotations

import os
import re
import signal
import statistics
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_DISPLAY = ":99"
DEFAULT_VK_DRIVER_FILES = "/usr/share/vulkan/icd.d/lvp_icd.json"
DEFAULT_MAX_RSS_KB = 512000  # 500 MiB (strictly < 512,000 kB)
DEFAULT_MAX_HWM_KB = 512000  # 500 MiB (strictly < 512,000 kB)

_FORBIDDEN_DRIVER_MARKERS: tuple[bytes, ...] = (
    b"gpui-kit-driver",
    b"gpui-kit driver:",
    b"GPUI_KIT_DRIVER_SIZE",
)

_STATUS_MEM_RE = re.compile(r"^(VmRSS|VmHWM|RssAnon|RssFile|RssShmem):\s+(\d+)\s+kB$")
_STATUS_THREADS_RE = re.compile(r"^Threads:\s+(\d+)$")
_ROLLUP_PSS_RE = re.compile(r"^Pss:\s+(\d+)\s+kB$")
_SMAPS_HEADER_RE = re.compile(r"^([0-9a-fA-F]+-[0-9a-fA-F]+)\s+\S+\s+\S+\s+\S+\s+\d+\s*(.*)$")


@dataclass
class ProcMemorySample:
    """Single point-in-time Linux ``/proc/<pid>`` memory snapshot."""

    vm_rss_kb: int
    vm_hwm_kb: int
    rss_anon_kb: int
    rss_file_kb: int
    rss_shmem_kb: int
    pss_kb: int
    threads: int
    timestamp: float


@dataclass
class RssGateReport:
    """Summary of sustained memory sampling and gate assertions."""

    binary_path: str
    duration_secs: float
    samples: list[ProcMemorySample]
    max_rss_kb: int
    max_hwm_kb: int
    final_rss_kb: int
    mean_rss_kb: float
    leak_slope_kb_per_s: float
    passed: bool
    failure_reasons: list[str] = field(default_factory=list)
    smaps_diagnostics: str = ""


def read_proc_memory(pid: int) -> ProcMemorySample:
    """Read live memory metrics from ``/proc/<pid>/status`` and ``smaps_rollup``."""
    status_path = Path(f"/proc/{pid}/status")
    text = status_path.read_text(encoding="utf-8")

    values: dict[str, int] = {
        "VmRSS": 0,
        "VmHWM": 0,
        "RssAnon": 0,
        "RssFile": 0,
        "RssShmem": 0,
    }
    threads = 0
    for line in text.splitlines():
        m_mem = _STATUS_MEM_RE.match(line)
        if m_mem:
            values[m_mem.group(1)] = int(m_mem.group(2))
            continue
        m_thr = _STATUS_THREADS_RE.match(line)
        if m_thr:
            threads = int(m_thr.group(1))

    pss_kb = 0
    rollup_path = Path(f"/proc/{pid}/smaps_rollup")
    try:
        for line in rollup_path.read_text(encoding="utf-8").splitlines():
            m_pss = _ROLLUP_PSS_RE.match(line)
            if m_pss:
                pss_kb = int(m_pss.group(1))
                break
    except (PermissionError, OSError):
        pss_kb = 0

    return ProcMemorySample(
        vm_rss_kb=values["VmRSS"],
        vm_hwm_kb=values["VmHWM"],
        rss_anon_kb=values["RssAnon"],
        rss_file_kb=values["RssFile"],
        rss_shmem_kb=values["RssShmem"],
        pss_kb=pss_kb,
        threads=threads,
        timestamp=time.monotonic(),
    )


def dump_top_smaps_diagnostics(pid: int, top_n: int = 15) -> str:
    """Parse ``/proc/<pid>/smaps`` and return the top ``top_n`` mappings by Rss."""
    smaps_path = Path(f"/proc/{pid}/smaps")
    try:
        raw = smaps_path.read_text(encoding="utf-8")
    except OSError as exc:
        return f"(unable to read {smaps_path}: {exc})"

    entries: list[tuple[int, int, int, str, str]] = []
    cur_addr = ""
    cur_name = ""
    cur_rss = 0
    cur_pss = 0
    cur_priv_dirty = 0

    def _flush() -> None:
        if cur_addr and cur_rss > 0:
            entries.append((cur_rss, cur_pss, cur_priv_dirty, cur_addr, cur_name or "[anon]"))

    for line in raw.splitlines():
        m_hdr = _SMAPS_HEADER_RE.match(line)
        if m_hdr:
            _flush()
            cur_addr = m_hdr.group(1)
            cur_name = m_hdr.group(2).strip() or "[anon]"
            cur_rss = 0
            cur_pss = 0
            cur_priv_dirty = 0
            continue
        if line.startswith("Rss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_rss = int(parts[1])
        elif line.startswith("Pss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_pss = int(parts[1])
        elif line.startswith("Private_Dirty:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_priv_dirty = int(parts[1])
    _flush()

    entries.sort(key=lambda e: e[0], reverse=True)
    lines = [f"Top {min(top_n, len(entries))} /proc/{pid}/smaps VMA mappings by Rss:"]
    lines.append(f"{'Rss(kB)':>10} {'Pss(kB)':>10} {'PrivDirty':>10}  {'Mapping'}")
    for rss, pss, pdirty, addr, name in entries[:top_n]:
        lines.append(f"{rss:>10} {pss:>10} {pdirty:>10}  {name} ({addr})")
    return "\n".join(lines)


def compute_leak_slope_kb_per_sec(samples: list[ProcMemorySample]) -> float:
    """Compute Ordinary Least Squares (OLS) RSS slope in kB/s over ``samples``."""
    if len(samples) < 2:
        return 0.0
    t0 = samples[0].timestamp
    xs = [s.timestamp - t0 for s in samples]
    ys = [float(s.vm_rss_kb) for s in samples]
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(ys)
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom <= 1e-12:
        return 0.0
    numer = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    return numer / denom


def verify_clean_release_binary(binary_path: Path | str) -> None:
    """Statically verify ``binary_path`` is a clean ELF release binary with zero driver markers."""
    path = Path(binary_path)
    if not path.exists():
        raise AssertionError(f"Release binary does not exist: {path}")
    if not path.is_file():
        raise AssertionError(f"Release binary path is not a regular file: {path}")
    if not os.access(path, os.X_OK):
        raise AssertionError(f"Release binary is not executable: {path}")

    resolved_parts = set(path.resolve().parts) | set(path.parts)
    if "debug" in resolved_parts:
        raise AssertionError(
            f"Refusing to run clean release RSS gate on debug build path: {path}"
        )

    max_marker_len = max(len(m) for m in _FORBIDDEN_DRIVER_MARKERS)
    overlap = b""
    with path.open("rb") as fh:
        magic = fh.read(4)
        if magic != b"\x7fELF":
            raise AssertionError(
                f"Release binary is not a valid Linux ELF executable (magic={magic!r}): {path}"
            )
        fh.seek(0)
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            window = overlap + chunk
            for marker in _FORBIDDEN_DRIVER_MARKERS:
                if marker in window:
                    raise AssertionError(
                        f"Binary {path} contains forbidden driver instrumentation marker "
                        f"{marker!r}; RSS acceptance gate MUST run on a clean "
                        f"`cargo build --release -p kh-app` binary without `--features driver`."
                    )
            overlap = window[-(max_marker_len - 1) :] if len(window) >= max_marker_len else window


def sample_process_memory(
    proc: subprocess.Popen[Any],
    binary_path_str: str,
    duration_secs: float = 35.0,
    sample_interval: float = 1.0,
    max_rss_kb: int = DEFAULT_MAX_RSS_KB,
    max_hwm_kb: int = DEFAULT_MAX_HWM_KB,
    max_leak_slope_kb_per_s: float = 512.0,
) -> RssGateReport:
    """Sample a live subprocess's ``/proc`` memory over ``duration_secs`` and evaluate RSS gates."""
    samples: list[ProcMemorySample] = []
    failure_reasons: list[str] = []
    smaps_diag = ""

    start_t = time.monotonic()
    deadline = start_t + max(0.05, float(duration_secs))
    interval = max(0.05, float(sample_interval))

    while True:
        rc = proc.poll()
        if rc is not None:
            elapsed = time.monotonic() - start_t
            failure_reasons.append(
                f"Process exited prematurely with exit code {rc} after {elapsed:.2f}s "
                f"(expected sustained run of {duration_secs:.1f}s)"
            )
            break

        try:
            sample = read_proc_memory(proc.pid)
            samples.append(sample)
        except (FileNotFoundError, ProcessLookupError):
            rc = proc.poll()
            elapsed = time.monotonic() - start_t
            failure_reasons.append(
                f"Process vanished during /proc sampling (rc={rc}) after {elapsed:.2f}s"
            )
            break

        now = time.monotonic()
        if now >= deadline:
            break
        time.sleep(min(interval, max(0.01, deadline - now)))

    actual_duration = time.monotonic() - start_t
    if not samples:
        failure_reasons.append("Zero /proc memory samples were collected")
        return RssGateReport(
            binary_path=binary_path_str,
            duration_secs=actual_duration,
            samples=[],
            max_rss_kb=0,
            max_hwm_kb=0,
            final_rss_kb=0,
            mean_rss_kb=0.0,
            leak_slope_kb_per_s=0.0,
            passed=False,
            failure_reasons=failure_reasons,
            smaps_diagnostics="",
        )

    max_rss = max(s.vm_rss_kb for s in samples)
    max_hwm = max(s.vm_hwm_kb for s in samples)
    final_rss = samples[-1].vm_rss_kb
    mean_rss = statistics.fmean(s.vm_rss_kb for s in samples)

    # Steady-state post-warmup slice for leak regression
    steady_slice = samples[len(samples) // 4 :] if len(samples) >= 8 else samples
    slope = compute_leak_slope_kb_per_sec(steady_slice)

    if max_rss >= max_rss_kb:
        failure_reasons.append(
            f"Peak VmRSS {max_rss} kB ({max_rss / 1024:.1f} MiB) exceeded hard limit "
            f"< {max_rss_kb} kB ({max_rss_kb / 1024:.1f} MiB)"
        )
    if max_hwm >= max_hwm_kb:
        failure_reasons.append(
            f"Peak VmHWM {max_hwm} kB ({max_hwm / 1024:.1f} MiB) exceeded hard limit "
            f"< {max_hwm_kb} kB ({max_hwm_kb / 1024:.1f} MiB)"
        )
    if slope > max_leak_slope_kb_per_s:
        failure_reasons.append(
            f"Steady-state RSS leak slope {slope:.2f} kB/s exceeded limit "
            f"<= {max_leak_slope_kb_per_s:.2f} kB/s"
        )

    if failure_reasons and proc.poll() is None:
        smaps_diag = dump_top_smaps_diagnostics(proc.pid, top_n=15)

    return RssGateReport(
        binary_path=binary_path_str,
        duration_secs=actual_duration,
        samples=samples,
        max_rss_kb=max_rss,
        max_hwm_kb=max_hwm,
        final_rss_kb=final_rss,
        mean_rss_kb=mean_rss,
        leak_slope_kb_per_s=slope,
        passed=len(failure_reasons) == 0,
        failure_reasons=failure_reasons,
        smaps_diagnostics=smaps_diag,
    )


def _drain_pipe(stream: Any, buf: deque[str]) -> None:
    try:
        for line in iter(stream.readline, b""):
            buf.append(line.decode("utf-8", errors="replace").rstrip("\r\n"))
    except Exception:
        pass


def run_release_rss_gate(
    binary_path: str | Path,
    config_dir: str | Path,
    kubeconfig_path: str | Path,
    duration_secs: float = 35.0,
    sample_interval: float = 1.0,
    max_rss_kb: int = DEFAULT_MAX_RSS_KB,
    max_hwm_kb: int = DEFAULT_MAX_HWM_KB,
    max_leak_slope_kb_per_s: float = 512.0,
    env_overrides: dict[str, str | None] | None = None,
    extra_args: list[str] | None = None,
    open_url: str | None = None,
) -> RssGateReport:
    """Run the clean ``--release`` `< 500 MB` RSS & leak gate and assert compliance.

    Always verifies ``binary_path`` via ``verify_clean_release_binary``, strips all
    ``GPUI_KIT_DRIVER*`` variables, samples ``/proc/<pid>/status`` and ``smaps_rollup``,
    terminates the process cleanly, and raises ``AssertionError`` (including top
    ``/proc/<pid>/smaps`` diagnostics) on any threshold breach.
    """
    bin_path = Path(binary_path)
    verify_clean_release_binary(bin_path)

    env_duration = os.environ.get("KUBE_HORIZON_RSS_DURATION_SECS")
    if env_duration:
        try:
            duration_secs = float(env_duration)
        except ValueError as exc:
            raise ValueError(f"Invalid KUBE_HORIZON_RSS_DURATION_SECS={env_duration!r}") from exc

    env = os.environ.copy()
    # Strip any GPUI_KIT_DRIVER* variables unconditionally
    for k in [k for k in env if k.startswith("GPUI_KIT_DRIVER")]:
        env.pop(k, None)

    env.setdefault("DISPLAY", DEFAULT_DISPLAY)
    if not env["DISPLAY"]:
        env["DISPLAY"] = DEFAULT_DISPLAY
    env.setdefault("VK_DRIVER_FILES", DEFAULT_VK_DRIVER_FILES)
    if not env["VK_DRIVER_FILES"]:
        env["VK_DRIVER_FILES"] = DEFAULT_VK_DRIVER_FILES
    env["KUBE_HORIZON_CONFIG_DIR"] = str(config_dir)
    env["KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC"] = "1"

    if env_overrides:
        for k, v in env_overrides.items():
            if k.startswith("GPUI_KIT_DRIVER"):
                continue
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

    cmd: list[str] = [
        str(bin_path),
        "--config-dir",
        str(config_dir),
        "--kubeconfig",
        str(kubeconfig_path),
        "--disable-default-kube-sync",
    ]
    if open_url:
        cmd.extend(["--open-url", open_url])
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    stdout_buf: deque[str] = deque(maxlen=100)
    stderr_buf: deque[str] = deque(maxlen=200)
    t_out = threading.Thread(target=_drain_pipe, args=(proc.stdout, stdout_buf), daemon=True)
    t_err = threading.Thread(target=_drain_pipe, args=(proc.stderr, stderr_buf), daemon=True)
    t_out.start()
    t_err.start()

    try:
        report = sample_process_memory(
            proc=proc,
            binary_path_str=str(bin_path),
            duration_secs=duration_secs,
            sample_interval=sample_interval,
            max_rss_kb=max_rss_kb,
            max_hwm_kb=max_hwm_kb,
            max_leak_slope_kb_per_s=max_leak_slope_kb_per_s,
        )
    finally:
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except OSError:
                pass
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)

    if not report.passed:
        reasons = "\n  - ".join(report.failure_reasons)
        stderr_tail = "\n".join(list(stderr_buf)[-30:])
        raise AssertionError(
            f"Clean --release RSS gate FAILED for {bin_path}:\n"
            f"  - {reasons}\n"
            f"Stats: max_rss_kb={report.max_rss_kb}, max_hwm_kb={report.max_hwm_kb}, "
            f"final_rss_kb={report.final_rss_kb}, mean_rss_kb={report.mean_rss_kb:.1f}, "
            f"leak_slope={report.leak_slope_kb_per_s:.2f} kB/s ({len(report.samples)} samples)\n"
            f"{report.smaps_diagnostics}\n"
            f"stderr (last 30 lines):\n{stderr_tail}"
        )

    return report
