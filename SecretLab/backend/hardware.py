"""Real local system hardware, cgroup/quota, virtualization, container, GPU, and storage detection.

Uses psutil when installed and safe operating-system interfaces (/proc, /sys, cgroup v1/v2,
/proc/mounts, os.sched_getaffinity, nvidia-smi, rocm-smi, lspci, lscpu, sysctl, PowerShell CIM)
otherwise. Never fabricates physical host hardware specifications or missing metrics:
unavailable values return None with explicit reasons and resource-source labels.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - graceful stdlib fallback
    psutil = None  # type: ignore[assignment]

_UNLIMITED_MEMORY_THRESHOLD = 1 << 50  # Ignore kernel sentinel values (~9 EiB)
_UNKNOWN_STRINGS = frozenset({"", "unknown", "none", "n/a", "null", "to be filled by o.e.m.", "default string"})


def _read_text(path: str, max_bytes: int = 16384) -> str:
    try:
        p = Path(path)
        if not p.is_file():
            return ""
        return p.read_text(encoding="utf-8", errors="replace")[:max_bytes]
    except Exception:
        return ""


def _safe_run(cmd: list[str], timeout: float = 2.5) -> str:
    exe = cmd[0]
    if not shutil.which(exe) and not Path(exe).is_file():
        return ""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
        return (proc.stdout or "").strip() if proc.returncode == 0 else ""
    except Exception:
        return ""


def _bytes_to_gb(val: int | None) -> float | None:
    if val is None or val <= 0:
        return None
    return round(val / (1024 ** 3), 2)


def _clean_label(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned.lower() in _UNKNOWN_STRINGS:
        return None
    return cleaned


def _iter_cgroup_dirs(controller: str | None = None) -> list[Path]:
    """Return candidate cgroup directories from process self-cgroup up to /sys/fs/cgroup."""
    root = Path("/sys/fs/cgroup")
    dirs: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            dirs.append(p)

    # Parse /proc/self/cgroup for nested container/systemd slice paths
    cg_proc = _read_text("/proc/self/cgroup", max_bytes=8192)
    if cg_proc:
        for line in cg_proc.splitlines():
            parts = line.split(":", 2)
            if len(parts) != 3:
                continue
            hier_id, ctrls, rel_path = parts[0].strip(), parts[1].strip(), parts[2].strip()
            rel_clean = rel_path.lstrip("/")
            if hier_id == "0" and ctrls == "":
                # cgroup v2 unified hierarchy
                if rel_clean:
                    cur = root / rel_clean
                    while str(cur).startswith(str(root)):
                        _add(cur)
                        if cur == root:
                            break
                        cur = cur.parent
                _add(root)
            elif controller and controller in ctrls.split(","):
                ctrl_roots = [root / ctrls]
                if ctrls != controller:
                    ctrl_roots.append(root / controller)
                for ctrl_root in ctrl_roots:
                    if rel_clean:
                        cur = ctrl_root / rel_clean
                        while str(cur).startswith(str(ctrl_root)):
                            _add(cur)
                            if cur == ctrl_root:
                                break
                            cur = cur.parent
                    _add(ctrl_root)

    if controller is None:
        _add(root)
    else:
        _add(root / controller)
        if controller == "cpu":
            _add(root / "cpu,cpuacct")
    return dirs


def _detect_os_info() -> dict[str, str | None]:
    system = platform.system()
    pretty = f"{system} {platform.release()}".strip()
    distro_id = system.lower()

    if system == "Linux":
        os_release = _read_text("/etc/os-release")
        if os_release:
            m_pretty = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', os_release, re.M)
            m_id = re.search(r'^ID="?([^"\n]+)"?', os_release, re.M)
            if m_pretty:
                pretty = m_pretty.group(1).strip()
            if m_id:
                distro_id = m_id.group(1).strip().lower()
    elif system == "Darwin":
        mac_ver = platform.mac_ver()[0]
        pretty = f"macOS {mac_ver}".strip() if mac_ver else "macOS"
        distro_id = "macos"
    elif system == "Windows":
        pretty = f"Windows {platform.release()} ({platform.version()})"
        distro_id = "windows"

    return {
        "osName": pretty or "Unavailable",
        "osFamily": distro_id,
        "platform": system.lower() or "unknown",
        "arch": platform.machine() or "Unavailable",
        "kernel": platform.release() or None,
    }


def _detect_cpu_quota_and_affinity(logical_threads: int | None) -> dict[str, Any]:
    """Detect OS CPU affinity restrictions and cgroup v1/v2 CPU bandwidth quotas."""
    affinity_cpus: list[int] | None = None
    affinity_count: int | None = None
    affinity_source: str | None = None

    if hasattr(os, "sched_getaffinity"):
        try:
            cpus = sorted(os.sched_getaffinity(0))  # type: ignore[attr-defined]
            if cpus:
                affinity_cpus = cpus
                affinity_count = len(cpus)
                affinity_source = "os.sched_getaffinity"
        except Exception:
            pass

    if affinity_count is None and psutil is not None:
        try:
            proc = psutil.Process(os.getpid())
            if hasattr(proc, "cpu_affinity"):
                cpus = sorted(proc.cpu_affinity())
                if cpus:
                    affinity_cpus = cpus
                    affinity_count = len(cpus)
                    affinity_source = "psutil.cpu_affinity"
        except Exception:
            pass

    # cgroup v2 cpu.max ("<quota> <period>" or "max <period>")
    quota_cpus: float | None = None
    quota_us: int | None = None
    period_us: int | None = None
    cgroup_version: str | None = None
    cgroup_cpu_path: str | None = None

    for d in _iter_cgroup_dirs(controller=None):
        cg2_file = d / "cpu.max"
        raw = _read_text(str(cg2_file)).strip()
        if not raw:
            continue
        parts = raw.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            q, p = int(parts[0]), int(parts[1])
            if q > 0 and p > 0:
                limit = round(q / p, 2)
                if quota_cpus is None or limit < quota_cpus:
                    quota_cpus = limit
                    quota_us = q
                    period_us = p
                    cgroup_version = "v2"
                    cgroup_cpu_path = str(cg2_file)

    # cgroup v1 cpu.cfs_quota_us / cpu.cfs_period_us
    if quota_cpus is None:
        for d in _iter_cgroup_dirs(controller="cpu"):
            q_file = d / "cpu.cfs_quota_us"
            p_file = d / "cpu.cfs_period_us"
            q_raw = _read_text(str(q_file)).strip()
            p_raw = _read_text(str(p_file)).strip()
            if q_raw.lstrip("-").isdigit() and p_raw.isdigit():
                q, p = int(q_raw), int(p_raw)
                if q > 0 and p > 0:
                    limit = round(q / p, 2)
                    if quota_cpus is None or limit < quota_cpus:
                        quota_cpus = limit
                        quota_us = q
                        period_us = p
                        cgroup_version = "v1"
                        cgroup_cpu_path = str(q_file)

    affinity_restricted = bool(
        affinity_count is not None
        and logical_threads is not None
        and affinity_count < logical_threads
    )
    quota_restricted = bool(
        quota_cpus is not None
        and (logical_threads is None or quota_cpus < logical_threads)
    )

    candidates: list[float] = []
    if logical_threads is not None and logical_threads > 0:
        candidates.append(float(logical_threads))
    if affinity_count is not None and affinity_count > 0:
        candidates.append(float(affinity_count))
    if quota_cpus is not None and quota_cpus > 0:
        candidates.append(quota_cpus)
    effective_limit = round(min(candidates), 2) if candidates else None

    return {
        "affinityCount": affinity_count,
        "affinityCpus": affinity_cpus[:64] if affinity_cpus is not None else None,
        "affinityRestricted": affinity_restricted,
        "affinitySource": affinity_source,
        "cgroupVersion": cgroup_version,
        "cgroupCpuPath": cgroup_cpu_path,
        "quotaUs": quota_us,
        "periodUs": period_us,
        "quotaCpus": quota_cpus,
        "quotaRestricted": quota_restricted,
        "effectiveCpuLimit": effective_limit,
    }


def _parse_proc_cpuinfo_physical_cores(cpuinfo: str) -> int | None:
    """Count distinct (physical_id, core_id) pairs across /proc/cpuinfo stanzas."""
    if not cpuinfo:
        return None
    pairs: set[tuple[str, str]] = set()
    for block in re.split(r"\n\s*\n", cpuinfo.strip()):
        m_phys = re.search(r"^physical id\s*:\s*(\d+)", block, re.M)
        m_core = re.search(r"^core id\s*:\s*(\d+)", block, re.M)
        if m_phys and m_core:
            pairs.add((m_phys.group(1), m_core.group(1)))
    if pairs:
        return len(pairs)
    return None


def _detect_sysfs_physical_cores() -> int | None:
    """Count distinct (physical_package_id, core_id) from Linux sysfs topology."""
    cpu_dir = Path("/sys/devices/system/cpu")
    if not cpu_dir.is_dir():
        return None
    pairs: set[tuple[str, str]] = set()
    try:
        for entry in cpu_dir.iterdir():
            if not re.match(r"^cpu\d+$", entry.name):
                continue
            topo = entry / "topology"
            phys_id = _read_text(str(topo / "physical_package_id")).strip()
            core_id = _read_text(str(topo / "core_id")).strip()
            if phys_id.isdigit() and core_id.isdigit():
                pairs.add((phys_id, core_id))
    except Exception:
        return None
    return len(pairs) if pairs else None


def _detect_cpu_info() -> dict[str, Any]:
    vendor: str | None = None
    model: str | None = None
    physical_cores: int | None = None
    logical_threads: int | None = os.cpu_count()
    sources: list[str] = []

    if psutil is not None:
        try:
            phys = psutil.cpu_count(logical=False)
            logi = psutil.cpu_count(logical=True)
            if phys:
                physical_cores = phys
                sources.append("psutil")
            if logi:
                logical_threads = logi
                if "psutil" not in sources:
                    sources.append("psutil")
        except Exception:
            pass
    elif logical_threads:
        sources.append("os.cpu_count")

    system = platform.system()
    if system == "Linux":
        cpuinfo = _read_text("/proc/cpuinfo", max_bytes=65536)
        if cpuinfo:
            m_model = re.search(r"^(?:model name|Hardware|Processor)\s*:\s*(.+)", cpuinfo, re.M)
            m_vendor = re.search(r"^(?:vendor_id|CPU implementer)\s*:\s*(.+)", cpuinfo, re.M)
            if m_model:
                model = _clean_label(m_model.group(1))
                if model:
                    sources.append("/proc/cpuinfo")
            if m_vendor:
                vendor = _clean_label(m_vendor.group(1))
            if physical_cores is None:
                parsed_cores = _parse_proc_cpuinfo_physical_cores(cpuinfo)
                if parsed_cores:
                    physical_cores = parsed_cores
                    sources.append("/proc/cpuinfo")
        if physical_cores is None:
            sysfs_cores = _detect_sysfs_physical_cores()
            if sysfs_cores:
                physical_cores = sysfs_cores
                sources.append("sysfs-topology")

        # lscpu fallback if model or physical cores are still missing
        if not model or physical_cores is None or logical_threads is None:
            lscpu_out = _safe_run(["lscpu"], timeout=2.0)
            if lscpu_out:
                m_lmodel = re.search(r"^Model name:\s*(.+)", lscpu_out, re.M)
                m_lvendor = re.search(r"^Vendor ID:\s*(.+)", lscpu_out, re.M)
                m_sockets = re.search(r"^Socket\(s\):\s*(\d+)", lscpu_out, re.M)
                m_cps = re.search(r"^Core\(s\) per socket:\s*(\d+)", lscpu_out, re.M)
                m_cpus = re.search(r"^CPU\(s\):\s*(\d+)", lscpu_out, re.M)
                if not model and m_lmodel:
                    model = _clean_label(m_lmodel.group(1))
                    if model:
                        sources.append("lscpu")
                if not vendor and m_lvendor:
                    vendor = _clean_label(m_lvendor.group(1))
                if physical_cores is None and m_sockets and m_cps:
                    physical_cores = int(m_sockets.group(1)) * int(m_cps.group(1))
                    sources.append("lscpu")
                if logical_threads is None and m_cpus:
                    logical_threads = int(m_cpus.group(1))
                    sources.append("lscpu")

    elif system == "Darwin":
        model = _clean_label(_safe_run(["sysctl", "-n", "machdep.cpu.brand_string"]))
        vendor = _clean_label(_safe_run(["sysctl", "-n", "machdep.cpu.vendor"]))
        if not model:
            model = _clean_label(_safe_run(["sysctl", "-n", "hw.model"]))
        if physical_cores is None:
            phys_s = _safe_run(["sysctl", "-n", "hw.physicalcpu"])
            if phys_s.isdigit():
                physical_cores = int(phys_s)
        if logical_threads is None:
            logi_s = _safe_run(["sysctl", "-n", "hw.logicalcpu"])
            if logi_s.isdigit():
                logical_threads = int(logi_s)
        if model or physical_cores:
            sources.append("sysctl")

    elif system == "Windows":
        ps_out = _safe_run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Processor | Select-Object -First 1 Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors | ConvertTo-Json -Compress",
            ],
            timeout=3.5,
        )
        if ps_out:
            try:
                data = json.loads(ps_out)
                if isinstance(data, dict):
                    model = _clean_label(str(data.get("Name") or ""))
                    vendor = _clean_label(str(data.get("Manufacturer") or ""))
                    if physical_cores is None and isinstance(data.get("NumberOfCores"), int):
                        physical_cores = data["NumberOfCores"]
                    if logical_threads is None and isinstance(data.get("NumberOfLogicalProcessors"), int):
                        logical_threads = data["NumberOfLogicalProcessors"]
                    sources.append("Win32_Processor")
            except Exception:
                pass
        if not model:
            model = _clean_label(platform.processor())

    quota_info = _detect_cpu_quota_and_affinity(logical_threads)
    dedup_sources = list(dict.fromkeys(sources))

    reason = None
    if not model and not vendor:
        reason = "CPU model string is not exposed by this operating system, hypervisor, or sandbox."
    elif not model:
        reason = "CPU model name is hidden by this virtualized or sandboxed environment."
    elif physical_cores is None:
        reason = "Physical core count is not exposed by this environment; only logical thread count is available."

    return {
        "vendor": vendor,
        "model": model,
        "physicalCores": physical_cores,
        "logicalThreads": logical_threads,
        "cpuCount": max(1, int(logical_threads or physical_cores or 1)),
        "effectiveCpuLimit": quota_info["effectiveCpuLimit"],
        "affinity": {
            "count": quota_info["affinityCount"],
            "cpus": quota_info["affinityCpus"],
            "restricted": quota_info["affinityRestricted"],
            "source": quota_info["affinitySource"],
        },
        "quota": {
            "cgroupVersion": quota_info["cgroupVersion"],
            "path": quota_info["cgroupCpuPath"],
            "quotaUs": quota_info["quotaUs"],
            "periodUs": quota_info["periodUs"],
            "limitCpus": quota_info["quotaCpus"],
            "restricted": quota_info["quotaRestricted"],
        },
        "source": ", ".join(dedup_sources) if dedup_sources else "unavailable",
        "reason": reason,
    }


def _detect_cgroup_memory_info() -> dict[str, Any]:
    """Detect tightest cgroup v2 or v1 memory ceiling and usage across self-cgroup hierarchy."""
    best_limit: int | None = None
    best_usage: int | None = None
    best_version: str | None = None
    best_path: str | None = None

    # cgroup v2 unified hierarchy
    for d in _iter_cgroup_dirs(controller=None):
        max_file = d / "memory.max"
        raw = _read_text(str(max_file)).strip()
        if raw and raw != "max" and raw.isdigit():
            val = int(raw)
            if 0 < val < _UNLIMITED_MEMORY_THRESHOLD:
                if best_limit is None or val < best_limit:
                    best_limit = val
                    best_version = "v2"
                    best_path = str(max_file)
                    cur_raw = _read_text(str(d / "memory.current")).strip()
                    best_usage = int(cur_raw) if cur_raw.isdigit() else None

    # cgroup v1 memory controller
    if best_limit is None:
        for d in _iter_cgroup_dirs(controller="memory"):
            lim_file = d / "memory.limit_in_bytes"
            raw = _read_text(str(lim_file)).strip()
            if raw and raw.isdigit():
                val = int(raw)
                if 0 < val < _UNLIMITED_MEMORY_THRESHOLD:
                    if best_limit is None or val < best_limit:
                        best_limit = val
                        best_version = "v1"
                        best_path = str(lim_file)
                        cur_raw = _read_text(str(d / "memory.usage_in_bytes")).strip()
                        best_usage = int(cur_raw) if cur_raw.isdigit() else None

    return {
        "version": best_version,
        "limitBytes": best_limit,
        "limitGb": _bytes_to_gb(best_limit),
        "usageBytes": best_usage,
        "usageGb": _bytes_to_gb(best_usage),
        "path": best_path,
    }


def _detect_memory_info() -> dict[str, Any]:
    os_total_bytes: int | None = None
    os_avail_bytes: int | None = None
    os_used_bytes: int | None = None
    swap_total_bytes: int | None = None
    swap_used_bytes: int | None = None
    source = "unavailable"
    reason: str | None = None

    if psutil is not None:
        try:
            vm = psutil.virtual_memory()
            os_total_bytes = int(vm.total) if vm.total > 0 else None
            os_avail_bytes = int(vm.available) if vm.available >= 0 else None
            if os_total_bytes is not None and os_avail_bytes is not None:
                os_used_bytes = max(0, os_total_bytes - os_avail_bytes)
            source = "psutil"
            try:
                sw = psutil.swap_memory()
                swap_total_bytes = int(sw.total)
                swap_used_bytes = int(sw.used)
            except Exception:
                pass
        except Exception as exc:
            reason = f"psutil memory query failed: {exc}"

    if os_total_bytes is None:
        try:
            if os.path.exists("/proc/meminfo"):
                content = _read_text("/proc/meminfo", max_bytes=16384)
                m_total = re.search(r"MemTotal:\s+(\d+)\s+kB", content)
                m_avail = re.search(r"MemAvailable:\s+(\d+)\s+kB", content)
                m_free = re.search(r"MemFree:\s+(\d+)\s+kB", content)
                m_swap_t = re.search(r"SwapTotal:\s+(\d+)\s+kB", content)
                m_swap_f = re.search(r"SwapFree:\s+(\d+)\s+kB", content)
                if m_total:
                    os_total_bytes = int(m_total.group(1)) * 1024
                if m_avail:
                    os_avail_bytes = int(m_avail.group(1)) * 1024
                elif m_free:
                    os_avail_bytes = int(m_free.group(1)) * 1024
                if os_total_bytes is not None and os_avail_bytes is not None:
                    os_used_bytes = max(0, os_total_bytes - os_avail_bytes)
                if m_swap_t and m_swap_f:
                    swap_total_bytes = int(m_swap_t.group(1)) * 1024
                    swap_used_bytes = max(0, swap_total_bytes - int(m_swap_f.group(1)) * 1024)
                if os_total_bytes is not None:
                    source = "/proc/meminfo"
            elif hasattr(os, "sysconf"):
                pages = os.sysconf("SC_PHYS_PAGES")
                avail = os.sysconf("SC_AVPHYS_PAGES")
                page_size = os.sysconf("SC_PAGE_SIZE")
                if pages > 0 and page_size > 0:
                    os_total_bytes = int(pages) * int(page_size)
                    os_avail_bytes = int(avail) * int(page_size) if avail >= 0 else None
                    if os_avail_bytes is not None:
                        os_used_bytes = max(0, os_total_bytes - os_avail_bytes)
                    source = "os.sysconf"
        except Exception as exc:
            reason = f"OS memory interface unavailable: {exc}"

    # Keep OS-visible RAM separate from container cgroup memory limits
    cg = _detect_cgroup_memory_info()
    cg_limit = cg["limitBytes"]
    cg_usage = cg["usageBytes"]
    cgroup_limited = bool(
        cg_limit is not None
        and os_total_bytes is not None
        and cg_limit < os_total_bytes
    )

    effective_total = os_total_bytes
    effective_avail = os_avail_bytes
    effective_used = os_used_bytes
    if cg_limit is not None and (os_total_bytes is None or cg_limit < os_total_bytes):
        effective_total = cg_limit
        if cg_usage is not None:
            effective_used = min(cg_limit, cg_usage)
            effective_avail = max(0, cg_limit - effective_used)
        elif os_avail_bytes is not None:
            effective_avail = min(os_avail_bytes, cg_limit)
            effective_used = max(0, cg_limit - effective_avail)
        source = f"{source}+cgroup-{cg['version']}" if source != "unavailable" else f"cgroup-{cg['version']}"

    if effective_total is None and reason is None:
        reason = "Memory metrics could not be read from the operating system."

    return {
        "totalBytes": effective_total,
        "availableBytes": effective_avail,
        "usedBytes": effective_used,
        "totalRamGb": _bytes_to_gb(effective_total),
        "freeRamGb": _bytes_to_gb(effective_avail),
        "usedRamGb": _bytes_to_gb(effective_used),
        "osTotalBytes": os_total_bytes,
        "osAvailableBytes": os_avail_bytes,
        "osTotalRamGb": _bytes_to_gb(os_total_bytes),
        "osAvailableRamGb": _bytes_to_gb(os_avail_bytes),
        "swapTotalGb": _bytes_to_gb(swap_total_bytes),
        "swapUsedGb": _bytes_to_gb(swap_used_bytes),
        "cgroupLimited": cgroup_limited,
        "cgroupVersion": cg["version"],
        "cgroupLimitBytes": cg_limit,
        "cgroupLimitGb": cg["limitGb"],
        "cgroupUsageBytes": cg_usage,
        "cgroupUsageGb": cg["usageGb"],
        "cgroupLimitPath": cg["path"],
        "source": source,
        "reason": reason,
    }


def _resolve_existing_path(candidate: str | Path) -> Path:
    p = Path(candidate).expanduser()
    try:
        p = p.resolve()
    except Exception:
        pass
    cur = p
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    return cur


def _detect_mount_info(resolved_path: Path) -> dict[str, str | None]:
    target = str(resolved_path)
    if platform.system() == "Linux":
        mounts = _read_text("/proc/mounts", max_bytes=65536)
        best_mount = ""
        best_dev: str | None = None
        best_fs: str | None = None
        for line in mounts.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
            if mnt == "/" or target == mnt or target.startswith(mnt.rstrip("/") + "/"):
                if len(mnt) >= len(best_mount):
                    best_mount = mnt
                    best_dev = dev
                    best_fs = fstype
        if best_mount:
            return {"mountPoint": best_mount, "device": best_dev, "filesystemType": best_fs}

    cur = resolved_path
    while cur != cur.parent:
        try:
            if os.path.ismount(str(cur)):
                break
        except Exception:
            break
        cur = cur.parent
    return {"mountPoint": str(cur), "device": None, "filesystemType": None}


def _detect_ollama_models_path() -> Path | None:
    env_dir = os.environ.get("OLLAMA_MODELS", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    candidates = [Path.home() / ".ollama" / "models"]
    if platform.system() == "Linux":
        candidates.append(Path("/usr/share/ollama/.ollama/models"))
    for cand in candidates:
        try:
            if cand.exists():
                return cand
        except OSError:
            # Some system-managed Ollama directories are not readable by the
            # current user. Skip inaccessible candidates instead of failing
            # the API health check or hardware inventory.
            continue
    return None


def _query_single_filesystem(target_path: str | Path, label: str) -> dict[str, Any]:
    checked = _resolve_existing_path(target_path)
    mount = _detect_mount_info(checked)
    try:
        usage = shutil.disk_usage(str(checked))
        return {
            "label": label,
            "path": str(target_path),
            "checkedPath": str(checked),
            "mountPoint": mount["mountPoint"],
            "device": mount["device"],
            "filesystemType": mount["filesystemType"],
            "totalBytes": int(usage.total),
            "freeBytes": int(usage.free),
            "usedBytes": int(usage.used),
            "totalDiskGb": _bytes_to_gb(usage.total),
            "freeDiskGb": _bytes_to_gb(usage.free),
            "usedDiskGb": _bytes_to_gb(usage.used),
            "source": "shutil.disk_usage",
            "reason": None,
        }
    except Exception as exc:
        return {
            "label": label,
            "path": str(target_path),
            "checkedPath": str(checked),
            "mountPoint": mount["mountPoint"],
            "device": mount["device"],
            "filesystemType": mount["filesystemType"],
            "totalBytes": None,
            "freeBytes": None,
            "usedBytes": None,
            "totalDiskGb": None,
            "freeDiskGb": None,
            "usedDiskGb": None,
            "source": "unavailable",
            "reason": f"Storage stats unavailable for '{checked}': {exc}",
        }


def _detect_storage_info(
    target_path: str | Path | None = None,
    model_path: str | Path | None = None,
) -> dict[str, Any]:
    data_target = Path(target_path) if target_path else Path.cwd()
    data_info = _query_single_filesystem(data_target, label="Secret Lab data")

    resolved_model_dir = Path(model_path) if model_path else _detect_ollama_models_path()
    model_info: dict[str, Any] | None = None
    same_fs: bool | None = None
    if resolved_model_dir is not None:
        model_info = _query_single_filesystem(resolved_model_dir, label="Ollama models")
        if data_info["mountPoint"] and model_info["mountPoint"]:
            same_fs = data_info["mountPoint"] == model_info["mountPoint"]

    return {
        **data_info,
        "modelStorage": model_info,
        "sameFilesystemAsData": same_fs,
    }


def _parse_optional_mb_to_gb(raw: str) -> float | None:
    s = raw.strip()
    if not s or "n/a" in s.lower() or "not supported" in s.lower():
        return None
    try:
        mb = float(s)
        if mb <= 0:
            return None
        return round(mb / 1024.0, 2)
    except ValueError:
        return None


def _detect_gpu_info() -> dict[str, Any]:
    checked_utilities: list[str] = []
    missing_utilities: list[str] = []

    # 1. NVIDIA GPU via nvidia-smi
    if shutil.which("nvidia-smi"):
        checked_utilities.append("nvidia-smi")
        nv_out = _safe_run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total,memory.free",
                "--format=csv,noheader,nounits",
            ],
            timeout=2.5,
        )
        if nv_out:
            gpus = []
            for line in nv_out.splitlines():
                parts = [p.strip() for p in line.split(",")]
                if parts and _clean_label(parts[0]):
                    total_gb = _parse_optional_mb_to_gb(parts[1]) if len(parts) >= 2 else None
                    free_gb = _parse_optional_mb_to_gb(parts[2]) if len(parts) >= 3 else None
                    vram_verified = total_gb is not None
                    gpus.append(
                        {
                            "name": parts[0].strip(),
                            "vendor": "NVIDIA",
                            "vramTotalGb": total_gb,
                            "vramFreeGb": free_gb,
                            "vramVerified": vram_verified,
                        }
                    )
            if gpus:
                any_verified = any(g["vramVerified"] for g in gpus)
                return {
                    "available": True,
                    "computeBackend": "CUDA",
                    "devices": gpus,
                    "primaryName": gpus[0]["name"],
                    "vramTotalGb": gpus[0]["vramTotalGb"],
                    "vramFreeGb": gpus[0]["vramFreeGb"],
                    "vramVerified": any_verified,
                    "source": "nvidia-smi",
                    "checkedUtilities": checked_utilities,
                    "missingUtilities": missing_utilities,
                    "reason": None if any_verified else "NVIDIA GPU detected, but VRAM could not be verified from nvidia-smi.",
                }
    else:
        missing_utilities.append("nvidia-smi")

    # 2. AMD ROCm GPU via rocm-smi
    if shutil.which("rocm-smi"):
        checked_utilities.append("rocm-smi")
        rocm_out = _safe_run(
            ["rocm-smi", "--showproductname", "--showmeminfo", "vram", "--json"],
            timeout=3.0,
        )
        if rocm_out:
            try:
                data = json.loads(rocm_out)
                if isinstance(data, dict):
                    gpus = []
                    for _card, info in data.items():
                        if not isinstance(info, dict):
                            continue
                        name = _clean_label(
                            str(info.get("Card series") or info.get("Card model") or info.get("Subsystem ID") or "")
                        )
                        total_raw = info.get("VRAM Total Memory (B)")
                        used_raw = info.get("VRAM Total Used Memory (B)")
                        total_b = int(total_raw) if str(total_raw).isdigit() else None
                        used_b = int(used_raw) if str(used_raw).isdigit() else None
                        total_gb = _bytes_to_gb(total_b)
                        free_gb = _bytes_to_gb(max(0, total_b - used_b)) if (total_b and used_b is not None) else None
                        gpus.append(
                            {
                                "name": name or "AMD GPU",
                                "vendor": "AMD",
                                "vramTotalGb": total_gb,
                                "vramFreeGb": free_gb,
                                "vramVerified": total_gb is not None,
                            }
                        )
                    if gpus:
                        any_verified = any(g["vramVerified"] for g in gpus)
                        return {
                            "available": True,
                            "computeBackend": "ROCm",
                            "devices": gpus,
                            "primaryName": gpus[0]["name"],
                            "vramTotalGb": gpus[0]["vramTotalGb"],
                            "vramFreeGb": gpus[0]["vramFreeGb"],
                            "vramVerified": any_verified,
                            "source": "rocm-smi",
                            "checkedUtilities": checked_utilities,
                            "missingUtilities": missing_utilities,
                            "reason": None if any_verified else "AMD GPU detected, but VRAM could not be verified from rocm-smi.",
                        }
            except Exception:
                pass
    else:
        missing_utilities.append("rocm-smi")

    system = platform.system()

    # 3. Linux PCI display controller hint (never fabricate VRAM)
    if system == "Linux":
        if shutil.which("lspci"):
            checked_utilities.append("lspci")
            lspci_out = _safe_run(["lspci"], timeout=2.0)
            if lspci_out:
                vga_lines = [
                    ln.split(":", 2)[-1].strip()
                    for ln in lspci_out.splitlines()
                    if re.search(r"(VGA compatible controller|3D controller|Display controller)", ln, re.I)
                ]
                if vga_lines:
                    return {
                        "available": False,
                        "computeBackend": "Unknown",
                        "devices": [
                            {
                                "name": ln,
                                "vendor": None,
                                "vramTotalGb": None,
                                "vramFreeGb": None,
                                "vramVerified": False,
                            }
                            for ln in vga_lines
                        ],
                        "primaryName": vga_lines[0],
                        "vramTotalGb": None,
                        "vramFreeGb": None,
                        "vramVerified": False,
                        "source": "lspci",
                        "checkedUtilities": checked_utilities,
                        "missingUtilities": missing_utilities,
                        "reason": "Display adapter detected via lspci, but dedicated GPU VRAM and CUDA/ROCm compute support could not be verified.",
                    }
        else:
            missing_utilities.append("lspci")

        return {
            "available": False,
            "computeBackend": "None detected",
            "devices": [],
            "primaryName": None,
            "vramTotalGb": None,
            "vramFreeGb": None,
            "vramVerified": False,
            "source": "unavailable",
            "checkedUtilities": checked_utilities,
            "missingUtilities": missing_utilities,
            "reason": (
                f"No supported GPU compute utility ({', '.join(missing_utilities)}) available or no GPU device detected; "
                "CPU inference expected."
                if missing_utilities
                else "No supported GPU compute device detected; CPU inference expected."
            ),
        }

    # 4. macOS Apple Silicon / Metal hint (unified memory — no fabricated VRAM)
    if system == "Darwin":
        if shutil.which("system_profiler"):
            checked_utilities.append("system_profiler")
            sp_out = _safe_run(["system_profiler", "SPDisplaysDataType"], timeout=3.5)
            m_chip = re.search(r"Chipset Model:\s*(.+)", sp_out)
            if m_chip:
                name = m_chip.group(1).strip()
                return {
                    "available": True,
                    "computeBackend": "Metal",
                    "devices": [
                        {
                            "name": name,
                            "vendor": "Apple/Metal",
                            "vramTotalGb": None,
                            "vramFreeGb": None,
                            "vramVerified": False,
                        }
                    ],
                    "primaryName": name,
                    "vramTotalGb": None,
                    "vramFreeGb": None,
                    "vramVerified": False,
                    "source": "system_profiler",
                    "checkedUtilities": checked_utilities,
                    "missingUtilities": missing_utilities,
                    "reason": "macOS unified memory is shared with the GPU; dedicated VRAM is not reported separately.",
                }
        else:
            missing_utilities.append("system_profiler")

    # 5. Windows WMI fallback (do not trust 32-bit capped AdapterRAM >= ~4 GB)
    if system == "Windows" and shutil.which("powershell"):
        checked_utilities.append("Win32_VideoController")
        ps_out = _safe_run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object Name,AdapterCompatibility | ConvertTo-Json -Compress",
            ],
            timeout=3.5,
        )
        if ps_out:
            try:
                parsed = json.loads(ps_out)
                items = parsed if isinstance(parsed, list) else [parsed]
                gpus = []
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    name = _clean_label(str(item.get("Name") or ""))
                    if name:
                        gpus.append(
                            {
                                "name": name,
                                "vendor": _clean_label(str(item.get("AdapterCompatibility") or "")),
                                "vramTotalGb": None,
                                "vramFreeGb": None,
                                "vramVerified": False,
                            }
                        )
                if gpus:
                    return {
                        "available": False,
                        "computeBackend": "Unknown",
                        "devices": gpus,
                        "primaryName": gpus[0]["name"],
                        "vramTotalGb": None,
                        "vramFreeGb": None,
                        "vramVerified": False,
                        "source": "Win32_VideoController",
                        "checkedUtilities": checked_utilities,
                        "missingUtilities": missing_utilities,
                        "reason": "GPU adapter detected via WMI, but dedicated VRAM/compute support could not be verified without nvidia-smi or rocm-smi.",
                    }
            except Exception:
                pass

    return {
        "available": False,
        "computeBackend": "None detected",
        "devices": [],
        "primaryName": None,
        "vramTotalGb": None,
        "vramFreeGb": None,
        "vramVerified": False,
        "source": "unavailable",
        "checkedUtilities": checked_utilities,
        "missingUtilities": missing_utilities,
        "reason": "Dedicated GPU information could not be verified without nvidia-smi or rocm-smi.",
    }


def detect_virtualization(
    cgroup_limited: bool = False,
    cgroup_cpu_limited: bool = False,
    detected_ram_gb: float | None = None,
) -> dict[str, Any]:
    """Detect VirtualBox, VMware, Hyper-V, WSL, and containers without fabricating host specs."""
    signals: list[str] = []
    detected_tags: list[str] = []
    hypervisor: str | None = None
    env_type = "unknown"
    confidence = "low"

    # gVisor sandbox kernel marker
    kernel_rel = platform.release().lower()
    if "gvisor" in kernel_rel:
        signals.append(f"Kernel release '{platform.release()}' indicates gVisor sandbox")
        detected_tags.append("gVisor")
        env_type = "container"
        hypervisor = "gVisor Container"
        confidence = "high"

    # Container marker files & env var
    if Path("/.dockerenv").exists():
        signals.append("/.dockerenv present")
        detected_tags.append("Docker")
        hypervisor = hypervisor or "Docker"
        env_type = "container"
        confidence = "high"
    if Path("/run/.containerenv").exists():
        signals.append("/run/.containerenv present")
        detected_tags.append("Podman")
        hypervisor = hypervisor or "Podman/Container"
        env_type = "container"
        confidence = "high"
    container_env = (os.environ.get("container") or "").strip().lower()
    if container_env in ("docker", "podman", "lxc", "oci", "systemd-nspawn", "cri-o"):
        signals.append(f"container={container_env} environment variable set")
        detected_tags.append(container_env)
        env_type = "container"
        hypervisor = hypervisor or container_env.upper()
        confidence = "high"

    cgroup_txt = _read_text("/proc/1/cgroup") + "\n" + _read_text("/proc/self/cgroup")
    if re.search(r"(docker|containerd|kubepods|podman|lxc|libpod)", cgroup_txt, re.I):
        signals.append("Container signature found in /proc/*/cgroup")
        if env_type != "container":
            env_type = "container"
            confidence = "high"
        if "kubepods" in cgroup_txt.lower():
            detected_tags.append("Kubernetes")
            hypervisor = hypervisor or "Kubernetes"
        elif "lxc" in cgroup_txt.lower():
            detected_tags.append("LXC")
            hypervisor = hypervisor or "LXC"
        elif "podman" in cgroup_txt.lower() or "libpod" in cgroup_txt.lower():
            detected_tags.append("Podman")
            hypervisor = hypervisor or "Podman"
        else:
            detected_tags.append("Docker/Containerd")
            hypervisor = hypervisor or "Docker/Containerd"

    if cgroup_limited:
        signals.append("cgroup memory limit is smaller than OS-visible MemTotal")
        if env_type == "unknown":
            env_type = "container"
            hypervisor = hypervisor or "Container (cgroup memory limited)"
            confidence = "high"
    if cgroup_cpu_limited:
        signals.append("cgroup CPU quota restricts available logical CPUs")
        if env_type == "unknown":
            env_type = "container"
            hypervisor = hypervisor or "Container (cgroup CPU limited)"
            confidence = "high"

    # WSL markers (also recorded as secondary tag if running inside Docker on WSL)
    proc_ver = _read_text("/proc/version").lower()
    osrelease = _read_text("/proc/sys/kernel/osrelease").lower()
    is_wsl = bool(
        "microsoft" in proc_ver
        or "wsl" in proc_ver
        or "microsoft" in osrelease
        or "wsl" in osrelease
        or os.environ.get("WSL_DISTRO_NAME")
        or os.environ.get("WSL_INTEROP")
    )
    if is_wsl:
        wsl_label = "WSL2" if ("wsl2" in proc_ver or "wsl2" in osrelease) else "WSL"
        signals.append(f"{wsl_label} kernel signature or environment variable detected")
        detected_tags.append(wsl_label)
        if env_type == "unknown":
            env_type = "vm"
            hypervisor = f"{wsl_label} (Windows Subsystem for Linux)"
            confidence = "high"

    # DMI / BIOS / systemd markers on Linux
    if platform.system() == "Linux":
        dmi_fields = " ".join(
            [
                _read_text("/sys/class/dmi/id/sys_vendor"),
                _read_text("/sys/class/dmi/id/product_name"),
                _read_text("/sys/class/dmi/id/product_family"),
                _read_text("/sys/class/dmi/id/board_vendor"),
                _read_text("/sys/class/dmi/id/board_name"),
                _read_text("/sys/class/dmi/id/bios_vendor"),
                _read_text("/sys/class/dmi/id/bios_version"),
                _read_text("/sys/class/dmi/id/chassis_vendor"),
            ]
        ).lower()
        vm_map = [
            (r"innotek|virtualbox|vbox", "VirtualBox"),
            (r"vmware", "VMware"),
            (r"hyper-v|virtual machine.*microsoft|microsoft.*virtual machine", "Hyper-V"),
            (r"qemu|kvm|bochs", "KVM/QEMU"),
            (r"\bxen\b", "Xen"),
            (r"parallels", "Parallels"),
            (r"google compute engine", "Google Compute Engine"),
            (r"amazon ec2", "AWS EC2"),
        ]
        for pattern, label in vm_map:
            if re.search(pattern, dmi_fields):
                signals.append(f"DMI signature matches {label}")
                detected_tags.append(label)
                if env_type == "unknown":
                    env_type = "vm"
                    hypervisor = label
                    confidence = "high"
                break

        # systemd-detect-virt fallback (non-failing)
        if env_type == "unknown":
            virt_out = _safe_run(["systemd-detect-virt"], timeout=1.5).lower()
            if virt_out and virt_out != "none":
                signals.append(f"systemd-detect-virt reported '{virt_out}'")
                detected_tags.append(virt_out)
                if virt_out in ("docker", "podman", "lxc", "lxc-libvirt", "systemd-nspawn", "container-other"):
                    env_type = "container"
                    confidence = "medium"
                else:
                    env_type = "vm"
                    confidence = "medium"
                hypervisor = hypervisor or virt_out

        # CPU hypervisor flag heuristic
        cpuinfo = _read_text("/proc/cpuinfo", max_bytes=16384)
        if env_type == "unknown" and re.search(r"^flags\s*:.*\bhypervisor\b", cpuinfo, re.M):
            signals.append("CPU hypervisor flag present")
            env_type = "vm"
            hypervisor = "Unknown hypervisor"
            confidence = "medium"

        # If no VM/container signals at all on Linux with real DMI hardware
        if env_type == "unknown" and dmi_fields.strip():
            env_type = "physical"
            confidence = "medium"
            signals.append("No VM or container signatures detected in DMI, cgroup, or kernel")

    elif platform.system() == "Darwin":
        if env_type == "unknown":
            env_type = "physical"
            confidence = "medium"
            signals.append("macOS host detected (no container marker present)")

    elif platform.system() == "Windows":
        if env_type == "unknown":
            ps_out = _safe_run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model | ConvertTo-Json -Compress",
                ],
                timeout=3.0,
            )
            if ps_out:
                try:
                    cs = json.loads(ps_out)
                    combined = f"{cs.get('Manufacturer', '')} {cs.get('Model', '')}".lower()
                    win_vm_map = [
                        (r"virtualbox|innotek|oracle", "VirtualBox"),
                        (r"vmware", "VMware"),
                        (r"hyper-v|virtual machine", "Hyper-V"),
                        (r"kvm|qemu", "KVM/QEMU"),
                    ]
                    for pattern, label in win_vm_map:
                        if re.search(pattern, combined):
                            env_type = "vm"
                            hypervisor = label
                            confidence = "high"
                            detected_tags.append(label)
                            signals.append(f"Win32_ComputerSystem reported '{combined.strip()}'")
                            break
                    if env_type == "unknown" and combined.strip():
                        env_type = "physical"
                        confidence = "medium"
                        signals.append(f"Win32_ComputerSystem reported '{combined.strip()}'")
                except Exception:
                    pass

    env_label_map = {
        "physical": "Physical Host",
        "vm": "Virtual Machine",
        "container": "Container",
        "unknown": "Unknown",
    }
    source_label_map = {
        "physical": "Physical host",
        "vm": "Virtual Machine",
        "container": "Container",
        "unknown": "Unknown",
    }
    ram_str = f"{detected_ram_gb} GB" if detected_ram_gb is not None else "Unavailable"

    physical_host_available = env_type == "physical"
    physical_host_status = "Available" if physical_host_available else "Unavailable"
    guest_label = (
        f"Guest VM ({hypervisor})"
        if env_type == "vm" and hypervisor
        else (
            "Guest VM"
            if env_type == "vm"
            else (
                f"Container ({hypervisor})"
                if env_type == "container" and hypervisor
                else ("Container" if env_type == "container" else None)
            )
        )
    )

    explanation: str | None = None
    if env_type == "vm":
        hv_text = f" ({hypervisor})" if hypervisor else ""
        explanation = (
            f"Physical host information: Unavailable. Secret Lab is running inside a Virtual Machine{hv_text}. "
            f"Detected guest RAM ({ram_str}) and CPU counts reflect only what is allocated to this guest VM — "
            "not the underlying physical computer. Increase allocation in your virtualization software if needed."
        )
    elif env_type == "container":
        hv_text = f" ({hypervisor})" if hypervisor else ""
        explanation = (
            f"Physical host information: Unavailable. Secret Lab is running inside a Container{hv_text}. "
            f"Detected memory ({ram_str}) and CPU values reflect OS-visible or cgroup-enforced container limits — "
            "not the full physical host machine."
        )
    elif env_type == "unknown":
        explanation = (
            "Physical host information: Unavailable. Secret Lab could not conclusively verify whether it is "
            "running on bare-metal hardware, inside a virtual machine, or inside a container."
        )

    return {
        "environmentType": env_type,
        "environmentLabel": env_label_map[env_type],
        "resourceSourceLabel": source_label_map[env_type],
        "guestLabel": guest_label,
        "physicalHostInfoAvailable": physical_host_available,
        "physicalHostInfoStatus": physical_host_status,
        "hypervisor": hypervisor,
        "detectedTags": list(dict.fromkeys(detected_tags)),
        "confidence": confidence,
        "isVirtualized": env_type in ("vm", "container"),
        "signals": signals,
        "notice": explanation,
    }


def _detect_process_memory() -> dict[str, Any]:
    rss_bytes: int | None = None
    if psutil is not None:
        try:
            rss_bytes = int(psutil.Process(os.getpid()).memory_info().rss)
        except Exception:
            pass
    if rss_bytes is None and os.path.exists("/proc/self/status"):
        status = _read_text("/proc/self/status", max_bytes=8192)
        m = re.search(r"VmRSS:\s+(\d+)\s+kB", status)
        if m:
            rss_bytes = int(m.group(1)) * 1024
    return {
        "rssBytes": rss_bytes,
        "rssMb": round(rss_bytes / (1024 ** 2), 1) if rss_bytes else None,
        "pythonVersion": platform.python_version(),
        "reason": None if rss_bytes else "Process RSS memory could not be queried in this environment.",
    }


def detect_ollama_process() -> dict[str, Any]:
    """Check whether an Ollama daemon/serve process is present locally."""
    if psutil is not None:
        try:
            matches = []
            for proc in psutil.process_iter(["pid", "name", "cmdline"]):
                name = (proc.info.get("name") or "").lower()
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                if name == "ollama" or name == "ollama.exe" or ("ollama" in cmdline and "serve" in cmdline):
                    matches.append({"pid": proc.info.get("pid"), "name": proc.info.get("name")})
            if matches:
                return {"running": True, "pids": [m["pid"] for m in matches if m.get("pid")], "source": "psutil"}
            return {"running": False, "pids": [], "source": "psutil"}
        except Exception:
            pass

    if platform.system() == "Windows":
        out = _safe_run(["tasklist", "/FI", "IMAGENAME eq ollama.exe"], timeout=2.0)
        found = "ollama.exe" in out.lower()
        return {"running": found, "pids": [], "source": "tasklist"}

    pgrep_out = _safe_run(["pgrep", "-x", "ollama"], timeout=1.5)
    if pgrep_out:
        pids = [int(x) for x in pgrep_out.splitlines() if x.strip().isdigit()]
        return {"running": True, "pids": pids, "source": "pgrep"}
    return {"running": False, "pids": [], "source": "pgrep" if shutil.which("pgrep") else "unavailable"}


def get_system_hardware_info(
    storage_path: str | Path | None = None,
    model_storage_path: str | Path | None = None,
) -> dict[str, Any]:
    os_info = _detect_os_info()
    cpu_info = _detect_cpu_info()
    mem_info = _detect_memory_info()
    storage_info = _detect_storage_info(target_path=storage_path, model_path=model_storage_path)
    gpu_info = _detect_gpu_info()
    virt_info = detect_virtualization(
        cgroup_limited=bool(mem_info.get("cgroupLimited")),
        cgroup_cpu_limited=bool((cpu_info.get("quota") or {}).get("restricted")),
        detected_ram_gb=mem_info.get("totalRamGb"),
    )
    proc_info = _detect_process_memory()
    ollama_proc = detect_ollama_process()

    return {
        # Backwards-compatible summary fields (None when genuinely unavailable)
        "totalRamGb": mem_info["totalRamGb"],
        "freeRamGb": mem_info["freeRamGb"],
        "usedRamGb": mem_info["usedRamGb"],
        "cpuCount": cpu_info["cpuCount"],
        "platform": os_info["platform"],
        "arch": os_info["arch"],
        # Rich structured hardware details with source labels
        "os": os_info,
        "cpu": cpu_info,
        "memory": mem_info,
        "storage": storage_info,
        "gpu": gpu_info,
        "virtualization": virt_info,
        "process": proc_info,
        "ollamaProcess": ollama_proc,
        "monitoringBackend": "psutil" if psutil is not None else "stdlib-fallback",
        "resourceSourceLabel": virt_info["resourceSourceLabel"],
    }
