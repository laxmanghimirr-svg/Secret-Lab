"""Optional VirtualBox Training Room integration via VBoxManage.

IMPORTANT DISTINCTION:
- ``backend.hardware.detect_virtualization()`` performs read-only *guest*
  environment detection (telling whether Secret Lab itself runs inside a VM,
  container, or physical host).
- This module provides optional *host* VM orchestration via Oracle VirtualBox's
  ``VBoxManage`` CLI. It never fabricates VMs or success responses when
  VirtualBox is not installed, and it has NOT been live-tested against an
  installed VirtualBox host in the build container.

Safety & Isolation Guarantees:
- All subprocess invocations pass explicit argument lists with ``shell=False``.
- Default networking is strictly isolated (``intnet`` internal lab network or
  ``none`` air-gapped). ``bridged`` networking and automatic ``0.0.0.0`` port
  forwarding are prohibited.
- Destructive operations (forced ``poweroff``, snapshot restore, snapshot
  delete, VM deletion) require explicit user confirmation (``confirmed=True``;
  VM deletion also requires ``confirm_name == vm_name``).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import get_data_dir

VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,62}$")
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
INTNET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,47}$")
LIST_VMS_RE = re.compile(r'^"([^"]+)"\s+\{([0-9a-fA-F-]+)\}$')

ALLOWED_NETWORK_MODES = ("intnet", "none", "hostonly")
DEFAULT_NETWORK_MODE = "intnet"
DEFAULT_INTERNAL_NETWORK = "secretlab-isolated-lab"

ALLOWED_OS_TYPES = (
    "Ubuntu_64",
    "Debian_64",
    "Linux_64",
    "RedHat_64",
    "Fedora_64",
    "Other_64",
)

MIN_MEMORY_MB = 512
MAX_MEMORY_MB = 16384
MIN_CPUS = 1
MAX_CPUS = 8
MIN_DISK_MB = 4096
MAX_DISK_MB = 102400

_DEFAULT_TIMEOUT_S = 30.0
_WINDOWS_VBOX_CANDIDATES = (
    r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
    r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
)


class VirtualBoxError(RuntimeError):
    """Base error for VirtualBox Training Room operations."""


class VirtualBoxUnavailableError(VirtualBoxError):
    """Raised when VBoxManage is not installed or unavailable on this host."""


class VirtualBoxValidationError(VirtualBoxError, ValueError):
    """Raised when user input violates safety, naming, or isolation rules."""


class VirtualBoxNotFoundError(VirtualBoxError):
    """Raised when a requested VM or snapshot does not exist."""


def _find_vboxmanage() -> str | None:
    found = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if found:
        return found
    if os.name == "nt":
        for candidate in _WINDOWS_VBOX_CANDIDATES:
            if Path(candidate).is_file():
                return candidate
    return None


def _run_vbox(
    args: list[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    vbox_bin = _find_vboxmanage()
    if not vbox_bin:
        raise VirtualBoxUnavailableError(
            "VirtualBox (VBoxManage) is not installed on this host. "
            "Install Oracle VirtualBox to use optional isolated training VMs."
        )
    cmd = [vbox_bin, *args]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise VirtualBoxUnavailableError(
            "VirtualBox (VBoxManage) binary could not be executed."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise VirtualBoxError(
            f"VBoxManage command timed out after {int(timeout)}s."
        ) from exc
    return proc


def _require_ok(proc: subprocess.CompletedProcess[str], action: str) -> str:
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        low = err.lower()
        if "could not find a registered machine" in low or "does not have any snapshots" in low:
            raise VirtualBoxNotFoundError(f"{action} failed: {err or 'resource not found'}")
        raise VirtualBoxError(f"{action} failed (exit {proc.returncode}): {err or 'unknown VBoxManage error'}")
    return (proc.stdout or "").strip()


def validate_vm_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not VM_NAME_RE.match(cleaned):
        raise VirtualBoxValidationError(
            "VM name must be 2-63 characters, start with a letter or digit, "
            "and contain only letters, digits, hyphens, or underscores."
        )
    return cleaned


def validate_snapshot_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not SNAPSHOT_NAME_RE.match(cleaned):
        raise VirtualBoxValidationError(
            "Snapshot name must be 1-63 characters, start with a letter or digit, "
            "and contain only letters, digits, dots, hyphens, or underscores."
        )
    return cleaned


def validate_network_mode(mode: str, internal_network: str = DEFAULT_INTERNAL_NETWORK) -> tuple[str, str]:
    cleaned_mode = (mode or DEFAULT_NETWORK_MODE).strip().lower()
    if cleaned_mode in ("bridged", "nat", "natnetwork"):
        raise VirtualBoxValidationError(
            f"Network mode '{cleaned_mode}' is blocked by default to prevent exposing "
            "training VMs to external networks. Use 'intnet', 'none', or 'hostonly'."
        )
    if cleaned_mode not in ALLOWED_NETWORK_MODES:
        raise VirtualBoxValidationError(
            f"Unsupported network mode '{cleaned_mode}'. Allowed: {', '.join(ALLOWED_NETWORK_MODES)}."
        )
    cleaned_net = (internal_network or DEFAULT_INTERNAL_NETWORK).strip()
    if cleaned_mode == "intnet" and not INTNET_NAME_RE.match(cleaned_net):
        raise VirtualBoxValidationError(
            "Internal network name must be 2-48 alphanumeric/hyphen/underscore characters."
        )
    return cleaned_mode, cleaned_net


def validate_iso_path(iso_path: str | None) -> Path | None:
    if not iso_path or not iso_path.strip():
        return None
    resolved = Path(iso_path.strip()).expanduser().resolve()
    if not resolved.is_file():
        raise VirtualBoxValidationError(f"ISO image does not exist: {resolved.name}")
    if resolved.suffix.lower() != ".iso":
        raise VirtualBoxValidationError("Installer media must have a .iso file extension.")
    return resolved


def _get_vm_base_dir() -> Path:
    base = (get_data_dir() / "virtualbox_vms").resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def _parse_vm_list(raw: str) -> list[dict[str, str]]:
    vms: list[dict[str, str]] = []
    for line in raw.splitlines():
        m = LIST_VMS_RE.match(line.strip())
        if m:
            vms.append({"name": m.group(1), "uuid": m.group(2)})
    return vms


def _parse_snapshot_list(raw: str) -> list[dict[str, str]]:
    snapshots: list[dict[str, str]] = []
    for line in raw.splitlines():
        if "Name:" not in line or "UUID:" not in line:
            continue
        m = re.search(r"Name:\s*(.+?)\s*\(UUID:\s*([0-9a-fA-F-]+)\)", line)
        if m:
            snapshots.append({"name": m.group(1).strip(), "uuid": m.group(2).strip()})
    return snapshots


def get_virtualbox_status() -> dict[str, Any]:
    """Report real VBoxManage availability — never confused with guest detection."""
    vbox_bin = _find_vboxmanage()
    base_info: dict[str, Any] = {
        "component": "host_virtualbox_integration",
        "note": (
            "Optional host VM orchestration via VBoxManage. Distinct from read-only guest "
            "virtualization detection reported under /api/v1/system/hardware."
        ),
        "verificationStatus": "unverified_against_live_virtualbox",
        "isolationPolicy": {
            "defaultNetworkMode": DEFAULT_NETWORK_MODE,
            "defaultInternalNetwork": DEFAULT_INTERNAL_NETWORK,
            "allowedNetworkModes": list(ALLOWED_NETWORK_MODES),
            "bridgedAllowed": False,
            "externalPortForwarding": False,
            "destructiveConfirmationRequired": True,
        },
    }
    if not vbox_bin:
        return {
            **base_info,
            "installed": False,
            "status": "not_installed",
            "binaryPath": None,
            "version": None,
            "vmCount": 0,
            "runningVmCount": 0,
            "message": (
                "VirtualBox (VBoxManage) is not installed on this host. "
                "Training room VM controls remain disabled until VBoxManage is available."
            ),
        }

    try:
        version_out = _require_ok(_run_vbox(["--version"], timeout=10.0), "VBoxManage version check")
        all_vms = _parse_vm_list(_require_ok(_run_vbox(["list", "vms"], timeout=10.0), "List VMs"))
        running_vms = _parse_vm_list(
            _require_ok(_run_vbox(["list", "runningvms"], timeout=10.0), "List running VMs")
        )
    except VirtualBoxError as exc:
        return {
            **base_info,
            "installed": True,
            "status": "error",
            "binaryPath": vbox_bin,
            "version": None,
            "vmCount": 0,
            "runningVmCount": 0,
            "message": str(exc),
        }

    return {
        **base_info,
        "installed": True,
        "status": "available",
        "binaryPath": vbox_bin,
        "version": version_out,
        "vmCount": len(all_vms),
        "runningVmCount": len(running_vms),
        "message": (
            f"VBoxManage {version_out} detected ({len(running_vms)}/{len(all_vms)} VM(s) running). "
            "Verify isolation settings before starting training guests."
        ),
    }


def list_vms() -> list[dict[str, Any]]:
    all_raw = _require_ok(_run_vbox(["list", "vms"]), "List VMs")
    run_raw = _require_ok(_run_vbox(["list", "runningvms"]), "List running VMs")
    running_uuids = {item["uuid"] for item in _parse_vm_list(run_raw)}
    result: list[dict[str, Any]] = []
    for item in _parse_vm_list(all_raw):
        result.append(
            {
                "name": item["name"],
                "uuid": item["uuid"],
                "state": "running" if item["uuid"] in running_uuids else "stopped",
            }
        )
    return result


def create_isolated_vm(
    *,
    name: str,
    ostype: str = "Ubuntu_64",
    memory_mb: int = 2048,
    cpus: int = 2,
    disk_mb: int = 20480,
    network_mode: str = DEFAULT_NETWORK_MODE,
    internal_network: str = DEFAULT_INTERNAL_NETWORK,
    iso_path: str | None = None,
) -> dict[str, Any]:
    """Create and register a new network-isolated VirtualBox VM using VBoxManage."""
    vm_name = validate_vm_name(name)
    if ostype not in ALLOWED_OS_TYPES:
        raise VirtualBoxValidationError(
            f"Unsupported guest OS type '{ostype}'. Allowed: {', '.join(ALLOWED_OS_TYPES)}."
        )
    if not (MIN_MEMORY_MB <= int(memory_mb) <= MAX_MEMORY_MB):
        raise VirtualBoxValidationError(f"memory_mb must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB}.")
    if not (MIN_CPUS <= int(cpus) <= MAX_CPUS):
        raise VirtualBoxValidationError(f"cpus must be between {MIN_CPUS} and {MAX_CPUS}.")
    if not (MIN_DISK_MB <= int(disk_mb) <= MAX_DISK_MB):
        raise VirtualBoxValidationError(f"disk_mb must be between {MIN_DISK_MB} and {MAX_DISK_MB}.")
    net_mode, net_name = validate_network_mode(network_mode, internal_network)
    validated_iso = validate_iso_path(iso_path)

    base_dir = _get_vm_base_dir()
    vm_dir = (base_dir / vm_name).resolve()
    if base_dir not in vm_dir.parents:
        raise VirtualBoxValidationError("Resolved VM directory escapes the dedicated Secret Lab VM folder.")
    vdi_path = vm_dir / f"{vm_name}.vdi"

    _require_ok(
        _run_vbox(["createvm", "--name", vm_name, "--ostype", ostype, "--basefolder", str(base_dir), "--register"]),
        "Create VM",
    )

    # Configure isolated networking and safe defaults (no bridged/NAT/audio/clipboard sharing)
    modify_args = [
        "modifyvm",
        vm_name,
        "--memory", str(int(memory_mb)),
        "--cpus", str(int(cpus)),
        "--vram", "16",
        "--clipboard-mode", "disabled",
        "--draganddrop", "disabled",
        "--usb", "off",
        "--audio-enabled", "off",
        "--nic1", net_mode,
    ]
    if net_mode == "intnet":
        modify_args.extend(["--intnet1", net_name])
    _require_ok(_run_vbox(modify_args), "Configure VM isolation")

    _require_ok(
        _run_vbox(["createhd", "--filename", str(vdi_path), "--size", str(int(disk_mb)), "--format", "VDI"], timeout=60.0),
        "Create virtual disk",
    )
    _require_ok(
        _run_vbox(["storagectl", vm_name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci"]),
        "Add SATA controller",
    )
    _require_ok(
        _run_vbox(["storageattach", vm_name, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "hdd", "--medium", str(vdi_path)]),
        "Attach virtual disk",
    )
    if validated_iso is not None:
        _require_ok(
            _run_vbox(["storageattach", vm_name, "--storagectl", "SATA", "--port", "1", "--device", "0", "--type", "dvddrive", "--medium", str(validated_iso)]),
            "Attach installer ISO",
        )

    return {
        "created": True,
        "name": vm_name,
        "ostype": ostype,
        "memoryMb": int(memory_mb),
        "cpus": int(cpus),
        "diskMb": int(disk_mb),
        "networkMode": net_mode,
        "internalNetwork": net_name if net_mode == "intnet" else None,
        "isoAttached": validated_iso.name if validated_iso else None,
        "clipboardMode": "disabled",
        "dragAndDrop": "disabled",
        "verificationStatus": "unverified_against_live_virtualbox",
    }


def start_vm(name: str, *, headless: bool = True) -> dict[str, Any]:
    vm_name = validate_vm_name(name)
    start_type = "headless" if headless else "gui"
    _require_ok(_run_vbox(["startvm", vm_name, "--type", start_type], timeout=45.0), f"Start VM '{vm_name}'")
    return {"name": vm_name, "state": "running", "mode": start_type}


def stop_vm(name: str, *, force: bool = False, confirmed: bool = False) -> dict[str, Any]:
    vm_name = validate_vm_name(name)
    if force and not confirmed:
        raise VirtualBoxValidationError(
            "Forced poweroff is destructive and may corrupt guest filesystems. "
            "Set confirmed=true to proceed, or use graceful ACPI shutdown."
        )
    action = "poweroff" if force else "acpipowerbutton"
    _require_ok(_run_vbox(["controlvm", vm_name, action], timeout=30.0), f"Stop VM '{vm_name}'")
    return {
        "name": vm_name,
        "action": action,
        "state": "stopped" if force else "shutdown_requested",
    }


def list_snapshots(name: str) -> list[dict[str, str]]:
    vm_name = validate_vm_name(name)
    proc = _run_vbox(["snapshot", vm_name, "list", "--machinereadable"])
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").lower()
        if "does not have any snapshots" in err:
            return []
        _require_ok(proc, f"List snapshots for '{vm_name}'")
    return _parse_snapshot_list(proc.stdout or "")


def create_snapshot(name: str, snapshot_name: str, description: str = "") -> dict[str, Any]:
    vm_name = validate_vm_name(name)
    snap_name = validate_snapshot_name(snapshot_name)
    args = ["snapshot", vm_name, "take", snap_name]
    clean_desc = (description or "").strip()[:300]
    if clean_desc:
        args.extend(["--description", clean_desc])
    _require_ok(_run_vbox(args, timeout=60.0), f"Create snapshot '{snap_name}'")
    return {"vmName": vm_name, "snapshotName": snap_name, "description": clean_desc, "created": True}


def restore_snapshot(name: str, snapshot_name: str, *, confirmed: bool = False) -> dict[str, Any]:
    vm_name = validate_vm_name(name)
    snap_name = validate_snapshot_name(snapshot_name)
    if not confirmed:
        raise VirtualBoxValidationError(
            "Restoring a snapshot discards current guest state. Set confirmed=true to proceed."
        )
    _require_ok(
        _run_vbox(["snapshot", vm_name, "restore", snap_name], timeout=60.0),
        f"Restore snapshot '{snap_name}'",
    )
    return {"vmName": vm_name, "snapshotName": snap_name, "restored": True}


def delete_snapshot(name: str, snapshot_name: str, *, confirmed: bool = False) -> dict[str, Any]:
    vm_name = validate_vm_name(name)
    snap_name = validate_snapshot_name(snapshot_name)
    if not confirmed:
        raise VirtualBoxValidationError(
            "Deleting a snapshot is permanent. Set confirmed=true to proceed."
        )
    _require_ok(
        _run_vbox(["snapshot", vm_name, "delete", snap_name], timeout=60.0),
        f"Delete snapshot '{snap_name}'",
    )
    return {"vmName": vm_name, "snapshotName": snap_name, "deleted": True}


def delete_vm(
    name: str,
    *,
    confirmed: bool = False,
    confirm_name: str = "",
) -> dict[str, Any]:
    """Unregister and delete a stopped VM and its disks only with explicit confirmation."""
    vm_name = validate_vm_name(name)
    if not confirmed or (confirm_name or "").strip() != vm_name:
        raise VirtualBoxValidationError(
            "VM deletion permanently removes the VM and its virtual disks. "
            "Provide confirmed=true and confirm_name equal to the exact VM name."
        )
    # Refuse to delete a running VM silently
    running_raw = _require_ok(_run_vbox(["list", "runningvms"]), "Check running VMs")
    if any(vm["name"] == vm_name for vm in _parse_vm_list(running_raw)):
        raise VirtualBoxValidationError(
            f"VM '{vm_name}' is currently running. Stop it before deleting."
        )
    _require_ok(
        _run_vbox(["unregistervm", vm_name, "--delete"], timeout=60.0),
        f"Delete VM '{vm_name}'",
    )
    return {"name": vm_name, "deleted": True}
