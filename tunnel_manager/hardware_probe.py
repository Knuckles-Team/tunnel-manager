"""Parse the output of the fixed read-only hardware commands into the system probe.

Every parser is strict. Output that is not in a known shape raises
``HardwareOutputUnrecognized`` naming the command and the reason; no parser guesses a value.
A value a host legitimately does not report (no serial, no link speed, no installed module)
becomes ``None`` or is skipped, and that is the only leniency.
"""

from __future__ import annotations

import json
import re
from typing import Any

SCHEMA = "inventory-probe-system/v1"

# The only commands the hardware probe ever runs. None takes caller input; the per-interface
# commands are built from interface names that passed ``INTERFACE_NAME`` on the host's own output.
DMI_FILES = ("product_uuid", "product_serial", "sys_vendor", "product_name")
CMD_LSCPU = "lscpu -J"
CMD_LSBLK = "lsblk -J -b -o NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE"
CMD_LIST_NET = "ls /sys/class/net"
CMD_BONDS = "cat /sys/class/net/bonding_masters"
CMD_LSPCI = "lspci -mm -nn"
CMD_MEMINFO = "cat /proc/meminfo"
CMD_DMIDECODE = "dmidecode -t memory"
CMD_NVIDIA = (
    "nvidia-smi --query-gpu=name,memory.total,serial,pci.bus_id "
    "--format=csv,noheader,nounits"
)
CMD_OS_RELEASE = "cat /etc/os-release"
CMD_KERNEL = "uname -r"
CMD_ARCH = "uname -m"

INTERFACE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")
# Virtual interfaces carry no hardware; they are not network interfaces of the machine.
_VIRTUAL_PREFIXES = (
    "lo",
    "veth",
    "lxc",
    "docker",
    "cilium",
    "br-",
    "virbr",
    "vxlan",
    "tun",
    "tap",
    "flannel",
    "cali",
    "cni",
    "kube",
)
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_OPERSTATE = {
    "up": "up",
    "down": "down",
    "unknown": "unknown",
    "dormant": "unknown",
    "testing": "unknown",
    "notpresent": "unknown",
    "lowerlayerdown": "down",
}
_PLACEHOLDERS = {
    "",
    "not specified",
    "not provided",
    "to be filled by o.e.m.",
    "default string",
    "none",
    "no dimm",
    "unknown",
}


class HardwareOutputUnrecognized(ValueError):
    """A command answered in a shape the parser does not know; the probe refuses, never guesses."""

    code = "HARDWARE_OUTPUT_UNRECOGNIZED"

    def __init__(self, command: str, reason: str) -> None:
        super().__init__(f"{self.code}: {command}: {reason}")
        self.command = command
        self.reason = reason


def _text(value: str) -> str | None:
    cleaned = value.strip()
    return None if cleaned.lower() in _PLACEHOLDERS else cleaned


def _int(command: str, label: str, value: str) -> int:
    if not re.fullmatch(r"\d+", value.strip()):
        raise HardwareOutputUnrecognized(command, f"{label} is not a whole number")
    return int(value)


def parse_dmi(values: dict[str, str | None]) -> dict[str, str | None]:
    """The system block from the four DMI reads; an unreadable file is ``None``."""
    return {
        "uuid": _text(values.get("product_uuid") or "") or None,
        "serial": _text(values.get("product_serial") or ""),
        "manufacturer": _text(values.get("sys_vendor") or ""),
        "model": _text(values.get("product_name") or ""),
    }


def parse_os(os_release: str, kernel: str, arch: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in os_release.splitlines():
        match = re.fullmatch(r'([A-Z_]+)=(?:"(.*)"|(.*))', line.strip())
        if match:
            fields[match.group(1)] = match.group(2) or match.group(3) or ""
    name = fields.get("NAME")
    if not name:
        raise HardwareOutputUnrecognized(CMD_OS_RELEASE, "no NAME entry")
    if not kernel.strip() or not arch.strip():
        raise HardwareOutputUnrecognized(CMD_KERNEL, "empty kernel or architecture")
    return {
        "name": name,
        "version": fields.get("VERSION_ID", ""),
        "kernel": kernel.strip(),
        "architecture": arch.strip(),
    }


def parse_processors(text: str) -> list[dict[str, Any]]:
    try:
        document = json.loads(text)
        entries = document["lscpu"]
        table = {entry["field"].rstrip(":").strip(): entry["data"] for entry in entries}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HardwareOutputUnrecognized(CMD_LSCPU, "not an lscpu JSON document") from exc
    try:
        model = str(table["Model name"]).strip()
        sockets = _int(CMD_LSCPU, "Socket(s)", str(table["Socket(s)"]))
        cores = _int(CMD_LSCPU, "Core(s) per socket", str(table["Core(s) per socket"]))
        threads = _int(CMD_LSCPU, "Thread(s) per core", str(table["Thread(s) per core"]))
    except KeyError as exc:
        raise HardwareOutputUnrecognized(CMD_LSCPU, f"missing field {exc.args[0]}") from exc
    if not model or sockets < 1 or cores < 1 or threads < 1:
        raise HardwareOutputUnrecognized(CMD_LSCPU, "empty or zero processor topology")
    return [
        {"socket": index, "model": model, "cores": cores, "threads": cores * threads}
        for index in range(sockets)
    ]


def parse_memory_total(text: str) -> int:
    match = re.search(r"^MemTotal:\s+(\d+) kB$", text, re.M)
    if not match:
        raise HardwareOutputUnrecognized(CMD_MEMINFO, "no MemTotal in kB")
    return int(match.group(1)) * 1024


_SIZE = re.compile(r"^(\d+) (kB|MB|GB|TB)$")
_UNITS = {"kB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}


def parse_memory_modules(text: str) -> list[dict[str, Any]]:
    """Installed modules of ``dmidecode -t memory``; an empty slot is not a module."""
    modules: list[dict[str, Any]] = []
    for block in re.split(r"\n\s*\n", text):
        if not re.search(r"^Memory Device$", block, re.M):
            continue
        fields = dict(
            (key.strip(), value.strip())
            for key, _, value in (
                line.partition(":") for line in block.splitlines() if ":" in line
            )
        )
        size = fields.get("Size")
        locator = fields.get("Locator")
        if size is None or locator is None:
            raise HardwareOutputUnrecognized(CMD_DMIDECODE, "memory device without Size or Locator")
        if size == "No Module Installed":
            continue
        match = _SIZE.match(size)
        if not match:
            raise HardwareOutputUnrecognized(CMD_DMIDECODE, f"unknown Size form {size!r}")
        size_bytes = int(match.group(1)) * _UNITS[match.group(2)]
        if size_bytes == 0:
            continue
        modules.append(
            {
                "slot": locator,
                "size_bytes": size_bytes,
                "serial": _text(fields.get("Serial Number", "")),
                "model": _text(fields.get("Part Number", "")),
            }
        )
    return modules


def parse_storage(text: str) -> list[dict[str, Any]]:
    try:
        devices = json.loads(text)["blockdevices"]
        if not isinstance(devices, list):
            raise TypeError
    except (ValueError, KeyError, TypeError) as exc:
        raise HardwareOutputUnrecognized(CMD_LSBLK, "not an lsblk JSON document") from exc
    storage: list[dict[str, Any]] = []
    for device in devices:
        try:
            kind, name, size = device["type"], device["name"], device["size"]
            rota, tran = device["rota"], device["tran"]
        except (KeyError, TypeError) as exc:
            raise HardwareOutputUnrecognized(CMD_LSBLK, "device without the queried columns") from exc
        if kind != "disk":
            continue
        if not isinstance(size, int) or not isinstance(rota, bool | int):
            raise HardwareOutputUnrecognized(CMD_LSBLK, f"disk {name} has a malformed size or rota")
        if str(name).startswith("nvme") or tran == "nvme":
            medium = "nvme"
        elif rota:
            medium = "hdd"
        else:
            medium = "ssd"
        storage.append(
            {
                "name": name,
                "model": _text(device["model"] or ""),
                "serial": _text(device["serial"] or ""),
                "size_bytes": size,
                "medium": medium,
            }
        )
    return storage


def physical_interfaces(listing: str) -> list[str]:
    names = listing.split()
    for name in names:
        if not INTERFACE_NAME.match(name):
            raise HardwareOutputUnrecognized(CMD_LIST_NET, f"interface name {name!r} is not plain")
    return sorted(n for n in names if not n.startswith(_VIRTUAL_PREFIXES))


def parse_interface(name: str, address: str | None, speed: str | None, state: str) -> dict[str, Any]:
    mac = None
    if address is not None:
        mac = address.strip().lower()
        if not _MAC.match(mac):
            raise HardwareOutputUnrecognized(f"cat /sys/class/net/{name}/address", "not a MAC address")
    megabits: int | None = None
    if speed is not None and speed.strip():
        if not re.fullmatch(r"-?\d+", speed.strip()):
            raise HardwareOutputUnrecognized(f"cat /sys/class/net/{name}/speed", "not an integer")
        megabits = int(speed) if int(speed) > 0 else None
    link = _OPERSTATE.get(state.strip())
    if link is None:
        raise HardwareOutputUnrecognized(
            f"cat /sys/class/net/{name}/operstate", f"unknown state {state.strip()!r}"
        )
    return {"name": name, "mac": mac, "speed_megabits": megabits, "link": link}


def parse_bond(name: str, text: str) -> dict[str, Any]:
    command = f"cat /proc/net/bonding/{name}"
    if "Ethernet Channel Bonding Driver" not in text:
        raise HardwareOutputUnrecognized(command, "not a bonding status file")
    mode = re.search(r"^Bonding Mode: (.+)$", text, re.M)
    if not mode:
        raise HardwareOutputUnrecognized(command, "no Bonding Mode line")
    members = re.findall(r"^Slave Interface: (\S+)$", text, re.M)
    return {"name": name, "mode": mode.group(1).strip(), "members": members}


_LSPCI = re.compile(r'^(\S+) "([^"]*)" "([^"]*)" "([^"]*)"')
_CLASS_CODE = re.compile(r"\[([0-9a-f]{4})\]$")
_VENDOR_CODE = re.compile(r"\[([0-9a-f]{4})\]$")
_ACCEL_ALWAYS = {"0302", "1200"}
_GPU_CLASSES = {"0300", "0380"}
_GPU_VENDORS = {"10de", "1002"}


def _pci_address(value: str) -> str:
    return value if value.count(":") == 2 else f"0000:{value}"


def parse_pci_accelerators(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _LSPCI.match(line)
        if not match:
            raise HardwareOutputUnrecognized(CMD_LSPCI, "a line is not in lspci -mm form")
        address, klass, vendor, device = match.groups()
        class_code, vendor_code = _CLASS_CODE.search(klass), _VENDOR_CODE.search(vendor)
        if not class_code or not vendor_code:
            raise HardwareOutputUnrecognized(CMD_LSPCI, "a line has no class or vendor code")
        code = class_code.group(1)
        if code in _ACCEL_ALWAYS or (code in _GPU_CLASSES and vendor_code.group(1) in _GPU_VENDORS):
            kind = "gpu" if code in _GPU_CLASSES or code == "0302" else "other"
            model = re.sub(r"\s*\[[0-9a-f]{4}\]$", "", device)
            found.append(
                {
                    "kind": kind,
                    "model": model,
                    "memory_bytes": None,
                    "serial": None,
                    "pci_address": _pci_address(address.lower()),
                }
            )
    return found


def merge_nvidia(gpus: list[dict[str, Any]], text: str) -> list[dict[str, Any]]:
    """Fold ``nvidia-smi`` rows (name, MiB, serial, bus id) into the PCI-discovered devices."""
    by_address = {gpu["pci_address"]: gpu for gpu in gpus}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) != 4 or not re.fullmatch(r"\d+", parts[1]):
            raise HardwareOutputUnrecognized(CMD_NVIDIA, "a row is not name, MiB, serial, bus id")
        bus = re.fullmatch(r"([0-9a-fA-F]{4,8}):([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])", parts[3])
        if not bus:
            raise HardwareOutputUnrecognized(CMD_NVIDIA, "a bus id is not a PCI address")
        address = f"{bus.group(1)[-4:]}:{bus.group(2)}".lower()
        entry = by_address.setdefault(
            address,
            {"kind": "gpu", "model": parts[0], "memory_bytes": None, "serial": None, "pci_address": address},
        )
        entry.update(
            model=parts[0],
            memory_bytes=int(parts[1]) * 1024 * 1024,
            serial=_text(parts[2]),
        )
    return sorted(by_address.values(), key=lambda gpu: gpu["pci_address"])
