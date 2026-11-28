"""CONN-TUNNEL-MANAGER-INVENTORY-R008.2: the hardware facts tool returns the system probe.

The commands replay output recorded from a real Linux host (``tests/fixtures/hardware_commands.json``;
identifiers replaced by documentation values). The tool runs only the fixed read-only commands and
refuses any output in an unknown shape.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Literal
from unittest.mock import patch

import pytest
from fastmcp import Client
from pydantic import BaseModel, ConfigDict
from scion_sdk.connector import build_server

from tunnel_manager import hardware_probe as hw
from tunnel_manager.models import CommandResult
from tunnel_manager.system_intelligence import SystemIntelligence

RECORDED: dict[str, dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "hardware_commands.json").read_text()
)
SECRET = "env:HARDWARE_PROBE_SECRET"

ALLOWED = (
    r"cat /sys/class/dmi/id/(product_uuid|product_serial|sys_vendor|product_name)",
    r"lscpu -J",
    r"lsblk -J -b -o NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE",
    r"ls /sys/class/net",
    r"cat /sys/class/net/bonding_masters",
    r"cat /sys/class/net/[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}/(address|speed|operstate)",
    r"cat /proc/net/bonding/[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}",
    r"lspci -mm -nn",
    r"cat /proc/meminfo",
    r"dmidecode -t memory",
    r"nvidia-smi --query-gpu=name,memory.total,serial,pci.bus_id --format=csv,noheader,nounits",
    r"cat /etc/os-release",
    r"uname -(r|m)",
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Probe(_Strict):
    class System(_Strict):
        uuid: str | None
        serial: str | None
        manufacturer: str | None
        model: str | None

    class Os(_Strict):
        name: str
        version: str
        kernel: str
        architecture: str

    class Processor(_Strict):
        socket: int
        model: str
        cores: int
        threads: int

    class Module(_Strict):
        slot: str
        size_bytes: int
        serial: str | None
        model: str | None

    class Storage(_Strict):
        name: str
        model: str | None
        serial: str | None
        size_bytes: int
        medium: Literal["hdd", "ssd", "nvme", "other"]

    class Nic(_Strict):
        name: str
        mac: str | None
        speed_megabits: int | None
        link: Literal["up", "down", "unknown"]

    class Bond(_Strict):
        name: str
        mode: str
        members: list[str]

    class Accelerator(_Strict):
        kind: Literal["gpu", "fpga", "tpu", "dpu", "other"]
        model: str
        memory_bytes: int | None
        serial: str | None
        pci_address: str | None

    schema_: Literal["inventory-probe-system/v1"]
    reachable: Literal[True]
    system: System
    os: Os
    processors: list[Processor]
    memory_modules: list[Module]
    memory_total_bytes: int
    storage_devices: list[Storage]
    network_interfaces: list[Nic]
    network_bonds: list[Bond]
    accelerators: list[Accelerator]


def _validate(payload: dict[str, Any]) -> _Probe:
    body = dict(payload)
    body["schema_"] = body.pop("schema")
    return _Probe.model_validate(body)


class ReplayTunnel:
    """A tunnel that replays recorded command output and records every command it is given."""

    def __init__(self, recorded: dict[str, dict[str, Any]] | None = None) -> None:
        self.recorded = recorded if recorded is not None else RECORDED
        self.commands: list[str] = []
        self.connected = False

    def connect(self) -> None:
        self.connected = True

    def run_command(self, command: str, **_: Any) -> CommandResult:
        self.commands.append(command)
        answer = self.recorded.get(command)
        if answer is None:
            return CommandResult(success=False, stderr="not found", command=command)
        return CommandResult(
            success=answer["exit"] == 0, stdout=answer["stdout"], command=command
        )


def _probe(recorded: dict[str, dict[str, Any]] | None = None) -> tuple[dict, ReplayTunnel]:
    tunnel = ReplayTunnel(recorded)
    return SystemIntelligence(tunnel).get_hardware_inventory(), tunnel  # type: ignore[arg-type]


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_hardware_payload_matches_the_probe_schema() -> None:
    payload, _ = _probe()
    probe = _validate(payload)
    assert probe.system.manufacturer == "Dell Inc."
    assert probe.system.uuid == "123E4567-E89B-12D3-A456-426614174000"
    assert probe.os.name == "Ubuntu" and probe.os.version == "26.04"
    assert probe.processors and all(p.cores > 0 and p.threads >= p.cores for p in probe.processors)
    assert probe.memory_total_bytes > 0
    assert {s.name for s in probe.storage_devices} == {"sda", "sdb", "sdc"}
    assert all(s.medium == "hdd" for s in probe.storage_devices)
    assert [b.name for b in probe.network_bonds] == ["bond0"]
    assert probe.network_bonds[0].members == ["eno1", "eno2", "eno3", "eno4"]
    names = {n.name for n in probe.network_interfaces}
    assert names == {"eno1", "eno2"} and all(n.link == "up" for n in probe.network_interfaces)
    assert {n.mac for n in probe.network_interfaces} <= {f"aa:bb:cc:00:00:{i:02x}" for i in range(1, 30)}
    assert probe.accelerators == []  # an onboard video adapter is not an accelerator


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_unreachable_host_returns_reachable_false() -> None:
    class Down(ReplayTunnel):
        def connect(self) -> None:
            raise OSError("no route to host")

    result = SystemIntelligence(Down()).get_hardware_inventory()  # type: ignore[arg-type]
    assert result == {"schema": "inventory-probe-system/v1", "reachable": False}


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_only_fixed_read_only_commands_run() -> None:
    _, tunnel = _probe()
    assert tunnel.commands
    for command in tunnel.commands:
        assert any(re.fullmatch(pattern, command) for pattern in ALLOWED), command
        assert not re.search(r"[;&|`$<>]", command), command


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_a_hostile_interface_name_is_refused_before_any_command_uses_it() -> None:
    recorded = copy.deepcopy(RECORDED)
    recorded["ls /sys/class/net"]["stdout"] = "eno1\nx;reboot\n"
    with pytest.raises(hw.HardwareOutputUnrecognized):
        _probe(recorded)


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_unknown_output_shapes_are_refused_with_the_typed_error() -> None:
    cases = {
        hw.CMD_LSCPU: "Architecture: x86_64\n",
        hw.CMD_LSBLK: '{"devices": []}',
        hw.CMD_MEMINFO: "MemTotal: lots\n",
        hw.CMD_OS_RELEASE: "<html>login</html>",
        hw.CMD_LSPCI: "this is not lspci output\n",
        "cat /sys/class/net/eno1/operstate": "sideways\n",
        "cat /sys/class/net/eno1/address": "not-a-mac\n",
        "cat /proc/net/bonding/bond0": "no such bond\n",
    }
    for command, output in cases.items():
        recorded = copy.deepcopy(RECORDED)
        recorded[command] = {"stdout": output, "exit": 0}
        with pytest.raises(hw.HardwareOutputUnrecognized) as refused:
            _probe(recorded)
        assert refused.value.command == command
        assert refused.value.code == "HARDWARE_OUTPUT_UNRECOGNIZED"


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_a_required_command_that_fails_is_refused_not_defaulted() -> None:
    recorded = copy.deepcopy(RECORDED)
    recorded[hw.CMD_LSCPU] = {"stdout": "", "exit": 127}
    with pytest.raises(hw.HardwareOutputUnrecognized):
        _probe(recorded)


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_populated_memory_and_nvidia_rows_parse_and_unknown_sizes_refuse() -> None:
    block = (
        "Handle 0x1100, DMI type 17, 28 bytes\nMemory Device\n\tSize: 16 GB\n"
        "\tLocator: DIMM_A1 \n\tSerial Number: SN0099\n\tPart Number: PART-1  \n"
    )
    assert hw.parse_memory_modules(block) == [
        {"slot": "DIMM_A1", "size_bytes": 16 * 1024**3, "serial": "SN0099", "model": "PART-1"}
    ]
    with pytest.raises(hw.HardwareOutputUnrecognized):
        hw.parse_memory_modules(block.replace("16 GB", "sixteen"))
    gpus = hw.merge_nvidia([], "Example GPU, 24576, SN-GPU-1, 00000000:01:00.0\n")
    assert gpus == [
        {
            "kind": "gpu",
            "model": "Example GPU",
            "memory_bytes": 24576 * 1024 * 1024,
            "serial": "SN-GPU-1",
            "pci_address": "0000:01:00.0",
        }
    ]
    with pytest.raises(hw.HardwareOutputUnrecognized):
        hw.merge_nvidia([], "garbled row\n")


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.2")
def test_no_credential_appears_in_the_payload() -> None:
    payload, tunnel = _probe()
    text = json.dumps(payload) + "".join(tunnel.commands)
    assert SECRET not in text and "password" not in text.lower()


async def _call(arguments: dict[str, Any], tunnel: ReplayTunnel | None = None) -> dict[str, Any]:
    tunnel = tunnel or ReplayTunnel()
    _args, mcp = build_server("tunnel_manager", command_args=["--transport", "stdio"])
    with (
        patch("tunnel_manager.mcp_server.resolve_target", return_value=object()),
        patch("tunnel_manager.mcp_server.open_tunnel", return_value=tunnel),
        patch("tunnel_manager.mcp_server.resolve_secret_ref", return_value="secret-value"),
    ):
        async with Client(mcp) as client:
            result = await client.call_tool("tm_system_get_hardware", arguments)
    return result.structured_content


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.3")
async def test_served_tool_set_lists_the_hardware_tool() -> None:
    _args, mcp = build_server("tunnel_manager", command_args=["--transport", "stdio"])
    async with Client(mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    assert "tm_system_get_hardware" in tools
    assert tools["tm_system_get_hardware"].annotations.read_only_hint is True
    assert set(tools["tm_system_get_hardware"].input_schema["properties"]) == {
        "remote_host",
        "credential_ref",
        "username",
    }


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.4")
@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008")
async def test_served_hardware_tool_returns_the_probe_schema() -> None:
    answer = await _call({"remote_host": "lab.example.com", "credential_ref": SECRET})
    assert answer["status_code"] == 200
    probe = _validate(answer["data"] if "data" in answer else answer["details"])
    assert probe.system.model == "PowerEdge R710"
    assert "secret-value" not in json.dumps(answer) and SECRET not in json.dumps(answer)


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.4")
async def test_served_tool_names_the_refusal_for_unrecognized_output() -> None:
    recorded = copy.deepcopy(RECORDED)
    recorded[hw.CMD_LSCPU] = {"stdout": "garbage", "exit": 0}
    answer = await _call({"remote_host": "lab.example.com"}, ReplayTunnel(recorded))
    assert answer["status_code"] == 502
    assert "HARDWARE_OUTPUT_UNRECOGNIZED" in json.dumps(answer)
