"""First-contact host-key pinning proofs (row R006).

``tm_hosts_pin_host_key`` connects, reads the presented key, and appends it to the
entry's known-hosts file only when its SHA-256 fingerprint matches the
operator-supplied one exactly. Every refusal must leave the file's bytes
unchanged; ``RejectPolicy`` stays the rule for real connections (proven in
``test_host_key_security.py``, untouched here).
"""

from __future__ import annotations

import base64
import hashlib
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tunnel_manager.mcp_server import _pin_host_key
from tunnel_manager.models import HostConfig
from tunnel_manager.tunnel_manager import Tunnel, host_key_fingerprint

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R006")

ALIAS = "web-a"
HOST = "host.invalid"


def _generated_key(tmp_path: Path, name: str = "id_test") -> paramiko.Ed25519Key:
    """A real ed25519 identity, loaded the way the connector loads one."""
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    path = tmp_path / name
    path.write_bytes(pem)
    path.chmod(0o600)
    return paramiko.Ed25519Key.from_private_key_file(str(path))


def _operator_fingerprint(key: paramiko.PKey) -> str:
    """The fingerprint an operator reads off ``ssh-keygen -lf``."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _known_hosts(tmp_path: Path) -> Path:
    return tmp_path / "known_hosts"


def _entry(
    tmp_path: Path,
    key: paramiko.PKey | None,
    fingerprint: str | None,
    known_hosts: Path | None = None,
) -> HostConfig:
    return HostConfig(
        hostname=HOST,
        user="ops",
        known_hosts_file=str(
            known_hosts if known_hosts is not None else _known_hosts(tmp_path)
        ),
        host_key_fingerprint=fingerprint,
    )


def _manager(config: HostConfig | None):
    return SimpleNamespace(get_host=lambda alias: config)


def _pin(config: HostConfig | None, presented: paramiko.PKey | None) -> dict:
    """Run the tool body against the fake alias store and a captured key."""
    with (
        patch("tunnel_manager.mcp_server.host_manager", _manager(config)),
        patch.object(
            Tunnel,
            "capture_host_key",
            lambda self, timeout=10: presented,
        ),
    ):
        return _pin_host_key(ALIAS)


def test_pin_writes_only_on_a_matching_fingerprint(tmp_path):
    """The known-hosts file changes only on a match; refusals keep bytes."""
    presented = _generated_key(tmp_path, "presented")
    other = _generated_key(tmp_path, "other")
    fingerprint = _operator_fingerprint(presented)
    known_hosts = _known_hosts(tmp_path)

    # A missing fingerprint refuses without writing.
    missing = _pin(_entry(tmp_path, presented, None), presented)
    assert missing["status_code"] == 409
    assert not known_hosts.exists()

    # A mismatch refuses without writing.
    mismatch = _pin(
        _entry(tmp_path, presented, _operator_fingerprint(other)), presented
    )
    assert mismatch["status_code"] == 409
    assert not known_hosts.exists()

    # A host that already holds a different key refuses without writing.
    known_hosts.write_text(
        f"{HOST} ssh-ed25519 {base64.b64encode(other.asbytes()).decode()}\n"
    )
    known_hosts.chmod(0o600)
    before = known_hosts.read_bytes()
    conflict = _pin(_entry(tmp_path, presented, fingerprint), presented)
    assert conflict["status_code"] == 409
    assert known_hosts.read_bytes() == before

    # An exact match on a clean file writes the presented key — and only then.
    clean = tmp_path / "known_hosts_clean"
    pinned = _pin(
        _entry(tmp_path, presented, fingerprint, known_hosts=clean), presented
    )
    assert pinned["status_code"] == 200
    assert pinned["details"]["written"] is True
    written = clean.read_bytes()
    assert base64.b64encode(presented.asbytes()) in written
    assert stat.S_IMODE(clean.stat().st_mode) == 0o600

    # The same pin again is a success without a second write.
    again = _pin(_entry(tmp_path, presented, fingerprint, known_hosts=clean), presented)
    assert again["status_code"] == 200
    assert again["details"]["written"] is False
    assert clean.read_bytes() == written

    # An unknown alias and a fingerprint-less entry both refuse, no write.
    unknown = _pin(None, presented)
    assert unknown["status_code"] == 400
    no_file = _pin(
        HostConfig(hostname=HOST, user="ops", host_key_fingerprint=fingerprint),
        presented,
    )
    assert no_file["status_code"] == 400


def test_capture_reads_the_presented_key_without_persisting(tmp_path):
    """The capture key exchange reads the key and writes nothing (R006)."""
    presented = _generated_key(tmp_path, "capture")
    known_hosts = _known_hosts(tmp_path)
    known_hosts.write_text("")
    known_hosts.chmod(0o600)
    before = known_hosts.read_bytes()

    captured: dict = {}

    class _FakeTransport:
        def __init__(self, sock=None):
            captured["sock"] = sock

        def start_client(self, timeout=None):
            return None

        def get_remote_server_key(self):
            return presented

        def close(self):
            captured["closed"] = True

    tunnel = Tunnel(
        remote_host=HOST,
        username="ops",
        known_hosts_file=str(known_hosts),
    )
    with (
        patch("tunnel_manager.tunnel_manager.paramiko.Transport", _FakeTransport),
        patch(
            "tunnel_manager.tunnel_manager.socket.create_connection",
            return_value=object(),
        ),
    ):
        key = tunnel.capture_host_key()

    assert key.asbytes() == presented.asbytes()
    assert captured["closed"] is True
    assert known_hosts.read_bytes() == before
    assert host_key_fingerprint(key) == _operator_fingerprint(presented)


def test_the_served_tool_is_marked_destructive():
    """The served surface carries the pin tool with its hints (R006)."""
    import asyncio

    from scion_sdk.connector import build_server

    mcp = build_server("tunnel_manager", command_args=[])[1]
    tools = {tool.name: tool for tool in asyncio.run(mcp.list_tools())}
    tool = tools["tm_hosts_pin_host_key"]
    annotations = tool.annotations
    assert annotations.destructive_hint is True
    assert annotations.read_only_hint is False
