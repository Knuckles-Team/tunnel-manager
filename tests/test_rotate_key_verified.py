"""Verified key rotation proofs (row R007).

``rotate_ssh_key`` keeps the old key until the new key has logged in through
the host's own route: a failed verify restores the original authorized_keys
and reports the host unrotated, a passing verify removes the old key, and
the inventory entry's identity is updated afterwards through the atomic
rules of R004 — a bulk rotation reports one outcome per host and does not
stop at the first failure.
"""

from __future__ import annotations

import base64
import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tunnel_manager.models import CommandResult
from tunnel_manager.tunnel_manager import Tunnel

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R007")

PROXY = "ssh -W %h:%p jump.invalid"


def _write_key_pair(tmp_path: Path, name: str) -> tuple[Path, str]:
    """A real ed25519 pair on disk; returns (private path, public line)."""
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    priv_path = tmp_path / name
    priv_path.write_bytes(pem)
    priv_path.chmod(0o600)
    key = paramiko.Ed25519Key.from_private_key_file(str(priv_path))
    pub_line = f"{key.get_name()} {base64.b64encode(key.asbytes()).decode()}"
    pub_path = tmp_path / (name + ".pub")
    pub_path.write_text(pub_line + "\n")
    return priv_path, pub_line


def _capture_tm_inventory():
    """Register the inventory tools against a fake FastMCP (characterize pattern)."""
    from tunnel_manager.mcp_server import register_inventory_tools

    mcp = MagicMock()
    captured = {}

    def tool(*_args, **kwargs):
        def decorator(fn):
            captured[kwargs["name"]] = fn
            return fn

        return decorator

    mcp.tool.side_effect = tool
    register_inventory_tools(mcp)

    async def call(action, **kwargs):
        served = captured[f"tm_inventory_{action}"]
        accepted = inspect.signature(served).parameters
        return await served(**{k: v for k, v in kwargs.items() if k in accepted})

    return call


async def test_old_key_is_kept_until_the_new_key_logs_in_and_inventory_is_updated(
    tmp_path,
):
    """Failed verify, passing verify with a jump host, inventory update, bulk."""
    old_priv, old_pub = _write_key_pair(tmp_path, "old")
    new_priv, new_pub = _write_key_pair(tmp_path, "new")
    third_party = "ssh-ed25519 " + base64.b64encode(b"third-party-key").decode()

    # --- the tunnel-level flow: keep old until verify, restore on failure ---
    connections: list = []
    pushed: list[str] = []
    remote_lines = [old_pub, third_party]
    verify_passes = {"value": False}

    def fake_connect(self):
        connections.append((self.identity_file, self.proxy_command))

    def fake_run_command(self, command, timeout=None):
        if "cat ~/.ssh/authorized_keys" in command:
            return CommandResult(success=True, stdout="\n".join(remote_lines) + "\n")
        if command == "true":
            return CommandResult(success=verify_passes["value"])
        return CommandResult(success=True)

    def fake_send_file(self, local_path, remote_path):
        pushed.append(Path(local_path).read_text())

    with (
        patch.object(Tunnel, "connect", fake_connect),
        patch.object(Tunnel, "run_command", fake_run_command),
        patch.object(Tunnel, "send_file", fake_send_file),
        patch.object(Tunnel, "close", lambda self: None),
    ):
        # A failed verify: the old key was installed alongside the new one,
        # the original file is restored, and the host is reported unrotated.
        with pytest.raises(ConnectionError, match="unrotated"):
            Tunnel(
                remote_host="host.invalid",
                username="ops",
                identity_file=str(old_priv),
                proxy_command=PROXY,
            ).rotate_ssh_key(str(new_priv), key_type="ed25519")
        assert old_pub in pushed[0] and new_pub in pushed[0]
        restored = [line for line in pushed[-1].splitlines() if line.strip()]
        assert restored == remote_lines
        assert connections[-1] == (str(new_priv), PROXY)

        # A passing verify with a jump host: the old key is removed only
        # after the new identity logged in through the host's own route.
        verify_passes["value"] = True
        connections.clear()
        pushed.clear()
        rotated = Tunnel(
            remote_host="host.invalid",
            username="ops",
            identity_file=str(old_priv),
            proxy_command=PROXY,
        )
        rotated.rotate_ssh_key(str(new_priv), key_type="ed25519")
        final = [line for line in pushed[-1].splitlines() if line.strip()]
        assert old_pub not in final
        assert new_pub in final
        assert third_party in final
        assert connections[0] == (str(old_priv), PROXY)
        assert connections[-1] == (str(new_priv), PROXY)
        assert rotated.identity_file == str(new_priv)

    # --- the bulk flow: one outcome per host, no stop at the first failure ---
    hosts = [
        {
            "hostname": "h1",
            "username": "ops",
            "key_path": "/old1",
            "port": 22,
            "password_ref": None,
            "known_hosts_file": None,
        },
        {
            "hostname": "h2",
            "username": "ops",
            "key_path": "/old2",
            "port": 22,
            "password_ref": None,
            "known_hosts_file": None,
        },
    ]
    updates: list = []
    fake_manager = SimpleNamespace(
        hosts={
            "alias1": {"hostname": "h1", "user": "ops"},
            "alias2": {"hostname": "h2", "user": "ops"},
        },
        get_host=lambda alias: (
            SimpleNamespace(hostname=alias) if alias in ("alias1", "alias2") else None
        ),
        update_host_identity=lambda alias, path: updates.append((alias, path)),
    )
    with (
        patch("tunnel_manager.mcp_server.load_inventory", return_value=(hosts, {})),
        patch("tunnel_manager.mcp_server.host_manager", fake_manager),
        patch("tunnel_manager.mcp_server.Tunnel") as mock_tunnel_cls,
    ):
        mock_tunnel = MagicMock()
        mock_tunnel_cls.return_value = mock_tunnel
        mock_tunnel.rotate_ssh_key.side_effect = [
            ConnectionError(
                "SSH key rotation unrotated: the new key could not log in; "
                "the old key was kept"
            ),
            None,
        ]
        result = await _capture_tm_inventory()(
            action="rotate_key",
            inventory="/fake/inventory.yaml",
            group="all",
            host="",
            preview=False,
            parallel=False,
            max_threads=6,
            cmd="",
            key="",
            key_pfx=str(tmp_path / "id_"),
            key_type="ed25519",
            cfg="",
            rmt_cfg="",
            lpath="",
            rpath="",
            lpath_prefix="",
            timeout=60,
            confirm=True,
            ctx=None,
        )

    rows = result["details"]["host_results"]
    assert len(rows) == 2
    assert rows[0]["status"] == "failed"
    assert rows[1]["status"] == "success"
    # The successful host's inventory identity was updated (R004 atomic rules
    # live in HostManager.update_host_identity); the failed host's was not.
    assert updates == [("alias2", str(tmp_path / "id_h2"))]
