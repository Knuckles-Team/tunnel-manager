"""Structured jump-host routing proofs (row R005).

An inventory entry may name ``jump_host`` — the alias of another inventory
entry. The connector reaches the target through that entry: every hop
authenticates with its own entry and its host key is verified against that
entry's own known-hosts record. A chain holds at most 3 hops and refuses a
cycle. The proxy-command allowlist keeps refusing ``-J``, ``-o ProxyJump``
and nested ``ProxyCommand`` text, so jump routing has exactly one
structured path and no shell string reaches the SSH client.
"""

from __future__ import annotations

from unittest.mock import patch

import paramiko
import pytest

from tunnel_manager.connection_security import ConnectionPolicyError
from tunnel_manager.models import HostConfig
from tunnel_manager.proxy_security import (
    MAX_JUMP_CHAIN,
    ProxyCommandError,
    proxy_command_argv,
    resolve_jump_chain,
)
from tunnel_manager.tunnel_manager import Tunnel

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R005")


class _FakeChannel:
    def __init__(self, log: list):
        self._log = log

    def close(self):
        self._log.append(("channel_close",))


class _FakeTransport:
    def __init__(self, log: list):
        self._log = log

    def set_keepalive(self, interval):
        self._log.append(("keepalive", interval))

    def open_channel(self, kind, dest, orig, timeout=None):
        self._log.append(("channel", kind, dest, orig))
        return _FakeChannel(self._log)


class _FakeClient:
    """A paramiko.SSHClient stand-in that records every policy call."""

    def __init__(self, log: list):
        self._log = log
        self.transport = _FakeTransport(log)

    def load_system_host_keys(self):
        self._log.append(("system_host_keys",))

    def load_host_keys(self, path):
        self._log.append(("load_host_keys", path))

    def set_missing_host_key_policy(self, policy):
        assert isinstance(policy, paramiko.RejectPolicy)
        self._log.append(("policy", "RejectPolicy"))

    def connect(self, host, **kwargs):
        self._log.append(("connect", host, kwargs.get("sock")))

    def get_transport(self):
        return self.transport

    def close(self):
        self._log.append(("client_close",))


def _known_hosts(tmp_path, name: str) -> str:
    path = tmp_path / name
    path.write_text("")
    path.chmod(0o600)
    return str(path)


def _hop(alias: str, tmp_path, **overrides) -> HostConfig:
    kwargs = {
        "hostname": f"{alias}.invalid",
        "user": "ops",
        "port": 22,
        "known_hosts_file": _known_hosts(tmp_path, f"{alias}.known_hosts"),
    }
    kwargs.update(overrides)
    return HostConfig(**kwargs)


def test_jump_host_chain_verifies_each_hop_and_refuses_free_form_arguments(
    tmp_path, monkeypatch
):
    """Two hops over fake transports; cycle, fourth hop and free-form
    proxy arguments refused; an unentitled alias refuses typed."""
    target_kh = _known_hosts(tmp_path, "target.known_hosts")
    jump1 = _hop("jump1", tmp_path)

    # --- a two-hop chain over fake transports --------------------------
    log: list = []

    def client_factory():
        return _FakeClient(log)

    target = Tunnel(
        remote_host="target.invalid",
        username="ops",
        port=22,
        known_hosts_file=target_kh,
        jump_host="jump1",
        jump_lookup=lambda alias: jump1 if alias == "jump1" else None,
    )
    with patch.object(paramiko, "SSHClient", client_factory):
        target.connect()

    # Each hop verifies its host key against its own known-hosts record
    # before the next hop connects, and RejectPolicy stays the rule.
    assert ("load_host_keys", jump1.known_hosts_file) in log
    assert ("load_host_keys", target_kh) in log
    assert log.count(("policy", "RejectPolicy")) == 2
    # The hop connected first; the target then rode the hop's
    # direct-tcpip channel — structured routing, no shell string anywhere.
    hop_connect = next(
        entry for entry in log if entry[0] == "connect" and entry[1] == "jump1.invalid"
    )
    target_connect = next(
        entry for entry in log if entry[0] == "connect" and entry[1] == "target.invalid"
    )
    assert hop_connect[2] is None
    assert ("channel", "direct-tcpip", ("target.invalid", 22), ("127.0.0.1", 0)) in log
    assert log.index(
        ("channel", "direct-tcpip", ("target.invalid", 22), ("127.0.0.1", 0))
    ) > log.index(hop_connect)
    assert target_connect[2] is not None  # the target rides the channel

    # --- a hop without its own known-hosts record is refused -----------
    unverified = Tunnel(
        remote_host="target.invalid",
        username="ops",
        jump_host="jump1",
        jump_lookup=lambda alias: (
            _hop("jump1", tmp_path, known_hosts_file=None) if alias == "jump1" else None
        ),
    )
    with pytest.raises(ConnectionPolicyError, match="known_hosts_file"):
        unverified.connect()

    # --- the chain is bounded and cycle-free --------------------------
    def lookup_one(alias):
        return jump1 if alias == "jump1" else None

    assert (
        len(resolve_jump_chain(_hop("target", tmp_path, jump_host="jump1"), lookup_one))
        == 2
    )

    cyclic = _hop("jump1", tmp_path, jump_host="jump1")
    with pytest.raises(ProxyCommandError, match="cycle"):
        resolve_jump_chain(
            _hop("target", tmp_path, jump_host="jump1"),
            lambda alias: cyclic if alias == "jump1" else None,
        )

    fourth = {
        "j1": _hop("j1", tmp_path, jump_host="j2"),
        "j2": _hop("j2", tmp_path, jump_host="j3"),
        "j3": _hop("j3", tmp_path),
    }
    with pytest.raises(ProxyCommandError, match=f"{MAX_JUMP_CHAIN}-hop limit"):
        resolve_jump_chain(
            _hop("target", tmp_path, jump_host="j1"),
            lambda alias: fourth.get(alias),
        )

    with pytest.raises(ProxyCommandError, match="not in the inventory"):
        resolve_jump_chain(
            _hop("target", tmp_path, jump_host="ghost"), lambda alias: None
        )

    # A hop may not carry a free-form proxy command: one structured path.
    with pytest.raises(ProxyCommandError, match="exactly one structured path"):
        resolve_jump_chain(
            _hop("target", tmp_path, jump_host="jump1"),
            lambda alias: (
                _hop("jump1", tmp_path, proxy_command="ssh -W %h:%p x.invalid")
                if alias == "jump1"
                else None
            ),
        )

    # --- an unentitled alias refuses as a typed permission error -------
    def denied(alias):
        raise PermissionError("not entitled to ssh:jump1")

    with pytest.raises(PermissionError):
        Tunnel(
            remote_host="target.invalid",
            username="ops",
            jump_host="jump1",
            jump_lookup=denied,
        ).connect()

    # --- free-form jump spellings never reach the SSH client -----------
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    ssh = trusted / "ssh"
    ssh.write_text("binary", encoding="utf-8")
    monkeypatch.setenv("TUNNEL_PROXY_EXECUTABLES", "ssh")
    monkeypatch.setenv("TUNNEL_PROXY_TRUSTED_DIRS", str(trusted))
    for command in (
        "ssh -J bastion.invalid %h -p %p",
        "ssh -o ProxyJump=bastion.invalid %h",
        "ssh -o ProxyCommand='ssh -W %h:%p bastion.invalid' %h",
    ):
        with patch("shutil.which", return_value=str(ssh)):
            with pytest.raises(ProxyCommandError):
                proxy_command_argv(
                    command,
                    hostname="target.invalid",
                    port=22,
                    username="ops",
                )
