# Tunnel Manager

[Pages](https://knuckles-team.github.io/tunnel-manager/) | [Canopy](https://knuckles-team.github.io/architecture/#repo=tunnel-manager) | [Organization](https://knuckles-team.github.io/)

[![PyPI](https://img.shields.io/pypi/v/tunnel-manager)](https://pypi.org/project/tunnel-manager/) [![License](https://img.shields.io/pypi/l/tunnel-manager)](LICENSE) [![CI](https://github.com/Knuckles-Team/tunnel-manager/actions/workflows/connector.yml/badge.svg)](https://github.com/Knuckles-Team/tunnel-manager/actions/workflows/connector.yml)

Run commands, move files and audit the security of your SSH hosts, one at a time or across a whole inventory group, with host keys pinned and key logins verified.

## What you can ask

- Which hosts are in my inventory, and which user and port does each use?
- Run uptime on every host in the web group and show me the host list before you do.
- Rotate the SSH key on the build host and confirm the new key logs in before the old one is removed.

## Use it through Arbora

```bash
arbora plugin install --harness <harness>
```

`<harness>` is one of `claude-code`, `opencode`, `codex`, `grok`. Then ask your harness to find the tools: `find(intent="Tunnel Manager tools")`. Arbora serves this connector as the fleet server `tunnel-manager`.

If `find` does not list the tools, the connector is not enabled in your Arbora yet. Ask the operator of your Arbora to enable `tunnel-manager`, or start it yourself as below.

Without Arbora, install the package and start the server yourself:

```bash
pip install tunnel-manager
tunnel-manager --transport stdio
```

## Example

Lists the host aliases you may use, with secrets redacted; nothing is changed.

```python
act(
    op="fleet.call",
    params={
        "server": "tunnel-manager",
        "tool": "tm_hosts_list_hosts",
        "arguments": {},
    },
)
```

## Tools by purpose

44 tools; 20 only read and change nothing. The last column names every tool that changes or removes data.

| Purpose | What you can do | Tools that change or remove data |
|---|---|---|
| Host inventory | List, read, add, remove, load and save the host aliases of your inventory and repoint an alias at a rotated key. | `tm_hosts_add_host`, `tm_hosts_remove_host`, `tm_hosts_save_inventory`, `tm_hosts_update_host_identity` |
| Host key pinning | Read the key a host presents at first contact and pin it only when it matches the fingerprint you recorded. | `tm_hosts_pin_host_key` |
| One host | Run a command, send or receive a file, check SSH, set up or rotate key login and copy the SSH config on a single host. | `tm_remote_copy_ssh_config`, `tm_remote_receive_file`, `tm_remote_remove_host_key`, `tm_remote_rotate_key`, `tm_remote_run_command`, `tm_remote_send_file`, `tm_remote_setup_passwordless` |
| Inventory groups | Run the same command, file transfer, key setup or rotation across a whole inventory group, with a preview of the hosts first. | `tm_inventory_configure_key_auth`, `tm_inventory_copy_ssh_config`, `tm_inventory_mesh_bootstrap`, `tm_inventory_receive_file`, `tm_inventory_rotate_key`, `tm_inventory_run_command`, `tm_inventory_send_file` |
| Long operations | Start a long operation, follow its progress and metrics, list sessions and cancel it. | `tm_operation_cancel`, `tm_operation_start` |
| System information | Read a host's system information and hardware, discover its services, analyse its logs and map its network. | none |
| Remote files | Search file contents, compare, watch and back up files and run recursive file operations on a host. | `tm_file_backup`, `tm_file_recursive_ops` |
| Security checks | Audit a host's security, access control and compliance and scan it for vulnerabilities. | none |
| Knowledge graph | Load the managed hosts, groups and keys into the knowledge graph as typed nodes. | `tm_hosts_ingest_hosts` |

## Settings

| Setting | Required | What it does |
|---|---|---|
| `TUNNEL_INVENTORY` | no | Path of the YAML host inventory; defaults to the inventory in your user config folder. |
| `TUNNEL_IDENTITY_FILE` | no | Default private key used when a host does not name its own. |
| `TUNNEL_KNOWN_HOSTS` | no | The known_hosts file used to verify host keys. |
| `TUNNEL_USERNAME` | no | Default SSH user for hosts that do not name one. |
| `TUNNEL_PASSWORD_REF` | no | Reference to a stored password for hosts without key login; the password itself is never put in the setting. |
| `TUNNEL_PROXY_COMMAND` | no | Proxy command for reaching hosts through a jump host. |
| `TUNNEL_INVENTORY_GROUP` | no | Inventory group the group tools target when none is named. |
| `TUNNEL_PARALLEL` | no | Run group operations on several hosts at once. |

Transport, port, TLS profile and telemetry settings that every connector shares come from the SDK (`SCION_*` and `MCP_*`; see the scion-sdk documentation). Secrets are never written to logs.

## Development

```bash
scripts/bootstrap.sh
uv run pytest
```

Architecture and the full environment-variable reference are in [`docs/`](docs/).

## License

MIT. See [LICENSE](LICENSE).
