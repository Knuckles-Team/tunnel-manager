"""What Tunnel Manager provides to the core (SCION-CONNECTOR-CONTROL-R075.9).

Declared in typed code; the served ``connector://resources`` is derived from it.
The ``PROFILE`` block is what the README and the connector page are rendered from.
"""

from __future__ import annotations

from scion_sdk.manifest.connector_declaration import (
    CapabilityClaim,
    ConnectorDeclaration,
)
from scion_sdk.manifest.connector_profile import (
    ConnectorProfile,
    ProfileExample,
    ProfilePurpose,
    ProfileSetting,
)

PROFILE = ConnectorProfile(
    sentence=(
        "Run commands, move files and audit the security of your SSH hosts, one "
        "at a time or across a whole inventory group, with host keys pinned and key logins verified."
    ),
    asks=(
        "Which hosts are in my inventory, and which user and port does each use?",
        "Run uptime on every host in the web group and show me the host list before you do.",
        "Rotate the SSH key on the build host and confirm the new key logs in before the old one is removed.",
    ),
    example=ProfileExample(
        tool="tm_hosts_list_hosts",
        arguments={},
        text="Lists the host aliases you may use, with secrets redacted; nothing is changed.",
    ),
    purposes=(
        ProfilePurpose(
            purpose="Host inventory",
            can_do="List, read, add, remove, load and save the host aliases of your inventory and repoint an alias at a rotated key.",
            tools=(
                "tm_hosts_list_hosts",
                "tm_hosts_get_host",
                "tm_hosts_add_host",
                "tm_hosts_remove_host",
                "tm_hosts_load_inventory",
                "tm_hosts_save_inventory",
                "tm_hosts_update_host_identity",
            ),
        ),
        ProfilePurpose(
            purpose="Host key pinning",
            can_do="Read the key a host presents at first contact and pin it only when it matches the fingerprint you recorded.",
            tools=("tm_hosts_pin_host_key",),
        ),
        ProfilePurpose(
            purpose="One host",
            can_do="Run a command, send or receive a file, check SSH, set up or rotate key login and copy the SSH config on a single host.",
            tools=("tm_remote_*",),
        ),
        ProfilePurpose(
            purpose="Inventory groups",
            can_do="Run the same command, file transfer, key setup or rotation across a whole inventory group, with a preview of the hosts first.",
            tools=("tm_inventory_*",),
        ),
        ProfilePurpose(
            purpose="Long operations",
            can_do="Start a long operation, follow its progress and metrics, list sessions and cancel it.",
            tools=("tm_operation_*",),
        ),
        ProfilePurpose(
            purpose="System information",
            can_do="Read a host's system information and hardware, discover its services, analyse its logs and map its network.",
            tools=("tm_system_*",),
        ),
        ProfilePurpose(
            purpose="Remote files",
            can_do="Search file contents, compare, watch and back up files and run recursive file operations on a host.",
            tools=("tm_file_*",),
        ),
        ProfilePurpose(
            purpose="Security checks",
            can_do="Audit a host's security, access control and compliance and scan it for vulnerabilities.",
            tools=("tm_security_*",),
        ),
        ProfilePurpose(
            purpose="Knowledge graph",
            can_do="Load the managed hosts, groups and keys into the knowledge graph as typed nodes.",
            tools=("tm_hosts_ingest_hosts",),
        ),
    ),
    settings=(
        ProfileSetting(
            name="TUNNEL_INVENTORY",
            required=False,
            meaning="Path of the YAML host inventory; defaults to the inventory in your user config folder.",
            example="/path/to/inventory.yml",
        ),
        ProfileSetting(
            name="TUNNEL_IDENTITY_FILE",
            required=False,
            meaning="Default private key used when a host does not name its own.",
            example="~/.ssh/id_ed25519",
        ),
        ProfileSetting(
            name="TUNNEL_KNOWN_HOSTS",
            required=False,
            meaning="The known_hosts file used to verify host keys.",
            example="~/.ssh/known_hosts",
        ),
        ProfileSetting(
            name="TUNNEL_USERNAME",
            required=False,
            meaning="Default SSH user for hosts that do not name one.",
            example="deploy",
        ),
        ProfileSetting(
            name="TUNNEL_PASSWORD_REF",
            required=False,
            meaning="Reference to a stored password for hosts without key login; the password itself is never put in the setting.",
            example="env://SSH_PASSWORD",
        ),
        ProfileSetting(
            name="TUNNEL_PROXY_COMMAND",
            required=False,
            meaning="Proxy command for reaching hosts through a jump host.",
            example="ssh -W %h:%p jump.example.com",
        ),
        ProfileSetting(
            name="TUNNEL_INVENTORY_GROUP",
            required=False,
            meaning="Inventory group the group tools target when none is named.",
            example="all",
        ),
        ProfileSetting(
            name="TUNNEL_PARALLEL",
            required=False,
            meaning="Run group operations on several hosts at once.",
            example="false",
        ),
    ),
)

DECLARATION = ConnectorDeclaration(
    title="Tunnel Manager",
    capabilities=(
        CapabilityClaim(
            id="host.hardware",
            tool="tm_system_get_hardware",
            arguments={"address": "remote_host"},
        ),
    ),
    enforces=("ssh",),
    profile=PROFILE,
)
