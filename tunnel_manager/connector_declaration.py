"""What Tunnel Manager provides to the core (SCION-CONNECTOR-CONTROL-R075.9).

Declared in typed code; the served ``connector://resources`` is derived from it.
"""

from __future__ import annotations

from scion_sdk.manifest.connector_declaration import (
    CapabilityClaim,
    ConnectorDeclaration,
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
)
