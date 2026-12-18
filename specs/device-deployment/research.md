# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Research

## Decisions

- D-1: The connector runs the tools and the arbora door holds the approval. The connector requires an approval reference and does not judge it.
- D-2: Energy is measured when a power source is readable and absent otherwise. No default is used.
- D-3: Microcontrollers and phones are out of reach of the shell probe. Their profile is declared and every limit shows the basis `declared`.

## Grounding

- Entry point: `tunnel_manager/mcp_server.py:4923` (`_tm_system_get_hardware`) is the probe to extend.
- Caller: `tunnel_manager/mcp_server.py:805` (`_tm_remote_send_file`) is the file transfer to reuse.
- Config: `tunnel_manager/tunnel_manager.py` resolves hosts through the one inventory; CONN-TUNNEL-MANAGER-INVENTORY-R001 holds its rows.

## Assumptions

- A-1: The processor flag list is readable over SSH on Linux boards. Status: decided D-2. Decision: an unreadable list is listed under absent.
- A-2: The harness command is supplied by the caller and is installed on the device. Status: decided D-1. Decision: a failing harness refuses `MEASUREMENT_HARNESS_FAILED`.

## Gap sweep

- crud: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002
- consumers: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001
- config: n/a: hosts come from the one inventory
- docs: n/a: the spec documents the change
- observability: n/a: the connector traces each tool call
- security-privacy: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002
- performance: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001
- deploy: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004
- non-goals: n/a: approval, choice and proof belong to other owners

## Contradictions

- same-repo: none found
- cross-repo-index: none found; cross-repo rows are cited by ID and filed in their owners
- constitution: none found
- ecosystem-boundaries: none found; this connector owns calls and tools of its own system only

## Alternatives

- Add device facts to a systems-manager connector. Rejected: it has no rows for this and tunnel-manager already owns the remote probe.
- Read power from a vendor agent on the device. Rejected: it adds software to the device.

## Review

- Author: the verified-networks specification agent
- Reviewer: an independent adversarial reviewer, a fresh agent that saw only the specs (run 2026-12-17)
- R-1: A default could pass for a read fact. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001
- R-2: A deploy could run without a person. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002
- R-3: A power value could be invented. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003
- R-4: A repeated deploy can destroy the rollback target. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002
- R-5: A receipt can be replayed against another host. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002
- R-6: A rollback can run without a person. Closed by: CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004
