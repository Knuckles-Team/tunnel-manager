# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Device profile, deploy and on-device measurement

Owner: tunnel-manager. Cross-repo IDs: `MEDULLA-MACHINE-R011.2`, `MEDULLA-NETWORK-DESIGN-R002.3`.

## Delivery mapping

Component: tunnel-manager connector
Part: conn.infra.tunnel-manager — tunnel-manager
Depends-on: [SCION-CONNECTOR-CONTROL-R071](https://github.com/Knuckles-Team/scion-sdk/blob/main/specs/connector-control/requirements.md)
Code: ../../tunnel_manager/device_deployment.py ../../tunnel_manager/system_intelligence.py ../../tunnel_manager/mcp_server.py

## Outcome and scope

A caller reads the real facts of a reachable device, deploys an approved artifact with a digest match, measures latency, memory and power on the device and rolls back with a receipt. The measurements are facts. They are never proofs. A device that cannot be reached over a shell is described by a declared profile instead.

## User Scenarios & Testing

### User Story 1 - A caller reads a board and deploys a network (Priority: P1)

A person owns a single-board computer and wants the approved network on it.

**Acceptance Scenarios**:

1. **Given** a reachable host, **When** the caller reads the device profile, **Then** the probe lists the facts it read and the facts it could not.
2. **Given** an approved artifact with its digest, **When** the caller deploys, **Then** the file sits on the device with the digest matched and the previous version kept.

### User Story 2 - A caller measures the deployed network (Priority: P2)

The person wants real latency and memory.

**Acceptance Scenarios**:

1. **Given** a deployed artifact, **When** the caller measures, **Then** the call returns measured values with the device profile digest.

### Edge Cases

- A microcontroller or a phone has no shell transport: the profile call refuses `DEVICE_NOT_PROBEABLE`.
- The digest on the device differs: the deploy refuses `DIGEST_MISMATCH` and keeps the old version.
- The device has no power sensor: the metric is listed under `not_measurable`.
- The device differs from the stored profile at deploy or measure time: the call refuses `DEVICE_PROFILE_DRIFT`.

## Requirements

- **FR-001**: The connector reads device facts and never defaults an unread fact. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001`.
- **FR-002**: The connector deploys only with an approval reference and keeps the previous version. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002`, `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004`.
- **FR-003**: The connector measures on the device. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003`.

## Success Criteria

- **SC-001**: A probe lists each unread fact under absent. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001`.
- **SC-002**: A deploy without an approval reference refuses. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002`.
- **SC-003**: A missing power sensor is listed and never defaulted. Rows: `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003`.

## Assumptions

- The device is reachable over SSH. Other device classes use a declared profile.
- The arbora door asks a person before any deploy tool runs.

## Why a new spec

The specs of this repository were read: `connector-content` holds the served content rows, `inventory-authority` the inventory rows and `sdk` the SDK rows. None covers a device profile, a deploy with a digest match or an on-device measurement. The hardware probe exists in `tunnel_manager/system_intelligence.py` and is extended here.

## Scope and interfaces

In scope: the profile probe, deploy, measure and rollback. Out of scope: the approval itself (arbora), the choice of network (the design engine) and the proofs (the prover connector).

## Traceability

| Label | Rows | Design section | Test ID | Evidence |
|---|---|---|---|---|
| FR-001 | `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001` | [plan.md](plan.md) | T-001 | [test-spec.md](test-spec.md) |
| FR-002 | `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002`, `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004` | [plan.md](plan.md) | T-002 | [test-spec.md](test-spec.md) |
| FR-003 | `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003` | [plan.md](plan.md) | T-003 | [test-spec.md](test-spec.md) |

## Overlap check

No other fleet connector reaches a device over SSH to profile, deploy to,
measure or roll back it:

- `systems-manager` reads and manages the machine it runs on. It opens no SSH
  session to another device.
- `container-manager-mcp` deploys container images through a container engine,
  not an artifact file with a digest match on a bare device.
- `data-science-mcp` trains and exports a network. It does not put it on a device.

## Cross-connector use cases

A probed device is the same machine as the SSH inventory host, so its facts join
other connectors' facts through the machine key that the inventory emits.

### CQ-1 Which exported networks fit a device that systems-manager also reports hardware for?

- Join keys: machine key of kind host; the artifact digest of the network that data-science-mcp exports
- OWL: Host observes core:Machine; the deployed artifact is named by its digest
- SHACL: a deployment names exactly one host and one artifact digest
- UQL: SELECT ?h ?m WHERE { ?h a :Host ; core:observes ?m }

### CQ-2 Which hosts that container-manager-mcp schedules containers on have a measured deployment, and which systems-manager inspects have none?

- Join keys: machine key of kind host from the host name that both connectors report
- OWL: Host observes core:Machine; a measurement refers to its host and device profile digest
- SHACL: a measurement carries its device profile digest
- UQL: SELECT ?h WHERE { ?h a :Host ; core:observes ?m }

### CQ-3 Which devices that fan-manager controls and that systems-manager reports hardware for can be reached to measure a deployed network?

- Join keys: machine key of kind host from the host name; the managed host name of fan-manager
- OWL: Host observes core:Machine; a measurement refers to its host
- SHACL: every host carries one observes relationship per usable alias or host name
- UQL: SELECT ?h ?m WHERE { ?h a :Host ; core:observes ?m }
