# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Implementation plan

## Summary

The connector gains four tools that read device facts, deploy with a digest match, measure on the device and roll back.

## Technical Context

- **Language/Version**: Python 3.14 (floor 3.12).
- **Primary Dependencies**: The existing SSH and file helpers of the connector, the SDK.
- **Storage**: None. The previous version stays on the device beside the current file.
- **Testing**: pytest under `tests/`; each row names its test.
- **Target Platform**: Linux hosts that run the connector; devices are targets only.
- **Project Type**: MCP connector tools.
- **Performance Goals**: A probe of one host takes at most 5 s.
- **Constraints**: No credential is returned or logged. No deploy runs without an approval reference. Measurements are never presented as proofs.
- **Scale/Scope**: 4 behaviour rows.

## Constitution Check

- **R-I. Connector scope**: pass. The tools act on hosts of the connector's own inventory through SSH.
- **Organization standards**: pass. Rows follow the spec standard and name no private host or path.

## Project Structure

- `tunnel_manager/device_deployment.py` (planned)
- `tunnel_manager/system_intelligence.py` (extended probe)
- `tunnel_manager/mcp_server.py` (tool registration)
- `tests/test_device_profile_probe.py`, `tests/test_device_deploy.py`, `tests/test_device_measure.py` (planned)

## Phase 0: Research

Unknowns and their resolution are in [research.md](research.md).

## Phase 1: Design

- **Owner.** The connector owns calls to hosts of its inventory through SSH.
- **Cohesion.** One module holds the logic of these tools; they change together.
- **Dependency direction.** The module depends on the connector's own helpers and the SDK; nothing depends back on it.
- **Interface depth.** none. Concrete functions with one production caller each in the tool registration.
- **Special cases.** none. Device and data differences are inputs, not branches.
- **State.** none. Each call is a pure request and reply; files are content addressed.
- **Environment.** Knobs are environment settings read once at start. No script is added.

## Phase 2: Task approach

Deliver the rows in the order of the requirements file; producer rows come first.

## Complexity Tracking

None.

## Build contract

Each tool is registered once with a typed result. New refusal codes are unique within the connector. No secret is returned or logged.

## Production caller chain

- Entry: MCP tool `tm_system_get_device_profile` -> `get_device_profile`.
- Entry: MCP tools `tm_device_deploy`, `tm_device_measure` and `tm_device_rollback` -> `device_deployment.py`.

## Cross-repo seams

- Profile: `MEDULLA-MACHINE-R011.2` consumes `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001` ([device-profile.md](contracts/device-profile.md)).
- Measurement: `MEDULLA-NETWORK-DESIGN-R002.3` consumes `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003` ([device-measurement.md](contracts/device-measurement.md)).
- Rollback receipt: `MEDULLA-NETWORK-DESIGN-R001.8` reads the receipt of `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004` ([device-rollback.md](contracts/device-rollback.md)).
