# CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT — The connector serves its packaged content

Owner: tunnel-manager. Cross-repo IDs: `SCION-CONNECTOR-CONTROL-R071`, `SCION-CONNECTOR-CONTROL-R073`.

## Purpose and user stories

The `tunnel-manager-mcp` server serves its packaged skills, prompts and ontology to any client, with no wiring of its own.

## Delivery mapping

Component: tunnel-manager connector
Part: conn.infra.tunnel-manager — tunnel-manager

Code: ../../tunnel_manager/__init__.py

## Why a new spec

Searched `specs/` of `tunnel-manager` with `git grep` for the terms of this spec. No other spec of this repository owns the capability, so this spec owns it.

## User Scenarios & Testing

### User Story 1 - Default content (Priority: P1)

The fleet operator and the engine rely on this behaviour of `tunnel-manager`: `pyproject.toml` declares `tunnel-manager-mcp` as the single `scion_sdk.connector` entry point. It is proven independently of the other stories.

**Acceptance Scenarios**:

1. **Given** the `tunnel-manager` connector built from the default branch, **When** `tests/test_default_content_surfaces.py::test_default_content_surfaces` runs, **Then** `resources/list` includes `skill://` and `ontology://`; `prompts/list` includes each packaged prompt.

### Edge Cases

- The vendor service is unreachable or rejects the credential: the connector returns the SDK typed error and never a partial result.
- An argument outside the documented inputs is refused with the SDK typed refusal and causes no effect on the vendor service.

## Requirements

- **FR-001**: Default content. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R001`.
- **FR-002**: The packaged ontology extends only the core ontology and redeclares no core term (`CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R002`).
- **FR-003**: Host inventory administrator agent: keep the SSH host inventory complete and in step with the knowledge graph. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R003`.
- **FR-004**: Tunnel manager operator agent. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R004`.
- **FR-005**: Remote operator agent: run commands, move files and inspect hosts and groups on request. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R005`.
- **FR-006**: SSH security administrator agent: keep SSH access key-based, rotated and audited across the fleet. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R006`.

## Success Criteria

- **SC-001**: `resources/list` includes `skill://` and `ontology://`; `prompts/list` includes each packaged prompt. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R001`.
- **SC-002**: The prompt `tunnel-manager-inventory-administrator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R003`.
- **SC-003**: The prompt `tunnel-manager-operator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R004`.
- **SC-004**: The prompt `tunnel-manager-remote-operator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R005`.
- **SC-005**: The prompt `tunnel-manager-ssh-security-administrator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R006`.

## Assumptions

- The `tunnel-manager` package keeps the entry point and module layout named in the rows.
- The shared SDK supplies the transport, authentication, retry and certification helpers the rows reuse.

## Traceability

| Label | Rows | Design section | Test ID | Evidence |
|---|---|---|---|---|
| FR-001 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R001` | plan.md Production caller chain | T-001 | tests/test_default_content_surfaces.py::test_default_content_surfaces |
| FR-002 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R002` | plan.md Production caller chain | T-002 | tests/test_ontology_extends_core.py::test_pack_declares_no_core_term |
| FR-003 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R003` | [plan.md](plan.md) | T-003 | [test-spec.md](test-spec.md) |
| FR-004 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R004` | [plan.md](plan.md) | T-004 | [test-spec.md](test-spec.md) |
| FR-005 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R005` | [plan.md](plan.md) | T-005 | [test-spec.md](test-spec.md) |
| FR-006 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R006` | [plan.md](plan.md) | T-006 | [test-spec.md](test-spec.md) |
