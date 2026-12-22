# CONN-TUNNEL-MANAGER-SDK — Test specification

Governing spec: [spec.md](spec.md).

| Test ID | Requirement | Proving test | Expected observation |
|---|---|---|---|
| T-001 | `CONN-TUNNEL-MANAGER-SDK-R001` | `tests/test_connection_security.py::test_secret_ref_resolves_through_sdk_resolver` | A unit test resolves env:// and openbao:// references and rejects malformed ones |
| T-002 | `CONN-TUNNEL-MANAGER-SDK-R002` | `tests/test_connection_security.py::test_dependencies_carry_sdk_floor_and_no_requests_pin` | pyproject.toml shows the floor and no requests pin |
| T-003 | `CONN-TUNNEL-MANAGER-SDK-R003` | `tests/test_connection_security.py::test_secret_ref_resolves_through_sdk_resolver` | A test enters at the production entry point and reaches the wired call site. |
| T-004 | `CONN-TUNNEL-MANAGER-SDK-R004` | `tests/test_connection_security.py::test_secret_ref_resolves_through_sdk_resolver` | The named integration test passes. |
| T-005 | `CONN-TUNNEL-MANAGER-SDK-R005` | covered by the child rows | `tests/test_served_actor_binding.py`; `tests/test_transport_parity_integration.py::test_jwt_refusals_name_their_cause`. |
| T-006 | `CONN-TUNNEL-MANAGER-SDK-R005.1` | `tests/test_transport_parity_integration.py::test_stdio_serves_every_tool`, `tests/test_connection_pool.py::test_one_connection_is_reused_per_host` | `tests/test_transport_parity_integration.py` asserts that the listed port is the inventory group's port, not 22, and that both tools refuse an unknown alias identically. |
| T-007 | `CONN-TUNNEL-MANAGER-SDK-R005.2` | `tests/test_transport_parity_integration.py::test_http_with_jwt_serves_every_tool_identically` | `tests/test_transport_parity_integration.py::test_stdio_serves_every_tool`, `::test_http_without_auth_serves_every_tool_identically` and `::test_http_with_jwt_serves_every_tool_identically`, run in CI. |
| T-008 | `CONN-TUNNEL-MANAGER-SDK-R005.3` | `tests/test_transport_parity_integration.py::test_stdio_no_auth_destructive_call` | `tests/test_transport_parity_integration.py` (per-tool outcomes carry the cause). `tests/test_tm_remote_actions_characterize.py::TestRemoveHostKey::test_explicit_confirm_skips_elicitation`. `tests/test_transport_parity_integration.py::test_stdio_no_auth_destructive_call`, `::test_http_no_auth_localhost_destructive_call` and `::test_http_jwt_destructive_call` (real stdio, no-auth HTTP and JWT HTTP, with and without client elicitation). `tests/test_tunnel_manager.py::TestTunnel::test_check_ssh_server` and `::test_rotate_ssh_key`. |
| T-010 | `CONN-TUNNEL-MANAGER-SDK-R005.4` | `tests/test_effects.py::test_every_served_tool_has_its_declared_effect` | Every served tool is in the destructive or the read table and is declared and annotated as it says. |
| T-009 | `CONN-TUNNEL-MANAGER-SDK-R006` | `tests/test_windows_portability.py::test_package_imports_no_posix_only_modules` (planned) | `tests/test_windows_portability.py`; `tests/test_host_key_security.py::test_known_hosts_rejects_symlinks_and_writable_files`; `tests/test_no_local_username.py::test_run_command_returns_specific_policy_cause`; the `Windows tests` job in `.github/workflows/connector.yml`. |

## Negative and boundary cases

Each proving test above includes the refusal or error case that its row names. A vendor outage or an unauthorised call must return the SDK typed error.

## Quality and release proof

Run `uv run pytest tests` and `pre-commit run --all-files` from the repository root. A planned test is added by the code change that lands the row.

## Adoption of scion-sdk 0.10.0 (`CONN-TUNNEL-MANAGER-SDK-R007`)

| Requirement | Test | Observation |
|---|---|---|
| `CONN-TUNNEL-MANAGER-SDK-R007` | `tests/test_scion_sdk_0_10_imports.py::test_every_scion_sdk_import_resolves_on_the_pinned_release` | Every `scion_sdk` import resolves on the pinned release; a removed path fails the test. |

## Row test entries

- `CONN-TUNNEL-MANAGER-SDK-R008`: `tests/test_scion_0_17.py::test_the_scion_sdk_0_17_line_is_served` — parses pyproject.toml, asserts every scion-sdk requirement holds >=0.17.1,<0.18, reads uv.lock for a resolved scion-sdk of 0.17 or newer, and imports the SDK RefusalError the connector's refusals ride on; `::test_the_served_declaration_reads_back_with_its_edge` reads the served `connector://resources` declaration end to end and asserts the edge survives the round trip.

- `CONN-TUNNEL-MANAGER-SDK-R005.4`: `tests/test_effects.py::test_every_served_tool_has_its_declared_effect` — the explicit effect table over every served tool; `tests/test_effects.py::test_a_destructive_tool_runs_nothing_until_confirmed` — each hand-written destructive tool refuses without approval and without confirmation and runs once confirmed; `tests/test_effects.py::test_an_ignored_preview_does_not_skip_the_confirmation`.

## Failure modes

| Row | Invalid input | Missing dependency | Concurrency or race | Partial failure | Retry and idempotency | Timeout or limit | Authz boundary | Upgrade, migration, rollback |
|---|---|---|---|---|---|---|---|---|
| `CONN-TUNNEL-MANAGER-SDK-R008` | n/a: the row reads a manifest and a lock, it takes no input | n/a: the row reads only the record the source tool already returned | n/a: the key is a pure function of one record and holds no shared state | n/a: the row reads a manifest and a lock, it takes no input | n/a: the row reads a manifest and a lock, it takes no input | n/a: the sync budget of the SDK bounds the run and the row adds one key per record | n/a: the edge reads fields of records the read-only source tool already returned | CONN-TUNNEL-MANAGER-SDK-R008 (the bound test fails when a pin drops below the 0.17 floor or the lock resolves an older release) |
| `CONN-TUNNEL-MANAGER-SDK-R005.4` | `CONN-TUNNEL-MANAGER-SDK-R005.4` (an unconfirmed destructive call is refused and runs nothing) | n/a: the declaration needs only the pinned SDK | n/a: each call is judged alone | n/a: the question comes before any effect | `CONN-TUNNEL-MANAGER-SDK-R005.4` (a repeated call is asked again) | n/a: the row sets no limit | `CONN-TUNNEL-MANAGER-SDK-R005.4` (without an approval reference the served server refuses with approval_required) | `CONN-TUNNEL-MANAGER-SDK-R005.4` (a new tool fails the enumeration until a table names it) |
