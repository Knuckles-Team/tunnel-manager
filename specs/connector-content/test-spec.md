# CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT — Test specification

Governing spec: [spec.md](spec.md).

| Test ID | Requirement | Proving test | Expected observation |
|---|---|---|---|
| T-001 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R001` | `tests/test_default_content_surfaces.py::test_default_content_surfaces` (planned) | `resources/list` includes `skill://` and `ontology://`; `prompts/list` includes each packaged prompt. |
| T-002 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R002` | `tests/test_ontology_extends_core.py::test_pack_declares_no_core_term` | The packaged Turtle redeclares no core class or property. |
| T-003 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R003` | `tests/test_agent_rows.py` | The prompt `tunnel-manager-inventory-administrator` has exactly one row and the row names only tools the prompt holds. |
| T-004 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R004` | `tests/test_agent_rows.py` | The prompt `tunnel-manager-operator` has exactly one row and the row names only tools the prompt holds. |
| T-005 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R005` | `tests/test_agent_rows.py` | The prompt `tunnel-manager-remote-operator` has exactly one row and the row names only tools the prompt holds. |
| T-006 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R006` | `tests/test_agent_rows.py` | The prompt `tunnel-manager-ssh-security-administrator` has exactly one row and the row names only tools the prompt holds. |
| T-007 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R007` | `tests/test_connector_declaration.py::test_the_declaration_names_only_what_the_connector_serves` | Test: every named tool and parameter is served. |
| T-008 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R008` | `tests/test_tool_naming_scheme.py` | Every served tool starts with `tm_`, the first-generation names are not served, and no prompt or contract names one. |
| T-009 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R009` | `tests/test_tool_effects.py::test_every_served_tool_states_read_only_destructive_or_an_effect` | Builds the real server and asserts every tool states its effect. |
| T-010 | `CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R010` | `tests/test_served_actor_binding.py::test_no_auth_http_lists_every_alias_and_runs_on_one` | A destructive call is refused `approval_required` without an approval and runs on one issued by the SDK test verifier for that call; the live transports prove the same over stdio, HTTP and JWT. |

## Negative and boundary cases

Each proving test above includes the refusal or error case that its row names. A vendor outage or an unauthorised call must return the SDK typed error.

## Quality and release proof

Run `uv run pytest tests` and `pre-commit run --all-files` from the repository root. A planned test is added by the code change that lands the row.
