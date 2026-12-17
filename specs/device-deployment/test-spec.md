# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Test specification

Governing spec: [spec.md](spec.md).

Test contract for the rows of `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT`. Each test names its row and the scenario it proves.

## Positive and negative

- **T-001** (`CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001`): Tests parse a probe of a board with no flag file and one with a full flag list. (`tests/test_device_profile_probe.py::test_missing_flag_file_is_absent_and_never_defaulted`) (planned).
- **T-002** (`CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002`): Tests deploy without a reference, with a wrong digest and with a right digest, and read the files on a fake device. (`tests/test_device_deploy.py::test_deploy_without_approval_refuses_and_a_digest_mismatch_leaves_the_old_version`) (planned).
- **T-003** (`CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003`): Tests measure on a fake device with and without a power source and with a failing harness. (`tests/test_device_measure.py::test_missing_power_sensor_is_listed_and_required_power_refuses`) (planned).
- **T-004** (`CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004`): Tests roll back after a deploy, roll back with no previous version and roll back without an approval reference. A test also deploys one digest twice and checks the previous version. (`tests/test_device_deploy.py::test_rollback_restores_the_previous_digest_and_refuses_without_one`) (planned).
- **T-005** (`CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005`): Tests change one memory fact of the fake device and read the difference. (`tests/test_device_profile_probe.py::test_changed_memory_fact_returns_the_differing_fact`) (planned).

## Failure modes

| Row | Invalid input | Missing dependency | Concurrency or race | Partial failure | Retry and idempotency | Timeout or limit | Authz boundary | Upgrade, migration, rollback |
|---|---|---|---|---|---|---|---|---|
| `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001` | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001. | n/a: the row returns a value or refuses. | n/a: a repeat with the same input gives the same result. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001. | n/a: the host is resolved through the one inventory. | n/a: no stored format changes. |
| `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002` | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | n/a: a repeat with the same input gives the same result. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002. | n/a: no stored format changes. |
| `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003` | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003. | n/a: a repeat with the same input gives the same result. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003. | n/a: the host is resolved through the one inventory. | n/a: no stored format changes. |
| `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004` | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004. | n/a: the row returns a value or refuses. | n/a: a repeat with the same input gives the same result. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004. | n/a: the host is resolved through the one inventory. | n/a: no stored format changes. |
| `CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005` | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005. | CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005. | n/a: the row returns a value or refuses. | n/a: a repeat with the same input gives the same result. | n/a: the comparison has no wait of its own. | n/a: the host is resolved through the one inventory. | n/a: no stored format changes. |
