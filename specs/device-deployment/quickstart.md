# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Quickstart

The shortest path is the test of the probe and the deploy.

1. Run `pytest tests/test_device_profile_probe.py::test_missing_flag_file_is_absent_and_never_defaulted`.
2. Run `pytest tests/test_device_deploy.py::test_deploy_without_approval_refuses_and_a_digest_mismatch_leaves_the_old_version`.
3. Run `pytest tests/test_device_measure.py::test_missing_power_sensor_is_listed_and_required_power_refuses`.
