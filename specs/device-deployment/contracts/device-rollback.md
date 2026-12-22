# Seam: the rollback receipt of a device

Provider: tunnel-manager CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004
Consumer: medulla MEDULLA-NETWORK-DESIGN-R001.8

## Wire shape

`tm_device_rollback(host, artifact_name, approval_ref)` returns the rollback receipt `{host, artifact_name, from_digest, to_digest, approval_ref, rolled_back_at}`. `from_digest` and `to_digest` are 64 lowercase hex characters computed on the device. `rolled_back_at` is a UTC time in RFC 3339 form. The design engine reads the receipt before the event `measured_outside` returns a record to Generated.

## Refusal codes

`APPROVAL_REQUIRED` (no reference, or the door refused the receipt), `NO_PREVIOUS_VERSION` (no kept file beside the current one) and `DEVICE_NOT_REACHABLE`.

## Authoritative types

Owned here (`tunnel_manager/device_deployment.py`, planned).

## Test vectors

`tests/test_device_deploy.py` (planned) holds the receipt vectors `rollback_ok.json` and `rollback_no_previous.json`. The medulla tests share them.
