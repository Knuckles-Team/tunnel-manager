# Changelog

All notable changes to `tunnel-manager` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.6.0] - 2026-12-17

### Added
- A structured `jump_host` chain per inventory entry, a pooled SSH connection per host, first-contact host-key pinning, a verified key rotation, and a hardware probe tool.

### Changed
- Move to scion-sdk 0.17.1; the wheel serves `connector://release`.
- The proxy allowlist refuses `-J` and `-o ProxyJump` spellings; jump routing has one structured path.
- The host mapping rolls up to the machine class, and the pack ontology roots in the engine catalog.

## [3.5.3] - 2026-12-03

### Changed
- Require scion-sdk 0.14.1. The server starts under the SDK's served-security profile and its owner-approval check.

## [3.5.2] - 2026-11-13

### Security
- Lock opentelemetry-api 1.45.2, which fixes a published advisory in 1.45.1.

### Changed
- Supersedes 3.5.1, which was never published to the package index.

## [3.5.1] - 2026-11-13

### Changed
- Release on `scion-sdk>=0.11.0,<0.12` with the ontology classes rolled up to the core.

## [3.5.0] - 2026-11-06

### Changed
- Every operation is its own explicit tool in source (`tm_remote_run_command`, `tm_inventory_rotate_key`, `tm_operation_start`, ...). The routing tools that took an `action` argument are now private implementations behind per-action tools. Tool names and parameters served are unchanged.
- Complete connector surface on `scion-sdk>=0.9.0`: 15 task contracts, data locations, three business roles with an operator prompt and three role prompts, rewritten skills, and ontology classes that extend the core.

### Removed
- The duplicate `tunnel_manager.mcp` package and the unserved `tm_hosts` routing tool; host aliases are managed by the `tunnel_manager_*_host` tools.

## [3.4.8] - 2026-11-06

### Fixed
- `HostManager.add_host` and `remove_host` restore the in-memory host table when the inventory save fails (read-only projection), so a failed write no longer leaves a host visible that was never persisted (CONN-TUNNEL-MANAGER-INVENTORY-R004).

## [3.4.7] - 2026-11-01

### Fixed
- Destructive tools such as `tunnel_manager_remove_host` no longer fail with
  "Elicitation not supported" when the client cannot elicit (stdio or HTTP, with or
  without auth). Pass `confirm=true`; without it the call is refused with a message
  naming `confirm=true`. Requires `scion-sdk>=0.6.5` (CONN-TUNNEL-MANAGER-SDK-R005.3).

## [3.4.6] - 2026-10-30

### Changed
- Require `scion-sdk>=0.6.4,<0.7.0`; `uv.lock` relocked.

## [3.4.5] - 2026-10-31

### Fixed
- Windows: SSH identity and known-hosts files are checked against their access-control list. A file that grants Everyone, Authenticated Users or BUILTIN\Users access (write, for known-hosts) is refused, as the POSIX mode check does. Before, the check was skipped on Windows.
- Windows: proxy executables are trusted in the system, OpenSSH and Git directories, and the containment check ignores case.
- The test suite no longer assumes POSIX paths, `chmod` modes or `cmd.exe`: proxy and certificate tests use platform paths, and the simulated SSH host runs commands with `sh` and maps Windows absolute paths.

## [3.4.4] - 2026-10-30

### Fixed
- Windows: inventory writes, downloads, key generation and authorized_keys rotation no longer call `os.fchmod`, which Windows lacks. Private files are hardened by `secure_descriptor` and `secure_path` (`S_IREAD | S_IWRITE` on Windows, 0o600 on POSIX).
- `os.getuid` is no longer required: the known-hosts owner check and the SSH-config lookup fallback use `current_uid`.
- `tm_remote` and `tm_inventory` key setup and rotation generate key pairs natively instead of running `/usr/bin/ssh-keygen`.
- The test suite now runs in a Windows CI job.

## [3.4.3] - 2026-10-30

### Fixed
- Tool errors keep the local file paths that name their cause. Responses pass through `scion_sdk.privacy.sanitize_tool_response`, which redacts only secrets.
- Requires scion-sdk 0.6.3: the trusted local caller (stdio, or HTTP with `--auth-type none`) is no longer rate limited, and the rate limiter keys on the same bound actor as entitlements.

## [3.4.2] - 2026-10-30

### Fixed
- `tm_remote_*` no longer connects to port 22 (or the default key and SSH config) when an alias names its own. Every tool resolves a host through one resolver: explicit argument, then inventory host vars, then group vars, then `TUNNEL_*` settings, then built-in defaults.
- `tm_system_*`, `tm_file_*` and `tm_security_*` accept an inventory alias.
- Failures report `Type: message`, not only the exception type.
- Key pairs are generated natively; the image needs no `ssh-keygen`.
- `check_ssh` no longer reports key auth disabled when it works; `test_key_auth` keeps the target port.
- `tm_remote_remove_host_key` accepts `confirm=true` when the client cannot elicit.
- A read-only inventory reports `inventory is read-only: <path>`.
- `mesh_bootstrap` reads group vars like every other inventory action; `compliance_check` no longer fails on its own result.
- Requires `scion-sdk>=0.6.2`: one actor path for stdio, explicit no-auth HTTP and JWT HTTP.

## [3.4.1] - 2026-10-30

### Fixed
- A no-auth HTTP deployment (`--auth-type none`, for example behind arbora) lists every host and runs commands again: with `scion-sdk>=0.6.1` its callers are the trusted local actor, not anonymous.
- Authorization refusals name their cause (anonymous caller, unauthenticated, no tenant, or `not entitled to ssh:<alias>`) instead of a bare "remote target authorization failed". `tm_remote_run_command` returns it as a 403 and logs it; a refused remote execution carries it in `stderr_tail`.

## [3.4.0] - 2026-10-30

### Changed
- Migrated to `scion-sdk` 0.6.x: the `scion_sdk` import package, `scion_sdk.*` entry-point groups and `scion-sdk>=0.6.0,<0.7.0`. The actor resolves from the transport, so no startup `use_actor` binding is needed.

### Fixed
- SSH connects without a local username (inventory user is used) and tool failures name their cause (released as 3.3.8 source; first tagged release is 3.4.0).

## [3.3.8] - 2026-10-30

### Fixed
- SSH no longer depends on the local process username: a container uid with no passwd entry and no `USER`/`LOGNAME` connects using the inventory user. The published image runs as a real uid 1000 user.
- Tool failures are logged with their cause, and `ConnectionPolicyError` names the failing check and path or setting.

## [3.3.7] - 2026-10-29

### Changed
- Built on `scion-sdk>=0.5.9`: served tool calls bind an actor (SYSTEM for local transport, the token actor for authenticated HTTP).

### Security
- `fastmcp>=4.1.2` (GHSA-7xgj-8392-5q4r, GHSA-vqqp-x5qm-5qp4) and `certifi` 2026.10.23 (PYSEC-2026-4320) in the lock.

## [3.3.5] - 2026-10-24

### Changed
- Central connector migration: requires `agent-connector-sdk>=0.5.4`; server bootstrap, version, containers, ontology artifacts, security scaffold and pre-commit config are provided centrally.

## [3.3.4] - 2026-10-23

### Changed
- Requires `agent-connector-sdk>=0.4.1`; data sources are declared in code (`connector_sources`).

## [Unreleased]

### Changed
- Breaking: 7 tools of the previous release are no longer served (the host alias, pin and ingest tools are served in the tm_hosts_* scheme). They are listed under `[tool.pipelines] retired-tools` with their successors.

### Fixed
- `remove_host` now prunes removed aliases from the Ansible-format inventory.
  `save_inventory()` merged `self.hosts` into the existing
  `all.children.<group>.hosts` map but never removed aliases removed from
  `self.hosts`, so `remove_host()` left the host in `inventory.yaml`. Aliases
  absent from `self.hosts` are now pruned from the file before writing;
  add/update behaviour and the Ansible nested format/vars are preserved.

## [1.14.0] - 2026-05-22

### Added
- Initial CHANGELOG.md creation
- docs/concepts.md with CONCEPT ID registry

### Changed
- Standardized project structure per agent-packages ecosystem conventions
