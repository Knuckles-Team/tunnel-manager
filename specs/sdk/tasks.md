# CONN-TUNNEL-MANAGER-SDK — Implementation tasks

Governing spec: [spec.md](spec.md). Design: [plan.md](plan.md). Rows: [requirements.md](requirements.md).

Each task line reads `- [ ] T001 [P] [US1] <ID>-R012.4 description`. Tasks run producer first; a checked task has landed.

- [x] T001 [US1] CONN-TUNNEL-MANAGER-SDK-R001 Secret references resolve through the SDK.
- [x] T002 [US2] CONN-TUNNEL-MANAGER-SDK-R002 SDK floor and dependency set.
- [x] T003 [US3] CONN-TUNNEL-MANAGER-SDK-R003 Production wiring.
- [x] T004 [US4] CONN-TUNNEL-MANAGER-SDK-R004 Hot-path proof.
- [x] T005 [US5] CONN-TUNNEL-MANAGER-SDK-R005 One wiring for every transport.
- [x] T006 [US6] CONN-TUNNEL-MANAGER-SDK-R005.1 One connection resolver.
- [x] T007 [US7] CONN-TUNNEL-MANAGER-SDK-R005.2 Every tool behaves the same on every transport.
- [x] T008 [US8] CONN-TUNNEL-MANAGER-SDK-R005.3 Failures name their cause; no host binaries.
- [x] T009 [US9] CONN-TUNNEL-MANAGER-SDK-R006 Windows portability.
- [ ] T010 [US1] CONN-TUNNEL-MANAGER-SDK-R007 Adopt scion-sdk 0.10.0 import paths. Size: S, 1 PR, 30 minutes.
- [ ] T011 [US1] CONN-TUNNEL-MANAGER-SDK-R008 Serve the scion-sdk 0.17 line: move the pin, relock, and bind the test.
- [x] T012 [US8] CONN-TUNNEL-MANAGER-SDK-R005.4 Declare the effect of every tool and ask before a destructive one runs. Bound: `tests/test_effects.py`.
