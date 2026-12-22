# CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT — Implementation tasks

Governing spec: [spec.md](spec.md). Design: [plan.md](plan.md). Rows: [requirements.md](requirements.md).

Each task line reads `- [ ] T001 [P] [US1] <ID>-R012.4 description`. Tasks run producer first.

## Phase 1 — rows in delivery order

- [ ] T001 [US1] CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R001 A tool reads the device profile facts from a reachable host
- [ ] T002 [US1] CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R002 A tool deploys an artifact only after an approval and keeps the previous version
- [ ] T003 [US1] CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R003 A tool measures latency, memory and power on the device
- [ ] T004 [US1] CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R004 A tool rolls the device back to the previous version
- [ ] T005 [US1] CONN-TUNNEL-MANAGER-DEVICE-DEPLOYMENT-R005 A tool reports when the device differs from a stored profile
