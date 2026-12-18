# CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT — Implementation tasks

Governing spec: [spec.md](spec.md). Design: [plan.md](plan.md). Rows: [requirements.md](requirements.md).

Each task line reads `- [ ] T001 [P] [US1] <ID>-R012.4 description`. Tasks run producer first; a checked task has landed.

- [x] T001 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R001 Default content.
- [x] T002 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R002 The pack extends only the core ontology.
- [ ] T003 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R003 Host inventory administrator agent: keep the SSH host inventory complete and in step with the knowledge graph.
- [ ] T004 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R004 Tunnel manager operator agent.
- [ ] T005 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R005 Remote operator agent: run commands, move files and inspect hosts and groups on request.
- [ ] T006 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R006 SSH security administrator agent: keep SSH access key-based, rotated and audited across the fleet.
- [ ] T007 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R007 The connector declares what it provides to the core.
- [ ] T008 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R008 Every tool is served once, in the tm_<group>_<action> scheme.
- [ ] T009 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R009 Every hand-written tool states its effect: read, write or destructive.
- [ ] T010 [US1] CONN-TUNNEL-MANAGER-CONNECTOR-CONTENT-R010 A destructive tool runs only on the owner's approval, bound to its call.
