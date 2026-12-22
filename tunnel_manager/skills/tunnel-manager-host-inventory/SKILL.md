---
name: tunnel-manager-host-inventory
skill_type: skill
description: >-
  Manage the shared SSH host inventory through tunnel-manager: list and look up host aliases, add, remove, load and save them, and push the inventory into the knowledge graph. Use to register an SSH target, see how a host is reached, prune a stale alias, or sync the fleet into the graph.
---

# Tunnel manager host inventory

Hosts are addressed by alias. The inventory file is declared by `TUNNEL_INVENTORY` and may be read-only.

## Read

- `tunnel_manager_list_hosts` lists every alias.
- `tunnel_manager_get_host` (`alias`) returns hostname, user, port and identity reference.

## Change

1. `tunnel_manager_load_inventory` reloads the file from disk.
2. `tunnel_manager_add_host` (`alias`, `hostname`, `user`, optional `port`, `identity_file`, `password_ref`, `known_hosts_file`, `proxy_command`, `jump_host`). Use `password_ref`, a secret reference; never a literal password.
3. `tunnel_manager_remove_host` (`alias`) removes it. Add, remove, save and identity updates each need `confirm=true`.
4. `tunnel_manager_save_inventory` writes the file. If the inventory is read-only the add, remove and save refuse; report the refusal, do not retry.
5. `tunnel_manager_list_hosts` again to prove the change.

## Jump routing

An entry may name `jump_host`, the alias of another inventory entry. The connector reaches the target through that entry: every hop authenticates with its own entry and its host key is verified against that entry's own known-hosts record. A chain holds at most 3 hops and refuses a cycle; an alias the caller is not entitled to refuses as a typed permission error. Free-form `-J`, `-o ProxyJump` and nested `ProxyCommand` text stay refused, so jump routing has exactly one structured path.

## First contact

`tm_pin_host_key` (`alias`) pins the host's SSH key at first contact. The entry must carry `host_key_fingerprint`, the SHA-256 fingerprint the operator obtained out of band (for example from `ssh-keygen -lf`). The tool reads the key the host presents and appends it to the entry's known-hosts file only when the fingerprint matches exactly. A mismatch, a missing fingerprint or a different key already on file refuses without writing; an already-pinned key reports success without a write. The tool never logs a key.

## Rotate

`tunnel_manager_update_host_identity` (`alias`, `identity_file`) points an alias at its rotated identity key. It writes through the same atomic rules as add and remove: a read-only inventory refuses and the alias keeps its old identity, so no manual client update is needed after a verified rotation.

## Graph

`tunnel_ingest_hosts` (`group`) writes `Host`, `HostGroup` and `SshKey` nodes to the knowledge graph.
