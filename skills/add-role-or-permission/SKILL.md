---
name: add-role-or-permission
description: Change a node-kit tenant's roles, permissions or token scopes in api/acl/roles.yaml, let the kit's role migration apply them, and keep the edge manifest's role list equal. Use when a tenant adds, renames or removes a role, gives a role a permission, or adds a scope for personal access tokens and MCP.
---

# Add a role or a permission

Who may call what is declared in one tenant-owned file, `api/acl/roles.yaml`. A permission is a string
`<resource>:<action>` that a method names in the contract; a role is a set of permissions; a scope is a set of
permissions a personal access token or MCP token can carry, narrowing its holder's roles.

```yaml
roles:
  admin: [item:read, item:write, nodekit_users:read, nodekit_users:manage]
  member: [item:read]
scopes:
  items.read: [item:read]
```

## Rules

- The role migration is the kit's, generated from `roles.yaml`: at every start (and in every test that runs
  `migrations.Run`) the role and permission tables are made equal to the file, after the migration files. Never
  write SQL for roles and never insert a user or an assignment in a migration.
- Removing a role removes its assignments and grants at the next start. Renaming one is a removal and an addition:
  people holding it lose it.
- Role and scope names match `^[a-z][a-z0-9_.-]{0,63}$`, permissions `^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`. With `sso` or
  `ldap` in `identity`, people's roles come from directory groups `<name>-<role>`, so each role must also be a valid
  group name: `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 32 characters (no `_` or `.`). `nodekit check` fails and names
  a role that is not.
- `nodekit_users:read` and `nodekit_users:manage` are the kit's: they open user administration. A role set where no
  role holds either is valid, but then nobody can use user administration; `nodekit check` prints a notice naming
  the lines to add.
- A permission no method names grants nothing, and a method whose permission no role holds is refused to everyone.

## Steps

1. **A new permission** starts in the contract: name it on the method (the `add-rpc` skill), then run
   `go tool nodekit gen` for its constants.

2. **Edit `api/acl/roles.yaml`:** add the permission to the roles that need it, add or remove roles, or add a scope
   for tokens. A token scope should be coarse (`items.read`, not one per method).

3. **The edge manifest.** If `edge-tenant.yml` has a top-level `roles:` list (tenants with `sso` or `ldap`), keep it
   equal to the roles in `roles.yaml`: the platform creates one directory group `<name>-<role>` per entry, and a
   person outside every role group is refused. `go tool nodekit check` prints a notice naming a missing role.

4. **Test** the change through the chain in `api/internal/service/service_test.go`: a person holding the role can
   call, a person without it gets `permission_denied` (the `add-rpc` skill shows the helpers).

5. **People.** With `local`, an operator assigns the role on the running service with
   `<name>-api admin assign <username> <role>` (and `admin revoke` to take it away). With `sso` or `ldap`, the platform's
   owner puts the person in the group `<name>-<role>`; it takes effect at their next sign-in.

## Check

```sh
go tool nodekit check
go test -race ./...
scripts/edge-manifest-test.sh
```

All pass and `nodekit check` prints no notice about roles. After a deploy, `<name>-api admin roles` on the running
service lists each role with the permissions in the file.
