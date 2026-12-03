---
name: edge-manifest
description: Edit a node-kit tenant's edge-tenant.yml - the manifest the edge platform runs the tenant from - and prove it with the contract test against the platform's schema and nodekit check. Use when a tenant changes what it asks of the platform - images, secrets, settings, routes, OIDC clients, roles, resources - or after nodekit add or a new identity source prints entries to merge.
---

# Edit the edge manifest

`edge-tenant.yml` tells the edge platform what the tenant is and needs: its images, services and their
environment, secrets, settings, routes, OIDC clients, role groups and backups. It is the tenant's file: nodekit
writes it once and never rewrites it. The platform's owner copies it into the platform when registering or
updating the tenant; the platform decides where it runs and under which host names.

## Rules

- Values are data. Reference what the platform provides with `${...}`: `${secret.<key>}`, `${setting.<key>}`,
  `${route.<key>.origin}`, `${service.<key>.host}`, `${oidc.<client>.id}` and `${oidc.<client>.secret}`,
  `${platform.sso_issuer}`. Never write a host name, an address or a secret value.
- Every service has a `mem_limit`. Host ports, host paths, capabilities and running as root cannot be written.
- A secret the tenant generates is `{source: generated, kind: token}` with the `min_length` (and `pattern`) the
  service checks at start; one the platform's owner supplies is `{source: owner, type: string}`.
- The API's internal listener (`:8080`) is never routed. Only the UI and, with `mcp`, the API's MCP listener are.
- A declared `pattern` must read alike in the platform's regular expressions and in JavaScript: no inline flags, no
  `{,`, at most 256 characters, and no repeated group holding an alternation or a variable count; nodekit names a
  pattern the platform would refuse.
- With `ldap: true` the platform sets every `LDAP_*` setting on the service keyed `api` and mounts the directory's
  CA itself: the manifest must not set or mount them.
- With `sso` or `ldap`, `roles:` lists every role in `api/acl/roles.yaml` (the `add-role-or-permission` skill).

## Steps

1. **Edit `edge-tenant.yml`.** When `nodekit add` or `nodekit check` printed entries, merge them in as printed,
   beside what is there. For a new setting, declare it under `settings:` and pass it to the service that reads it:

   ```yaml
   settings:
     page_size: {type: integer, default: 50}
   services:
     api:
       env:
         PAGE_SIZE: "${setting.page_size}"
   ```

2. **Make the service read it** with the same name and bounds the manifest declares, and test that it refuses a
   value outside them at start.

3. **Validate** against the platform's schema, which nodekit vendors at the version the kit pins:
   `scripts/edge-manifest-test.sh` (it runs `go tool nodekit check --manifest`).

4. **Hand it over.** A change to the manifest reaches the platform only when its owner copies it into the
   platform's repository and deploys; say in the pull request what changed and what the owner must supply (a new
   owner secret, a new route's zone and host name).

## Check

```sh
scripts/edge-manifest-test.sh
go tool nodekit check
```

The first prints `edge-tenant.yml passes the edge platform's schema`; the second prints
`kit-owned files match nodekit.yaml`, meaning the manifest holds every entry the configured parts need.
