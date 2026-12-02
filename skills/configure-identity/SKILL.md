---
name: configure-identity
description: Choose and configure how people sign in to a node-kit tenant - local passwords, single sign-on through the edge platform's OpenID provider, or both - including AUTH_MODE, role groups, external_accounts, linking a local account, and what the platform must provide. Use when a tenant adds or changes sso, AUTH_MODE, roles for SSO users or who may get an account.
---

# Configure identity

A tenant's `nodekit.yaml` lists its identity sources in `identity`: `local` (passwords the API keeps) and `sso` (the
edge platform's OpenID provider). The list decides what is compiled in; the run-time setting `AUTH_MODE` chooses among
it. Files whose first line says `nodekit: generated, do not edit` belong to the kit; change only the files this skill
names.

## Choose the sources

| `identity` | `AUTH_MODE` values | Default | What people see |
|---|---|---|---|
| `[local]` | `local` | `local` | The password form |
| `[sso]` | `oidc` | `oidc` | The "Sign in with SSO" button only; no password change, user creation or password reset |
| `[local, sso]` | `local`, `oidc`, `both` | `both` | Both; `both` also offers linking on `/account` |

To add `sso` to an existing tenant: add it to `identity` in `nodekit.yaml`, run `go tool nodekit upgrade`, then merge
the manifest entries `go tool nodekit check` names into `edge-tenant.yml` (it is yours and never rewritten). With both
sources, the manifest declares the setting `auth_mode` and passes it to both services as `AUTH_MODE`.

## Roles come from groups

With `sso`, a person's roles are the provider's groups named `<tenant>-<role>` for a role in `api/acl/roles.yaml`;
every other group is ignored. So:

1. Every role must be a valid group name: `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 32 characters (no `_` or `.`).
   `go tool nodekit check` fails and names the role otherwise. Rename it in `roles.yaml` (and in the contracts'
   permissions only if they named it).
2. `edge-tenant.yml` lists every role under `roles` and sets `groups: true` on each `oidc` client; the platform then
   creates the groups and releases the `groups` claim. `nodekit check` prints a notice naming a missing one. If the
   tenant's `.agents/nodekit.md` says the vendored schema lacks the keys, add them by hand once the platform has them.
3. An operator puts people in the groups in the platform's directory, and also in the group named after the tenant:
   the provider admits nobody to the tenant without it.

Groups are read at each sign-in. After a change, every session and personal access token of that person keeps the
roles of their last sign-in until they sign in through the provider again, or until they are disabled in the tenant;
nothing syncs in the background. A sign-in whose groups give no role here is refused, and it clears the roles
recorded before. A sign-in or MCP token that carries no `groups` at all is refused and changes nothing: the
provider must release the claim (`groups: true` on the client). Disabling a user in the tenant refuses their sign-in whatever their groups.

## Who gets an account

`external_accounts` in `nodekit.yaml` (`provision`, the default, or `existing`) governs every external source, web
sign-in and MCP alike:

- `provision`: a person with no account gets one at first sign-in only if they hold at least one role group;
  otherwise the sign-in is refused and nothing is written. The username is the provider's `preferred_username`,
  lowercased; it must match the local username pattern. The platform's provider sends no username to MCP, so MCP
  never creates an account there: the person signs in once through the web app, or an operator runs
  `admin create-external`. A provider that puts `preferred_username` in the access token provisions on first MCP use.
- `existing`: only someone an operator created (`<tenant>-api admin create-external <username> --issuer <url>
  --subject <subject>`) or linked (`admin link`) may sign in.

A first sign-in whose username a local user already holds creates nothing. Under `AUTH_MODE=both` the login page
asks the person to sign in with their password and link single sign-on on `/account`; under `oidc` it asks them to
have an administrator run `admin link`. Linking on `/account` asks the provider for a fresh sign-in
(`prompt=login`, `max_age=1`) and attaches it to the signed-in user. From then on that user's roles come from the
groups only.

## Lock-out

The guard that refuses leaving nobody able to manage users counts a directory user as a manager when the groups of
their last sign-in gave a role with `nodekit_users:manage`. A sign-in is never refused for it: a manager who loses the
group stops counting at their next sign-in. Where nobody signs in with a password (`[sso]` alone, or
`AUTH_MODE=oidc`), a local user's assigned roles count for nothing, and `admin create` and `admin reset-password` are
refused. Recover by putting someone in the managing role's group, or with `admin enable` for a disabled manager.

## MCP

With `mcp` and `sso`, MCP clients use OAuth access tokens from the provider (`MCP_OAUTH_ISSUER`,
`MCP_OAUTH_RESOURCE`, the manifest's `mcp` client). A token must carry the tenant's scope and `groups`; the API's
protected-resource metadata lists both, so a client that reads it asks for them. Personal access tokens are accepted
beside them only with `MCP_ACCEPT_ACCESS_TOKENS=true`. `OIDC_ISSUER` and `MCP_OAUTH_ISSUER` must name the same issuer.
A person with no account gets 403 telling them to sign in once through the web app or ask an operator.

## Check

```sh
go tool nodekit check
go test ./...
cd ui && pnpm check && pnpm test:e2e
```

`pnpm test:e2e` starts a stub provider (`ui/e2e/stub-issuer.ts`) and signs in through it.
