---
name: configure-identity
description: Choose and configure how people sign in to a node-kit tenant - local passwords, single sign-on through the edge platform's OpenID provider, the platform's LDAP directory, or several - including AUTH_MODE, role groups, external_accounts, linking a local account, and what the platform must provide. Use when a tenant adds or changes sso or ldap, AUTH_MODE, roles for directory users or who may get an account.
---

# Configure identity

A tenant's `nodekit.yaml` lists its identity sources in `identity`: `local` (passwords the API keeps), `sso` (the
edge platform's OpenID provider) and `ldap` (passwords the platform's LDAP directory keeps). The list decides what is compiled in; the run-time setting `AUTH_MODE` chooses among
it. Files whose first line says `nodekit: generated, do not edit` belong to the kit; change only the files this skill
names.

## Choose the sources

| `identity` | `AUTH_MODE` values | Default | What people see |
|---|---|---|---|
| `[local]` | `local` | `local` | The password form |
| `[sso]` | `oidc` | `oidc` | The "Sign in with SSO" button only; no password change, user creation or password reset |
| `[local, sso]` | `local`, `oidc`, `both` | `both` | Both; `both` also offers linking on `/account` |
| `[ldap]` | `local` | `local` | The password form, proved by the directory; no password change, user creation or password reset |
| `[local, ldap]` | `local` | `local` | The password form: the local password first, then the directory's |

`AUTH_MODE` `local` means password sign-in, whichever password sources are compiled in; with `ldap` and `sso` the
modes are those of `[local, sso]`.

To add `sso` to an existing tenant: add it to `identity` in `nodekit.yaml`, run `go tool nodekit upgrade`, then merge
the manifest entries `go tool nodekit check` names into `edge-tenant.yml` (it is yours and never rewritten). With both
sources, the manifest declares the setting `auth_mode` and passes it to both services as `AUTH_MODE`.

## Steps

1. Choose the sources (the table above) and, with `sso` or `ldap`, who gets an account (`external_accounts`, below),
   and write them in `nodekit.yaml`. Ask the owner when they have not said which.
2. Run `go tool nodekit upgrade`: it rewrites the kit-owned files for the new sources.
3. Run `go tool nodekit check` and merge the manifest entries it names into `edge-tenant.yml` (the `edge-manifest`
   skill): the `auth_mode` setting with both kinds, `ldap: true`, `roles:` and `groups: true`.
4. With `sso` or `ldap`, make every role a valid group name (Roles come from groups, below).
5. Tell the platform's owner what only they can do: put people in the groups `<name>` and `<name>-<role>`, and with
   `ldap` add the tenant's directory link in the platform's registry.

## Sign-in through the directory (`ldap`)

The API proves a password by binding to the directory as the person, on a connection of its own, after finding the
one entry `uid=<username>` under `ou=people` as the tenant's service account. The platform sets `LDAP_URL`,
`LDAP_BASE_DN`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` (a secret) and `LDAP_CA_FILE`; the API refuses to start, naming the
setting, when one breaks the transport rule:

- `LDAP_URL` is `ldaps://<host>[:<port>]`, and the directory's certificate is verified against `LDAP_CA_FILE`, host name
  included. Nothing turns verification off.
- `ldap://` is accepted only to `localhost`, `127.x.y.z` or `[::1]`, as written (tests). StartTLS is never used: the
  platform's directory refuses it.

The service account can read every person and every group in the directory, not only this tenant's (it changes
nothing); treat `LDAP_BIND_PASSWORD` accordingly; its own entry is never taken for a person. Membership in the
tenant's group is read before the person is bound as: someone outside it gets the wrong-password answer, right
password or not, and an account linked to them loses its roles (with nothing linked, nothing is written). An entry
without `memberOf` reads as outside the group: right for the platform's directory, whose service account sees
`memberOf`; on a directory that hides it, every sign-in is refused and linked accounts lose their roles. Wrong password, unknown username, a username held by
several entries and a person outside the tenant all get the same answer, never sooner than 500 ms after the attempt
began: the floor hides how long the directory took (an unknown name costs one bind fewer), not a directory slower than
that. A directory that cannot answer (down, a TLS failure, the service account refused, a failed read) is not "no
groups": sign-in is refused with "sign-in is unavailable", distinct from a wrong password, nothing is recorded or
cleared, existing sessions run to their expiry, and the API logs `sessionsvc: directory unavailable` with the kit's
reason and the kind of failure, never the directory's text. Failed attempts are limited per address and username as for
local passwords; an attempt leaves the count only when no password was checked for it (with `[local, ldap]` the local
one always is). Each refused sign-in is audited with the attempted username, its first 64 bytes escaped, so a password
typed into the username field is recorded; a throttled key is audited once per minute.

With `[local, ldap]` the local password is tried first. A directory person whose username a local user holds creates
nothing until an operator links them: `<tenant>-api admin link <username> --issuer ldap --subject <entryUUID>` (the
directory's issuer is `ldap`, the subject the person's `entryUUID`).

`edge-tenant.yml` sets the top-level `ldap: true` and nothing else for the directory: the platform gives the service
keyed `api` its account and sets the five `LDAP_*` settings itself (the CA at `/etc/ssl/ldap-ca.pem`), and refuses a
manifest that sets one or mounts that file. After adding `ldap` to an existing tenant, `go tool nodekit check` fails
until `ldap: true` is merged into `edge-tenant.yml`. The platform's owner adds the tenant's directory link in the
platform's registry.

## Roles come from groups

With `sso` or `ldap`, a person's roles are the provider's groups named `<tenant>-<role>` for a role in `api/acl/roles.yaml`;
every other group is ignored. So:

1. Every role must be a valid group name: `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, at most 32 characters (no `_` or `.`).
   `go tool nodekit check` fails and names the role otherwise. Rename it in `roles.yaml` (and in the contracts'
   permissions only if they named it).
2. `edge-tenant.yml` lists every role under `roles` and, with `sso`, sets `groups: true` on each `oidc` client; the
   platform then creates the groups and releases the `groups` claim. `nodekit check` prints a notice naming a missing one. If the
   tenant's `.agents/nodekit.md` says the vendored schema lacks the keys, add them by hand once the platform has them.
3. An operator puts people in the groups in the platform's directory, and also in the group named after the tenant:
   the provider admits nobody to the tenant without it, and with `ldap` the kit counts no role group without it.

Groups are read at each sign-in (with `ldap`, by the service account from the person's `memberOf`). Sessions are never
refreshed from the directory or the provider, so no API call reaches either. After a change, every session and
personal access token of that person keeps the roles of their last sign-in until they try to sign in again, or until
they are disabled in the tenant; nothing syncs in the background. A person removed from the directory keeps working
sessions and tokens until then. A sign-in whose groups give no role here is refused, and it clears the roles
recorded before. A sign-in or MCP token that carries no `groups` at all is refused and changes nothing: the
provider must release the claim (`groups: true` on the client). Disabling a user in the tenant refuses their sign-in whatever their groups.

## Who gets an account

`external_accounts` in `nodekit.yaml` (`provision`, the default, or `existing`) governs every external source, web
sign-in and MCP alike:

- `provision`: a person with no account gets one at first sign-in only if they hold at least one role group;
  otherwise the sign-in is refused and nothing is written. The username is the provider's `preferred_username`,
  lowercased (with `ldap`, the entry's `uid`); it must match the local username pattern. The platform's provider sends no username to MCP, so MCP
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
group stops counting at their next sign-in. Where nobody signs in with a local password (no `local` source, or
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

`pnpm test:e2e` starts a stub provider (`ui/e2e/stub-issuer.ts`) and signs in through it; with `ldap`, `scripts/ui-e2e.sh`
starts a throwaway directory from the platform's image (`scripts/directory.sh`, Docker), signs people in through it,
then stops it to check the "sign-in is unavailable" answer.
