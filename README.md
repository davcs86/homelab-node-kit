# homelab-node-kit

Shared libraries and tooling for the small Go services that run on the homelab edge.

| Path | What it is |
|---|---|
| `proto/nodekit/auth/v1/options.proto` | Options every RPC carries: `access` (a permission, `public`, `service`, or `authenticated` for any signed-in user; `resource_type` marks a list method), `mcp_tool`, and the `resource` field option |
| `go/` | The Go module `github.com/davcs86/homelab-node-kit/go` |
| `go/cmd/protoc-gen-nodekit/` | Protobuf plugin that writes `permissions.gen.go` (which embeds the tool list as `MCPTools`), `permissions.gen.ts` and `mcp_tools.gen.json` per package; a tool's input schema states the protovalidate bounds, sizes, choices and oneof exclusivity it can; with `emit=ts`, only `permissions.gen.ts` |
| `go/rpc/` | The Connect interceptor chain: every call is authenticated, validated and authorized against the generated access table, and logged as one JSON line; `TLSConfig` sets up mutual TLS 1.3 on a standard `http.Server` and `http.Client` (key pair re-read when a file's modification time or size changes, a pair outside its validity never replacing the last good one; CAFile is read once: rotating the CA needs a restart), and its `PeerAuthenticator` makes a peer whose one DNS SAN in `AllowedPeers` (lowercase DNS names, checked at start) matches a service principal of that name, never the internal one; `service_auth: mtls` is refused until the home-VM kind exists |
| `go/principal/`, `go/acl/` | The caller type; `roles.yaml` (roles, scopes, service permissions) and its generated role migration, assignments, per-resource grants, and the `Authorizer` the chain asks, read from the database on every call |
| `go/identity/`, `go/session/` | Identity sources (`identity/local/`: argon2id passwords) and user lookup by `(issuer, subject)`; sessions and personal access tokens stored as SHA-256 hashes; the session authenticator accepts a session only beside the internal token (`rpc.InternalTokenAuthenticator`, the one source of the internal service principal) |
| `go/identity/sessionsvc/` | `nodekit.identity.v1.SessionService`, which every tenant's API serves: `SignIn` and `SignOut` for the internal caller (the UI server), `WhoAmI` and `ChangePassword` for any signed-in user; failed sign-ins are limited per client address and per username |
| `go/identity/adminsvc/` | `nodekit.identity.v1.AdminService` (users and roles, behind `nodekit_users:read` and `nodekit_users:manage`) and `AccessTokenService` (a signed-in user's own tokens); mutations need a session, never a service or an access token, and write one audit line each |
| `go/useradmin/` | The user-administration operations the admin CLI and `AdminService` share; a disable or role revocation that would leave no enabled user holding `nodekit_users:manage` is refused |
| `go/admincli/` | The `admin` verbs: `create`, `list`, `disable`, `enable`, `reset-password`, `assign`, `revoke`, `grant`, `ungrant`, `token create`, `create-external` and `link` (a user whose roles come from an external issuer's groups); passwords on stdin only |
| `go/mcp/` | MCP: the RPCs marked `mcp_tool` served over Streamable HTTP (official Go SDK), each call dispatched in process as a Connect call through a chain whose rules hold the tool methods only; the listener's guard (401, 403, 503) with personal access tokens (`PATVerifier`) or OAuth access tokens (`OAuthVerifier`: RS256 `at+jwt`, exact issuer and audience, a required scope, JWKS from the issuer's discovery document, roles from `groups` or userinfo, protected-resource metadata) |
| `go/store/`, `go/migrate/` | The database: SQLite as one writer and a read-only pool (`store/sqlite/`), or PostgreSQL as one small pool that works through PgBouncer's transaction mode (`store/postgres/`, imported by a service that uses it; for a host that is not a loopback address or a Unix socket it accepts only `sslmode=verify-full`, and `verify-ca` with a CA file, and refuses `disable`, `allow`, `prefer` and `require`, so every remote server must prove who it is; use `verify-full` with `sslrootcert` naming the CA file and connect by a name in the server's certificate, since an IP address needs `verify-ca` or a certificate listing it; `verify-ca` checks no name, so without a CA file it would trust any publicly issued certificate and is refused; pgx treats `require` with a CA file as `verify-ca`, which is accepted; a CA file found through `PGSSLROOTCERT` or at `~/.postgresql/root.crt` counts as `sslrootcert`; `sslrootcert=system` means `verify-full` against the system's trust store, only for a server whose certificate a public CA issued; rotating the CA means a new file and a restart of each service); `store/storetest/` gives a test a new database of either. The runner applies numbered SQL files from independent streams, each with its own version row; `migrate/kit/` is the kit's own stream, in both dialects, run before the tenant's |
| `go/app/`, `go/config/`, `go/health/` | Entry point (`serve`, `admin`, `migrate`; a server with a `TLSConfig` is served over TLS), environment loading, `/healthz` |
| `go/internal/refsvc/` | Reference service the kit's own tests run against, served in memory; its generated code is committed under `gen/` |
| `codegen/Dockerfile` | The codegen image: buf and every plugin, pinned once (`protoc-gen-es` by `codegen/package-lock.json`) |
| `go/cmd/nodekit/`, `go/scaffold/` | The scaffolder: `nodekit new`, `add`, `check`, `upgrade`, `gen`; templates under `go/scaffold/templates/`, the edge manifest schema vendored under `go/scaffold/edgeschema/` |
| `ui/packages/node-kit-server/` | `@hom3lab/node-kit-server`, the SvelteKit server side of a tenant UI: environment, origin check, session cookie, the typed Connect client, sign-in and health routes; its generated code is committed under `src/gen/` |
| `testdata/configs/` | The covering set of `nodekit.yaml` files that CI generates tenants from |
| `testdata/session-tokens.json` | Valid and invalid session tokens; `go/session` and `node-kit-server` are both tested against it |
| `scripts/generated-ui-smoke.sh` | Kit CI only: builds and tests a throwaway generated copy's UI against this checkout's packed UI packages (it rewrites that copy's `ui/package.json`); `--legacy-roles` first strips user administration and scopes from its `roles.yaml` and requires those tests to skip; refuses a git work tree, as `scripts/generated-ui-smoke-test.sh` checks |
| `skills/` | The agent skills of spec 6.11: `setup-tenant`, `add-rpc`, `add-role-or-permission`, `add-migration`, `add-mcp-tool`, `add-screen`, `add-part`, `configure-identity`, `edge-manifest`, `release`; each says when to use it, the commands to run and the check that proves the work. `nodekit` vendors them into a tenant's `.agents/skills/` as kit-owned files (`.claude/skills` links there), from copies under `go/scaffold/templates/base/kit/.agents/skills/` that a test holds equal; `go/scaffold/skills_test.go` resolves every command one cites against `nodekit` and the covering set's generated repositories |
| `.github/workflows/release.yml`, `scripts/release.sh` | Run by hand with a version on `main` after green CI: pushes the codegen image, publishes both npm packages by trusted publishing, then tags `vX.Y.Z` and `go/vX.Y.Z`. Resumable on its commit: each step skips an artefact this commit already published and refuses one of another commit (`scripts/release-test.sh` checks those decisions against fakes). It refuses until every configuration of the full cross product of `nodekit.yaml` choices (`nodekit cross-product count`, 416 today) has been generated and passed `.github/workflows/generate.yml`, the job `ci.yml` also runs per covering configuration; two 256-job shards, so a count outside 257–512 stops the plan |

A method without an `access` option fails code generation.

## Tests

```sh
cd go
gofmt -l .
go vet ./...
go test -race ./...
```

The kit's suites run once per driver (`internal/kittest`). The PostgreSQL pass needs a server whose role may create
databases, named by `NODEKIT_TEST_POSTGRES` (a connection string); unset, it is skipped and says so, and under CI
(`CI` set) it fails instead.

The scaffold tests generate and test real tenant repositories: they need `buf`, `protoc-gen-go`,
`protoc-gen-connect-go` and `protoc-gen-es` on `PATH` at the versions in `codegen/Dockerfile` (`protoc-gen-es`:
`npm ci --prefix codegen`, then `codegen/node_modules/.bin`), and network access for Go modules and the
protovalidate dependency.

The UI packages (from `ui/`, Node 24 and pnpm):

```sh
pnpm install --frozen-lockfile
pnpm check && pnpm lint && pnpm test && pnpm build
```

## Generating a tenant

```sh
go -C go run ./cmd/nodekit new --config ../testdata/configs/api-local.yaml --kit-path "$PWD/go" /tmp/reports
```

`nodekit.yaml` names the tenant's `repository` (for example `github.com/<owner>/<name>`, also its Go module path
unless `module` is given) and `image.registry` (for example `ghcr.io/<owner>`; the API image is
`<registry>/<name>-api`, the UI image `<registry>/<name>-ui`). `--kit-path` points the tenant's `go.mod` at this checkout until the kit is released. `nodekit new` ends by running
`nodekit gen`, which uses the codegen image `ghcr.io/davcs86/homelab-node-kit/codegen:<kit>`; set
`NODEKIT_CODEGEN=local` to use `buf` and the plugins on `PATH` instead. Inside a tenant the scaffolder runs as
`go tool nodekit`, pinned by the tenant's `go.mod`. Files whose first line (second after a shebang or a front matter's opening `---`, as in
a vendored skill) is `nodekit: generated, do not edit` belong to the kit; `nodekit.sum` records them, and `add` and `upgrade` refuse to
run when one was edited. Every other file, including `edge-tenant.yml` and `AGENTS.md`, is written once and never touched again; the kit's
rules for agents live in the kit-owned `.agents/nodekit.md`, and its skills in the kit-owned `.agents/skills/`. `add` prints the manifest entries a new part needs, and
`check` fails until `edge-tenant.yml` holds the entries of every configured part. A generated API serves
the kit's `SessionService`, `AdminService` and `AccessTokenService` beside its own service, through the same chain; `AUTH_MODE` decides whether password
sign-in is open.

`identity` lists the sources compiled in: `local` (passwords), `sso` (the platform's OpenID provider) and `ldap` (the
platform's LDAP directory). One run-time setting, `AUTH_MODE`, chooses among them, with the owner's apps' values:
`local` (password sign-in: local passwords, the directory's, or the local password first and then the directory's),
`oidc` and, with both kinds, `both` (the default with both; otherwise the one kind's mode). With `sso`, the UI server is the relying party
(`@hom3lab/node-kit-server`'s `createOidcFlow`, routes `/auth/login`, `/auth/callback` and `/auth/link`) and hands the
person it proved to the API's service-only `CreateOIDCSession`; the login page shows the password form, the SSO button
or both. `identity: [sso]` alone generates no password form, password change, user creation or password reset; the
admin CLI still disables users and links identities. Roles come from the provider's groups `<tenant>-<role>`, re-read
at every sign-in through it; a change reaches every session of that person at their next sign-in, and nothing syncs
in the background. With a directory source (`sso`), `nodekit check` refuses a role in `api/acl/roles.yaml` that the
platform would refuse as a group name: it must match the tenant-name pattern and be at most 32 characters.

With `ldap`, the API proves a password by binding to the directory as the person (`go/identity/ldap`), after finding
their one entry `uid=<username>` under `ou=people` as the tenant's read-only service account, which also reads their
`memberOf`. The platform sets `LDAP_URL`, `LDAP_BASE_DN`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` and `LDAP_CA_FILE`.
Transport: `ldaps://` only, the certificate verified against `LDAP_CA_FILE` with its host name and no way to skip it;
`ldap://` only to `localhost`, `127.x.y.z` or `[::1]` as written (tests); no StartTLS; anything else stops the API at
start-up, naming the setting. The service account can read every person and group in the directory, not only this
tenant's. Roles map from `<tenant>-<role>` groups exactly as for single sign-on, counted only for a member of the group
named after the tenant, and the person is admitted through the same decision (`useradmin.Admin.Admit`), so
`external_accounts`, the lock-out guard, disabled users and auditing behave alike; the identity is (`ldap`, the
person's `entryUUID`). Membership in the tenant's group is read before any bind: a person outside it is never bound
as, gets the wrong-password answer whether the password is right or not, and an account linked to them loses its
roles (audit outcome `not_in_tenant`); with nothing linked, that path only reads. An entry without `memberOf` reads as
outside the group: right for the platform's directory, whose service account sees `memberOf`, but on a directory that
hides it every sign-in is refused and linked accounts lose their roles. The service account's own entry is never taken
for a person, however `LDAP_BIND_DN` spells it (its `entryUUID`, read through the service bind at first use, or else
its `uid` against the bind DN's first value): while that id is unread, or on a directory without one, a person whose
`uid` equals the first value of `LDAP_BIND_DN` is refused; on the platform's directory only the service entry matches. A wrong password,
an unknown username, a username several entries hold and a person outside the tenant get one answer, never sooner than
500 ms after the attempt began, the store's work for an outsider included. The floor hides how long the decision took (an unknown name is answered
without a second bind); it does not hide a directory slower than 500 ms, nor the answer itself, which other limits
bound: 5 failures per minute per address and per username. A directory that cannot answer gets a distinct "sign-in is
unavailable" (Connect `unavailable`), changes nothing, and is logged (WARN) with the kit's reason and the kind of
failure, never the directory's own text; a sign-in the client cancels is only audited and logged at INFO. The attempt leaves the failure count only when no password was checked for it.
Every refused sign-in is audited with the attempted username (its first 64 bytes, escaped), so a password typed into
the username field is recorded; a throttled username or address is audited once per minute. Each directory operation has a 5 s limit (dial, bind, search), each sign-in holds at most one
connection at a time, and at most 8 sign-ins use the directory at once (others wait up to 5 s, then get the
unavailable answer). Sessions are not refreshed: roles change at the next sign-in attempt, as for single sign-on, and
no API call reaches the directory; a person removed from the directory keeps their sessions and access tokens until
then. `scripts/ldap-integration-test.sh` runs the source against the platform's pinned image
(`lldap/lldap:v0.6.3-alpine-rootless`, digest in `go/scaffold/render.go`), which an LDAP tenant's smoke and end-to-end
scripts also start through its `scripts/directory.sh`.

### What this needs from the platform

- Role groups and the `groups` claim (homelab-edge pull request #189, merge commit `bf8e5f1`): a manifest's top-level
  `roles` makes the platform create one directory group `<tenant>-<role>` per role, and `groups: true` on an `oidc`
  client releases the `groups` claim to that client (a web client in its ID token and userinfo, an MCP client in its
  access token only). The vendored schema (`go/scaffold/edgeschema/`, `SOURCE` names the commit) decides whether a
  generated manifest carries them: since `bf8e5f1` an SSO tenant's `edge-tenant.yml` lists every role of its role set and
  asks for `groups` on its web and MCP clients. Generated against a schema without them, it carries neither and its
  `.agents/nodekit.md` says what to add by hand. `nodekit check` prints a notice, without failing, when the schema
  supports the keys and the tenant's own `edge-tenant.yml` lacks them.
- The access group: the platform's provider admits a person to a tenant's clients only when they are in the group
  named after the tenant. The kit does nothing about it; without a role group as well, the kit refuses the person.
- The directory account (`ldap`, homelab-edge `09ce0ce`, the vendored schema's commit): an LDAP tenant's
  `edge-tenant.yml` sets the top-level `ldap: true` and nothing else for the directory. The platform then gives the
  service keyed `api` its read-only account and sets `LDAP_URL`, `LDAP_BASE_DN`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`
  and `LDAP_CA_FILE` itself (the CA at `/etc/ssl/ldap-ca.pem`); it refuses a manifest that sets one of them or mounts
  that file, and so do `nodekit check` and the manifest test. `nodekit check` fails until the tenant's manifest holds
  `ldap: true`. The platform's owner adds the tenant's directory link in the platform's registry.
- What the platform refuses, `nodekit` refuses first where the tenant's own files show it (`go/scaffold/edgerules.go`,
  read from the platform's model at the vendored commit; a test fails when another schema is vendored without
  re-reading it): a tenant named after the platform's core (`edge`, `headscale`, `caddy`, `gatus`, `ntfy`, `lldap`,
  `authelia`, `default`) or a word YAML does not read as a string (`null`, `true`, `false`, `yes`, `no`, `on`, `off`);
  a URL path outside letters, digits and `. _ ~ / -` (a rate limit's `paths` may add `*`); a declared `pattern` over 256
  characters, with `{,` or an inline flag group, or with a repeated group holding an alternation or a variably counted
  atom. Only the platform can check what depends on its instance: another tenant's names and those derived from
  them (OIDC client ids, probe names, secret keys, volumes, the directory account, groups), hostnames, host ports,
  subnets, rate-limit zones, the registry entry and its links, image pins, secret values, and how long a pattern
  takes to match. For patterns `nodekit` applies only the platform's early shape rules; the platform's guarantee is
  its one-second limit on each match, which only it applies.
- The `groups` scope for MCP: an MCP client must ask for `groups`; the API's protected-resource metadata and its
  challenge list it beside the tenant's scope, and a token without it is refused.

With `ui` in `parts` (`nodekit new`, or `nodekit add ui` later), the tenant gets a SvelteKit app in `ui/` on
`@hom3lab/node-kit-server` and `@hom3lab/node-kit-ui`, pinned in `ui/package.json` at the kit version (`check`
holds them there, `upgrade` moves them): sign-in, sign-out, account and home pages, user administration (`/admin/users`, `/admin/roles`, shown to holders
of `nodekit_users:read`) and the person's access tokens (`/account/tokens`), `/healthz` and `/healthz/api`,
its end-to-end and visual-test setup (`scripts/ui-e2e.sh`), an image (`ui/Dockerfile`, `scripts/ui-smoke.sh`),
TypeScript for the tenant's contracts in `ui/src/lib/gen/`, and the manifest's `ui` image, route and service. The
UI is the only routed service; the API stays unpublished. `ui/pnpm-lock.yaml` is the tenant's, written by its first
`pnpm install`; `ui/README.md` lists a tenant's first-run steps. A tenant runs its UI tests from `ui/` with
`pnpm check` and `pnpm test:e2e`, against the published packages. Upgrading to a kit whose packages name the
cookies `__Host-<app>_session` and `__Host-<app>_oidc` (they were `__Secure-`) signs everyone out once: the browser's
old cookie is no longer read.

With `mcp` in `parts`, the API serves a second listener on `:8081` with `/mcp` only, and the manifest routes it
(`routes.mcp`, `kind: mcp`, a 1 MiB body limit equal to the listener's cap); `:8080` stays unrouted. Its tools are
the contract's methods marked `mcp_tool` (the sample `ListItems` is one), each a call through the same chain to the
same service method. Without `sso` among the identity sources the listener accepts personal access tokens only;
with `sso` OAuth access tokens from `MCP_OAUTH_ISSUER` for `MCP_OAUTH_RESOURCE`, and personal access tokens too only
with `MCP_ACCEPT_ACCESS_TOKENS=true`. An OAuth token must carry the tenant's scope and `groups`: the
protected-resource metadata's `scopes_supported` and the `insufficient_scope` challenge name both, so a client that
discovers its scopes asks for `groups`. Groups come from the access token; userinfo is asked only for a token
granted `openid`, which an MCP client at the platform's provider never is. A token granted `groups` that carries no
`groups` claim (or `null`) gets the no-account 403, not `insufficient_scope`, which would only send the client to
authorize again; it records nothing, and the API logs it with the reason `no_groups`, apart from `no_account`. A
present claim, even an empty one, decides. Web sign-in follows the same
rule: with no `groups` from the ID token or userinfo the UI server refuses (reason `no_groups`) without asking
the API.

`external_accounts` in `nodekit.yaml` (`provision`, the default, or `existing`) becomes the API's
`EXTERNAL_ACCOUNTS` default and governs every external identity source (SSO sign-in and OAuth on MCP), through one
decision (`useradmin.Admin.Admit`). The issuer's groups map to roles only when named `<tenant>-<role>` for a role in
`api/acl/roles.yaml`; every other group is ignored. With `provision`, a person the issuer vouches for whose
(issuer, subject) no user holds gets a user only when they hold at least one such group: named by
`preferred_username`, with no password. The name is lowercased and must then match the local username pattern
(`identity.UsernamePattern`). No role group, a missing or non-matching name, or a name a user already has is
refused and nothing is written. With `existing`, an operator creates such users with `admin create-external` or
links an existing one with `admin link`. A disabled user is refused in both modes, whatever the issuer says.

Trust under `provision`: any person the configured issuer puts in one of the tenant's role groups creates an
account at their first sign-in that names them, and the kit applies no cap or rate limit to that. A tenant that does
not accept this sets `existing`. The platform's provider names nobody in an MCP access token (no
`preferred_username`, and no userinfo without `openid`), so there MCP never creates an account: a person signs in once
through the web app, or an operator runs `admin create-external`; until then MCP answers 403 with that remedy. Every
no-account refusal (unknown, disabled, or holding no role group) shares that body; other refusals have their own. A provider that puts `preferred_username` in the access token provisions on first MCP
use. `OIDC_ISSUER` and `MCP_OAUTH_ISSUER` must name the same issuer (users are found by issuer and subject); a
generated API refuses to start otherwise.

A user with an external identity gets roles from the issuer's groups only; assigned roles are ignored
(`acl.UserRoles`). A sign-in through the issuer records the roles its groups map to then, and that user's
sessions and access tokens read them on every call; an OAuth token on MCP carries its own groups and records
none, except for a user it creates. A person removed from a role group keeps the recorded roles in their open
sessions and personal access tokens until their next sign-in through the issuer, or until they are disabled here. A
sign-in (web or MCP) whose groups give no role is refused, and it first clears the roles recorded before.
Where nobody signs in with a password (`identity: [sso]`, or `AUTH_MODE=oidc`), the lock-out guard counts directory
users only, and the admin CLI refuses `create` and `reset-password`, naming why. `admin link` keeps the user's local password, sessions and access tokens, and changes no row but
`identities`: until the user next signs in through the issuer they hold no role.

## Code generation

Through the codegen image, from the repository root:

```sh
docker build -f codegen/Dockerfile -t nodekit-codegen .
run() { docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/workspace" nodekit-codegen "$@"; }
run lint
rm -rf go/gen go/internal/refsvc/gen ui/packages/node-kit-server/src/gen && run generate
```

Without Docker, install buf and the plugins at the versions in `codegen/Dockerfile`, put them,
`go install ./cmd/protoc-gen-nodekit` (from `go/`) and `codegen/node_modules/.bin` (after
`npm ci --prefix codegen`, Node 24) on `PATH`, and run `buf lint` and `buf generate`.

Generated code is committed; CI regenerates it and fails on any difference.

## License

MIT, see `LICENSE`.
