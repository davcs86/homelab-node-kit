---
name: setup-tenant
description: Start a node-kit tenant repository - fill nodekit.yaml, run the nodekit scaffolder, check what it generated and make the first commit. Use when a repository holds no generated tenant yet, for example one just created from the tenant template or an empty one.
---

# Set up a tenant

`nodekit` generates a whole tenant (contracts, API, optional UI and MCP, CI, the edge manifest) from one answers
file, `nodekit.yaml`. Files whose first line says `nodekit: generated, do not edit` belong to the kit; everything else
is written once and is the tenant's.

You need Go, Docker (code generation runs in the kit's codegen image) and, with the `ui` part, Node 24 and pnpm
(`corepack enable`).

## Steps

1. **Fill `nodekit.yaml`** at the repository root. Ask the owner for every value they have not stated; never guess
   a name, repository or registry.

   ```yaml
   kit: v1.4.0                           # the kit version; every kit artifact is used at this one
   name: reports                         # the tenant's name
   repository: github.com/<owner>/<repo> # also the Go module path, unless module: is given
   image: {registry: ghcr.io/<owner>}    # images <registry>/<name>-api and <registry>/<name>-ui
   parts: [api, ui, mcp]                 # api always; ui and mcp optional
   store: sqlite                         # sqlite | postgres
   identity: [local]                     # non-empty subset of local, sso, ldap
   acl: {resource_grants: false}         # true adds per-resource grants to roles
   service_auth: token
   exposure: private                     # private | public: the zone the manifest suggests
   external_accounts: provision          # provision | existing: who an external identity source may create
   ```

   `name` is lowercase letters, digits and single hyphens, at most 32 characters. It names the API binary
   (`<name>-api`), the proto package (`proto/<pkg>/v1/`, `<pkg>` being the name with `_` for `-`) and, with `sso` or `ldap`, the directory
   groups (`<name>` and `<name>-<role>`). `nodekit` refuses a name the edge platform reserves and says why. The
   `configure-identity` skill helps choose `identity`.

2. **Generate.** From the repository root, with `<version>` equal to `kit:`:

   ```sh
   go run github.com/davcs86/homelab-node-kit/go/cmd/nodekit@<version> new
   ```

   It reads `./nodekit.yaml`, writes the tree, runs code generation and tidies `go.mod`. It refuses to write over any
   file it generates and names each one that exists (for example `AGENTS.md` or `CLAUDE.md` from a template): move
   those aside, run it again, then copy your own rules back into the generated `AGENTS.md`. From now on the
   scaffolder runs as `go tool nodekit`, pinned by `go.mod`.

3. **The UI's lockfile** (with `ui`): CI and the image install with `--frozen-lockfile`, so write it now and commit it.

   ```sh
   cd ui && pnpm install
   ```

4. **Names.** The generated contract is an example: an `items` resource with `item:read` and `item:write`, and the
   roles `admin` and `member` in `api/acl/roles.yaml`. Rename it to the tenant's own resource now, with the `add-rpc`,
   `add-migration` and `add-role-or-permission` skills, or keep it. Before the first merge `0001_items.sql` may still
   change; after it, never.

5. **First commit.**

   ```sh
   git add --all
   git commit -m "Generate the tenant from nodekit.yaml"
   ```

6. **The first administrator,** once the platform runs the tenant: with `local` in `identity`, run
   `<name>-api admin create <username> --role admin` on the running service (the password on stdin). With only `sso`
   or `ldap`, the first person to sign in holding the groups `<name>` and `<name>-admin` is the administrator. No
   migration and no code ever creates a user.

## Check

```sh
go tool nodekit check
gofmt -l .
go vet ./...
go test -race ./...
scripts/edge-manifest-test.sh
```

`gofmt -l .` prints nothing and the rest pass. With `ui`, also:

```sh
cd ui && pnpm check && pnpm test:e2e
```

Then push: the repository's CI (contracts, API, UI, image and smoke test) is green.
