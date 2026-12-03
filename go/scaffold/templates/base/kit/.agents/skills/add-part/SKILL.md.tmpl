---
name: add-part
description: Add the UI or MCP part to an existing node-kit tenant with nodekit add, merge the manifest entries it prints into edge-tenant.yml, and bring the new part's checks to green. Use when a tenant generated without ui or mcp in nodekit.yaml's parts needs a web UI or MCP tools.
---

# Add a part

`nodekit.yaml`'s `parts` decide what a tenant has: `api` always, `ui` (a SvelteKit app on the kit's design system)
and `mcp` (the contract's marked RPCs as MCP tools). Adding a part later gives the same tree as generating with it
from the start.

## Rules

- `nodekit add` writes the part's kit-owned files and only creates tenant files that are absent; it never changes a
  file you own. It stops, changing nothing, when a kit-owned file was edited: undo that edit first.
- It never edits `edge-tenant.yml`. It prints the entries the part needs, and `nodekit check` fails until they are
  merged.
- Add one part per change, and never edit `parts` in `nodekit.yaml` by hand: `nodekit add` does it.

## Steps

1. **Add it** from the repository root, on a clean work tree:

   ```sh
   go tool nodekit add ui
   ```

   or `go tool nodekit add mcp`. It adds the part to `nodekit.yaml`, writes its files, regenerates code and prints
   `Merge into edge-tenant.yml; nodekit check fails until it holds these entries:` followed by YAML.

2. **Merge the printed entries** into `edge-tenant.yml` by hand, beside what is there (the `edge-manifest` skill):
   for `ui` the `ui` image, route and service; for `mcp` the `mcp` route on the API's MCP listener and, with `sso`,
   its OIDC client and the API's `MCP_OAUTH_*` settings.

3. **For `ui`:** write and commit the lockfile, which CI and the image install from:

   ```sh
   cd ui && pnpm install
   ```

   Screens are added with the `add-screen` skill; `ui/README.md` lists the UI's own tests.

4. **For `mcp`:** the RPCs already marked `option (nodekit.auth.v1.mcp_tool)` become tools at once (the generated
   `ListItems` is one). Mark more with the `add-mcp-tool` skill, and give a scope in `api/acl/roles.yaml` the
   permissions MCP clients need.

5. **Commit** `nodekit.yaml`, `nodekit.sum`, the new files, `gen/` and the manifest together.

## Check

```sh
go tool nodekit check
go test -race ./...
scripts/edge-manifest-test.sh
```

`nodekit check` prints `kit-owned files match nodekit.yaml` and the rest pass. For `ui`, also:

```sh
cd ui && pnpm check && pnpm test:e2e
```
