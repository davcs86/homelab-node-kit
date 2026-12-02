# homelab-node-kit

Shared libraries and tooling for the small Go services that run on the homelab edge.

| Path | What it is |
|---|---|
| `proto/nodekit/auth/v1/options.proto` | Options every RPC carries: `access` (a permission, `public` or `service`; `resource_type` marks a list method), `mcp_tool`, and the `resource` field option |
| `go/` | The Go module `github.com/davcs86/homelab-node-kit/go` |
| `go/cmd/protoc-gen-nodekit/` | Protobuf plugin that writes `permissions.gen.go`, `permissions.gen.ts` and `mcp_tools.gen.json` per package |
| `go/rpc/` | The Connect interceptor chain: every call is authenticated, validated and authorized against the generated access table, and logged as one JSON line |
| `go/principal/`, `go/acl/` | The caller type; `roles.yaml` (roles, scopes, service permissions) and its generated role migration, assignments, per-resource grants, and the `Authorizer` the chain asks, read from the database on every call |
| `go/identity/`, `go/session/` | Identity sources (`identity/local/`: argon2id passwords) and user lookup by `(issuer, subject)`; sessions and personal access tokens stored as SHA-256 hashes; the session authenticator accepts a session only beside the internal token (`rpc.InternalTokenAuthenticator`, the one source of the internal service principal) |
| `go/admincli/` | The `admin` verbs: `create`, `list`, `disable`, `enable`, `reset-password`, `assign`, `revoke`, `grant`, `ungrant`, `token create`; passwords on stdin only |
| `go/store/`, `go/migrate/` | The database as one writer and a read-only pool (SQLite under `store/sqlite/`), and the runner that applies numbered SQL files from independent streams, each with its own version row; `migrate/kit/` is the kit's own stream, run before the tenant's |
| `go/app/`, `go/config/`, `go/health/` | Entry point (`serve`, `admin`, `migrate`), environment loading, `/healthz` |
| `go/internal/refsvc/` | Reference service the kit's own tests run against, served in memory; its generated code is committed under `gen/` |
| `codegen/Dockerfile` | The codegen image: buf and every plugin, pinned once |

A method without an `access` option fails code generation.

## Tests

```sh
cd go
gofmt -l .
go vet ./...
go test -race ./...
```

## Code generation

Through the codegen image, from the repository root:

```sh
docker build -f codegen/Dockerfile -t nodekit-codegen .
run() { docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/workspace" nodekit-codegen "$@"; }
run lint
rm -rf go/gen go/internal/refsvc/gen && run generate
```

Without Docker, install buf and the plugins at the versions in `codegen/Dockerfile`, put them and
`go install ./cmd/protoc-gen-nodekit` (from `go/`) on `PATH`, and run `buf lint` and `buf generate`.

Generated code is committed; CI regenerates it and fails on any difference.

## License

MIT, see `LICENSE`.
