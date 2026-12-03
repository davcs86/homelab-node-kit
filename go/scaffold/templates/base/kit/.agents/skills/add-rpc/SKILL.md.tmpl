---
name: add-rpc
description: Add a method to a node-kit tenant's contract - the RPC with its access rule and validation, its one implementation in the service, and a test through the kit's real interceptor chain. Use when a tenant needs a new API operation or a change to an existing one.
---

# Add an RPC

A tenant's API is its protobuf contract in `proto/<pkg>/v1/<pkg>.proto`. The kit's interceptor chain authenticates,
validates and authorizes every call from that contract before the service method runs, so a method is written once
and serves Connect, gRPC, gRPC-Web and, when marked, MCP alike. Files whose first line says
`nodekit: generated, do not edit` belong to the kit; change only the files this skill names.

## Rules

- Every method sets exactly one access rule, `option (nodekit.auth.v1.access)`: `{permission: "<resource>:<action>"}`
  (lowercase, for example `report:read`), `{public: true}` (anyone, also anonymous), `{authenticated: true}` (any
  signed-in person, no permission) or `{service: true}` (the tenant's internal caller only). A method without one
  fails code generation.
- Bound every request field with protovalidate rules (`buf.validate.field`); the chain refuses an invalid request
  with `invalid_argument` before the method runs. Never re-check them in the method.
- Changes are additive: add methods, messages and fields; never renumber, rename or remove one. CI runs
  `buf breaking` against the base branch. A breaking change is a new `v2` package.
- Never check permissions in the method and never write a second handler for the same operation: the chain decided.
- An internal failure returns `internal error` to the caller and logs the cause; never log request content.

## Steps

1. **Contract.** In `proto/<pkg>/v1/<pkg>.proto`, add the method and its messages:

   ```proto
   // Renames an item.
   rpc RenameItem(RenameItemRequest) returns (RenameItemResponse) {
     option (nodekit.auth.v1.access) = {permission: "item:write"};
   }

   message RenameItemRequest {
     string id = 1 [(buf.validate.field).string = {min_len: 1, max_len: 64}];
     string title = 2 [(buf.validate.field).string = {min_len: 1, max_len: 200}];
   }

   message RenameItemResponse {
     Item item = 1;
   }
   ```

   With `acl: {resource_grants: true}` in `nodekit.yaml`, mark the field that carries the resource's id with
   `[(nodekit.auth.v1.resource) = {type: "item"}]` so a grant on that one item can allow the call, and give a list
   method `resource_type: "item"` beside its permission; it then reads `rpc.VisibleFromContext(ctx)` to filter.

2. **Generate.** Run `go tool nodekit gen`. It rewrites `gen/` (Go stubs, the access table, permission constants
   such as `apiv1.PermItemWrite`) and, with a UI, `ui/src/lib/gen/`. Commit both.

3. **Grant the permission.** A new permission does nothing until a role holds it: add it in `api/acl/roles.yaml`
   (the `add-role-or-permission` skill).

4. **Implement once,** in `api/internal/service/`, beside the generated methods. The build fails until the service
   implements every method of the generated handler interface. Put queries in `api/internal/store/` (here a
   `RenameItem` you write, returning `sql.ErrNoRows` when no row matched); a new table needs a migration (the
   `add-migration` skill).

   ```go
   func (s *Service) RenameItem(ctx context.Context, req *connect.Request[apiv1.RenameItemRequest]) (*connect.Response[apiv1.RenameItemResponse], error) {
   	it, err := store.RenameItem(ctx, s.db, req.Msg.GetId(), req.Msg.GetTitle())
   	if errors.Is(err, sql.ErrNoRows) {
   		return nil, connect.NewError(connect.CodeNotFound, errors.New("item not found"))
   	}
   	if err != nil {
   		return nil, s.internal(ctx, "rename item", err)
   	}
   	return connect.NewResponse(&apiv1.RenameItemResponse{Item: &apiv1.Item{Id: it.ID, Title: it.Title}}), nil
   }
   ```

5. **Test through the chain,** in `api/internal/service/service_test.go`, with its `newEnv`, `signIn` and `as`
   helpers: the call succeeds for a role holding the permission, is `permission_denied` for a person without it and
   `invalid_argument` for a request that breaks a rule.

   ```go
   func TestMemberCannotRenameItem(t *testing.T) {
   	e := newEnv(t)
   	_, token := e.signIn(t, "tester", "member")
   	_, err := e.client.RenameItem(context.Background(), as(token, &apiv1.RenameItemRequest{Id: "x", Title: "new"}))
   	if connect.CodeOf(err) != connect.CodePermissionDenied {
   		t.Fatalf("err %v, want permission_denied", err)
   	}
   }
   ```

   Usernames and passwords exist only in tests; never write one anywhere else.

6. **Expose it** where it is needed: as an MCP tool with the `add-mcp-tool` skill, on a screen with `add-screen`.

## Check

```sh
go tool nodekit gen
go vet ./...
go test -race ./...
go tool nodekit check
```

All pass, and `gen/` (and `ui/src/lib/gen/`) has no change left to commit after `go tool nodekit gen`.
