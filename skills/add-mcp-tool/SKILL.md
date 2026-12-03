---
name: add-mcp-tool
description: Expose an RPC of a node-kit tenant as an MCP tool, write the description the model reads, and test it through MCP. Use when a tenant with the mcp part needs a new tool, or an existing RPC should be callable by an MCP client.
---

# Add an MCP tool

A tenant with `mcp` in `nodekit.yaml`'s parts serves its MCP tools on `/mcp`, on the API's second listener
(`:8081`), the only listener the manifest routes. A tool is an RPC with one more option. A tool call runs the same
service method through the same interceptor chain as a Connect call: authentication, validation and authorization
happen once, in the chain. There is no tool handler to write, and never write one.

## Rules

- Only a method whose access is a `permission` can be a tool; `public`, `service` and `authenticated` methods
  cannot (`nodekit gen` fails).
- The caller is a person: their current roles, narrowed by the scopes of their token (`scopes:` in
  `api/acl/roles.yaml`). A scope is a coarse tier such as `items.read`; make sure one covers the tool's permission.
- The kit's user-administration and token services are never tools and never reachable over MCP.
- A tool returns the RPC's response as JSON. A refused or failed call is a tool error with the code and the
  chain's message, as a Connect client would see it; an internal failure says only `internal error`.

## Steps

1. **Mark the RPC.** In `proto/<pkg>/v1/<pkg>.proto`:

   ```proto
   // Finds the items whose title contains the text.
   rpc FindItems(FindItemsRequest) returns (FindItemsResponse) {
     option (nodekit.auth.v1.access) = {permission: "item:read"};
     option (nodekit.auth.v1.mcp_tool) = {description: "Find items by text in their title. Returns at most `limit` items, newest first."};
   }

   message FindItemsRequest {
     // Text the title must contain.
     string text = 1 [(buf.validate.field).string = {min_len: 1, max_len: 200}];
     // Maximum number of items to return.
     int32 limit = 2 [(buf.validate.field).int32 = {gte: 1, lte: 50}];
   }
   ```

   The tool is named after the method in snake case (`find_items`). Write the description for the model that
   will call it: what it does, what it returns, any limit. Comment every request field: the comment becomes the
   field's description in the tool's input schema. Bound every field with protovalidate rules; the schema states
   them, and the chain enforces them.

2. **Generate and implement.** Run `go tool nodekit gen`. It writes `gen/<pkg>/v1/mcp_tools.gen.json`, which the
   API embeds. Implement the method in `api/internal/service/` as for any RPC.

3. **Give a scope the permission,** if none does, in `api/acl/roles.yaml`:

   ```yaml
   scopes:
     items.read: [item:read]
   ```

4. **Test it through MCP** in `api/cmd/<name>-api/` beside the kit's tests, with your own file (for example
   `tools_test.go`); the helpers `openDB`, `newMCPServer`, `accessToken` and `mcpCall` come from the kit's
   `main_test.go`:

   ```go
   func TestFindItemsTool(t *testing.T) {
   	db, roles := openDB(t)
   	srv := newMCPServer(t, db, roles)
   	token := accessToken(t, db, roles, apiv1.PermItemRead)
   	args := map[string]any{"text": "report", "limit": 5}
   	status, result := mcpCall(t, srv, token, "tools/call", map[string]any{"name": "find_items", "arguments": args})
   	var r struct {
   		IsError bool `json:"isError"`
   	}
   	if status != http.StatusOK || json.Unmarshal(result, &r) != nil || r.IsError {
   		t.Fatalf("find_items: status %d, result %s", status, result)
   	}
   }
   ```

   Also test a refusal: a token whose scope lacks the permission gets a tool error starting `permission_denied`.

5. **Try it with a client.** A person creates a personal access token on the account screen or an operator runs
   `<name>-api admin token create <username> --name <name> --scope items.read --ttl 720h`. The client sends it as
   `Authorization: Bearer <token>` to `https://<route>/mcp`.

## Check

```sh
go tool nodekit gen
go test -race ./...
go tool nodekit check
```

All pass, including your test through MCP and its refusal, and `gen/<pkg>/v1/mcp_tools.gen.json` lists the tool with
its description.
