package scaffold

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/mcp"
)

var (
	mcpConfig   = strings.Replace(baseConfig, "parts: [api]", "parts: [api, mcp]", 1)
	uiMCPConfig = strings.Replace(baseConfig, "parts: [api]", "parts: [api, ui, mcp]", 1)
)

// wantMCPRoute is the manifest route of the MCP listener: the edge's mcp kind, which publishes /mcp and
// its protected-resource metadata only, with a body cap equal to the listener's.
var wantMCPRoute = map[string]any{
	"service": "api", "port": 8081, "kind": "mcp", "path": "/mcp", "body_limit": 1 << 20,
	"rate_limits": []any{map[string]any{"name": "mcp"}},
}

func TestMCPPartServesASecondListener(t *testing.T) {
	dir := newRepo(t, mcpConfig)
	tree := snapshot(t, dir)
	main := tree[filepath.Join("api", "cmd", "reports-api", "main.go")].data
	for _, want := range []string{`mcpListenAddr = ":8081"`, "mcp.NewGuard(identitySources", "mcp.Methods(apiv1.Methods", "mcp.ConnectDispatcher("} {
		if !strings.Contains(main, want) {
			t.Errorf("main.go lacks %q", want)
		}
	}
	if d := tree[filepath.Join("api", "Dockerfile")].data; !strings.Contains(d, "EXPOSE 8080 8081\n") {
		t.Error("the API image does not expose the MCP listener")
	}
	m := manifestOf(t, dir)
	routes, _ := m["routes"].(map[string]any)
	if len(routes) != 1 || !reflect.DeepEqual(routes["mcp"], wantMCPRoute) {
		t.Fatalf("routes %v, want only mcp: %v", routes, wantMCPRoute)
	}
	if err := CheckManifest(dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tree[filepath.Join(".agents", "nodekit.md")].data, "add-mcp-tool") {
		t.Error(".agents/nodekit.md does not point at the add-mcp-tool skill")
	}
}

func TestWithoutMCPThereIsNoMCPListener(t *testing.T) {
	dir := newRepo(t, uiConfig)
	tree := snapshot(t, dir)
	main := tree[filepath.Join("api", "cmd", "reports-api", "main.go")].data
	if strings.Contains(main, "mcpListenAddr") || strings.Contains(main, "/mcp") {
		t.Error("main.go serves MCP without the mcp part")
	}
	if routes, _ := manifestOf(t, dir)["routes"].(map[string]any); routes["mcp"] != nil {
		t.Error("the manifest routes MCP without the mcp part")
	}
	// The sample tool is declared either way, so adding mcp later changes no tenant file.
	if !strings.Contains(tree[filepath.Join("proto", "reports", "v1", "reports.proto")].data, "nodekit.auth.v1.mcp_tool") {
		t.Error("the sample contract marks no MCP tool")
	}
}

// TestAddMCPMatchesNew: adding mcp to an API-and-UI tenant gives the tree of generating all three parts.
func TestAddMCPMatchesNew(t *testing.T) {
	added := newRepo(t, uiConfig)
	var out bytes.Buffer
	if err := Add(context.Background(), added, "mcp", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "kind: mcp") {
		t.Fatalf("add mcp did not print the route:\n%s", out.String())
	}
	fresh := newRepo(t, uiMCPConfig)
	want, got := snapshot(t, fresh), snapshot(t, added)
	delete(want, ManifestFile)
	delete(got, ManifestFile)
	if d := diffTrees(want, got); len(d) > 0 {
		t.Fatalf("add mcp and new with [api, ui, mcp] differ:\n%s", strings.Join(d, "\n"))
	}
	problems, err := Check(added)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "routes.mcp") }) {
		t.Fatalf("before the merge, problems %v do not name routes.mcp", problems)
	}
	manifest, err := os.ReadFile(filepath.Join(fresh, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(added, ManifestFile), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if problems, err := Check(added); err != nil || len(problems) > 0 {
		t.Fatalf("after the merge: problems %v, err %v", problems, err)
	}
	routes, _ := manifestOf(t, fresh)["routes"].(map[string]any)
	if len(routes) != 2 || routes["ui"] == nil || !reflect.DeepEqual(routes["mcp"], wantMCPRoute) {
		t.Fatalf("routes %v", routes)
	}
}

func TestMCPBodyLimitIsTheListenersCap(t *testing.T) {
	if mcpBodyLimit != mcp.MaxBodyBytes {
		t.Fatalf("the route's body_limit %d differs from the listener's cap %d", mcpBodyLimit, mcp.MaxBodyBytes)
	}
}

// TestExternalAccountsReachTheService: nodekit.yaml's choice is the service's default, provision when unset.
func TestExternalAccountsReachTheService(t *testing.T) {
	if !slices.Equal(ExternalAccountChoices, []string{string(identity.ProvisionAccounts), string(identity.ExistingAccounts)}) {
		t.Fatalf("choices %v differ from the identity package's", ExternalAccountChoices)
	}
	for cfg, want := range map[string]string{
		baseConfig: `default:"provision"`,
		baseConfig + "external_accounts: existing\n": `default:"existing"`,
	} {
		main := snapshot(t, newRepo(t, cfg))[filepath.Join("api", "cmd", "reports-api", "main.go")].data
		if !strings.Contains(main, "`env:\"EXTERNAL_ACCOUNTS\" "+want+"`") {
			t.Errorf("main.go does not default EXTERNAL_ACCOUNTS to %s", want)
		}
	}
}
