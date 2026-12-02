package rpc_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

func TestInternalTokenAuthenticator(t *testing.T) {
	if _, err := rpc.InternalTokenAuthenticator(strings.Repeat("a", 31)); err == nil {
		t.Fatal("31-character token accepted")
	}
	tok := strings.Repeat("k", 32)
	a, err := rpc.InternalTokenAuthenticator(tok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	h := http.Header{}
	if _, ok, err := a.Authenticate(ctx, h); ok || err != nil {
		t.Fatalf("no header: ok=%v err=%v", ok, err)
	}
	for _, bad := range []string{"Bearer " + strings.Repeat("x", 32), "Bearer " + tok[:31], "Basic " + tok, tok, "Bearer  " + tok} {
		h.Set("Authorization", bad)
		if _, ok, err := a.Authenticate(ctx, h); ok || err == nil {
			t.Errorf("%q: ok=%v err=%v, want refused", bad, ok, err)
		}
		if a.Valid(h) {
			t.Errorf("%q: Valid", bad)
		}
	}
	h.Set("Authorization", "Bearer "+tok)
	p, ok, err := a.Authenticate(ctx, h)
	if !ok || err != nil || p.Kind != principal.Service || p.Service != principal.InternalService {
		t.Fatalf("got %+v ok=%v err=%v", p, ok, err)
	}
	h.Add("Authorization", "Bearer "+tok)
	if _, ok, err := a.Authenticate(ctx, h); ok || err == nil {
		t.Fatal("two Authorization headers accepted")
	}

	// With a session header the session authenticator speaks for the request.
	h = http.Header{"Authorization": {"Bearer " + tok}}
	h.Set(rpc.SessionHeader, "anything")
	if _, ok, err := a.Authenticate(ctx, h); ok || err != nil {
		t.Fatalf("with a session header: ok=%v err=%v, want deferral", ok, err)
	}
	if !a.Valid(h) {
		t.Fatal("Valid refused the right token")
	}
}
