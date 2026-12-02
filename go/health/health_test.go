package health_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/health"
)

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestHealthyWhenAllChecksPass(t *testing.T) {
	h := health.Handler(health.Check{Name: "db", Func: func(context.Context) error { return nil }})
	if rec := get(h, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestFailingCheckNamedWithoutItsError(t *testing.T) {
	h := health.Handler(
		health.Check{Name: "db", Func: func(context.Context) error { return errors.New("dial postgres://user:pw@db") }},
		health.Check{Name: "cache", Func: func(context.Context) error { return nil }},
	)
	rec := get(h, "/healthz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"db"`) || strings.Contains(body, "pw@") || strings.Contains(body, `"cache"`) {
		t.Fatalf("body %s", body)
	}
}

func TestOnlyHealthzIsServed(t *testing.T) {
	if rec := get(health.Handler(), "/other"); rec.Code != http.StatusNotFound {
		t.Fatalf("status %d", rec.Code)
	}
}
