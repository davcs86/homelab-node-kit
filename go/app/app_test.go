package app_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/app"
)

func TestServeStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := make(chan struct{})
	spec := app.Spec{
		Args:   []string{"serve"},
		Stdout: io.Discard,
		Serve: func(context.Context, *slog.Logger) ([]*http.Server, error) {
			close(started)
			return []*http.Server{{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}}, nil
		},
	}
	go func() { done <- app.Run(ctx, spec) }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop within 10 s")
	}
}

func TestServeReturnsListenError(t *testing.T) {
	spec := app.Spec{
		Args:   []string{"serve"},
		Stdout: io.Discard,
		Serve: func(context.Context, *slog.Logger) ([]*http.Server, error) {
			return []*http.Server{{Addr: "256.0.0.1:bad", ReadHeaderTimeout: time.Second}}, nil
		},
	}
	if err := app.Run(context.Background(), spec); err == nil {
		t.Fatal("listen error not returned")
	}
}

func TestSubcommandsDispatch(t *testing.T) {
	var got []string
	spec := app.Spec{
		Args:    []string{"admin", "list"},
		Stdout:  io.Discard,
		Admin:   func(_ context.Context, args []string) error { got = args; return nil },
		Migrate: func(context.Context) error { return errors.New("migrate failed") },
	}
	if err := app.Run(context.Background(), spec); err != nil || len(got) != 1 || got[0] != "list" {
		t.Fatalf("admin: err %v, args %v", err, got)
	}
	spec.Args = []string{"migrate"}
	if err := app.Run(context.Background(), spec); err == nil {
		t.Fatal("migrate error not returned")
	}
	for _, args := range [][]string{nil, {"bogus"}, {"serve"}} {
		spec.Args = args
		if err := app.Run(context.Background(), spec); err == nil {
			t.Fatalf("args %v accepted", args)
		}
	}
}

func TestLogsAreJSON(t *testing.T) {
	var buf bytes.Buffer
	spec := app.Spec{
		Args:    []string{"migrate"},
		Stdout:  &buf,
		Migrate: func(context.Context) error { return nil },
	}
	if err := app.Run(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 || buf.Bytes()[0] != '{' {
		t.Fatalf("log output %q", buf.String())
	}
}

func TestCommandErrorIsReturnedNotLogged(t *testing.T) {
	var buf bytes.Buffer
	spec := app.Spec{
		Args:    []string{"migrate"},
		Stdout:  &buf,
		Migrate: func(context.Context) error { return errors.New("dial postgres://app:s3cret@db") },
	}
	err := app.Run(context.Background(), spec)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("s3cret")) {
		t.Fatalf("error not returned: %v", err)
	}
	if bytes.Contains(buf.Bytes(), []byte("s3cret")) || !bytes.Contains(buf.Bytes(), []byte(`"command":"migrate"`)) {
		t.Fatalf("log %q", buf.String())
	}
}
