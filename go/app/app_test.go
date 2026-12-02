package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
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

// selfSigned returns a server certificate for 127.0.0.1 and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestServerWithTLSConfigServesTLSOnly(t *testing.T) {
	cert, pool := selfSigned(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	srv := &http.Server{
		Addr: addr, ReadHeaderTimeout: time.Second, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "reached") }),
	}
	spec := app.Spec{Args: []string{"serve"}, Stdout: io.Discard, Serve: func(context.Context, *slog.Logger) ([]*http.Server, error) {
		return []*http.Server{srv}, nil
	}}
	go func() { done <- app.Run(ctx, spec) }()
	defer func() { cancel(); <-done }()

	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	defer hc.CloseIdleConnections()
	var res *http.Response
	for range 50 {
		if res, err = hc.Get("https://" + addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("TLS request: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "reached" || res.TLS == nil {
		t.Fatalf("TLS request got %q", body)
	}

	plain := &http.Client{Timeout: 5 * time.Second}
	if res, err := plain.Get("http://" + addr); err == nil {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(body) == "reached" {
			t.Fatal("plain HTTP reached the handler of a server with a TLSConfig")
		}
	}
}
