package postgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/postgres"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

func open(dsn string, maxConns int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := store.Open(ctx, store.Config{Driver: "postgres", DSN: dsn, MaxConns: maxConns})
	if err == nil {
		_ = db.Close()
	}
	return err
}

// caFile writes a PEM certificate to a file and returns its path.
func caFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	der := selfSigned(t).Certificate[0]
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRemoteHostsMustVerifyTheServer: an attempt to a host that is not loopback or a Unix socket must verify
// the server's certificate chain (verify-ca, or require with a CA file, which pgx makes verify-ca) and, for
// verify-full, its name. Loopback and sockets may use any mode.
func TestRemoteHostsMustVerifyTheServer(t *testing.T) {
	hermetic(t)
	ca := caFile(t)
	const creds = "postgres://role-x:secret-x@"
	remote := creds + "db.example.test:5432/db_x?connect_timeout=1"
	remotes := creds + "db1.example.test:5432,db2.example.test:5432/db_x?connect_timeout=1"
	for _, c := range []struct {
		dsn     string
		refused bool
	}{
		{remote + "&sslmode=disable", true},
		{remote + "&sslmode=allow", true},
		{remote + "&sslmode=prefer", true},
		{remote, true},
		{remote + "&sslmode=require", true},
		{remote + "&sslmode=verify-ca", true},
		{remote + "&sslmode=verify-full", false},
		{remote + "&sslmode=disable&sslrootcert=" + ca, true},
		{remote + "&sslmode=allow&sslrootcert=" + ca, true},
		{remote + "&sslmode=prefer&sslrootcert=" + ca, true},
		{remote + "&sslrootcert=" + ca, true},
		{remote + "&sslmode=require&sslrootcert=" + ca, false},
		{remote + "&sslmode=verify-ca&sslrootcert=" + ca, false},
		{remote + "&sslmode=verify-full&sslrootcert=" + ca, false},
		// pgx turns sslrootcert=system into verify-full against the system's roots, whatever sslmode says.
		{remote + "&sslmode=disable&sslrootcert=system", false},
		{remotes + "&sslmode=verify-full&sslrootcert=" + ca, false},
		{remotes + "&sslmode=prefer&sslrootcert=" + ca, true},
		{remotes + "&sslmode=require", true},
		{remotes + "&sslmode=verify-ca", true},
		{remotes + "&sslmode=verify-ca&sslrootcert=" + ca, false},
		{remotes + "&sslmode=require&sslrootcert=" + ca, false},
		{creds + "localhost:5432/db_x?sslmode=disable", true},
		{creds + "127.0.0.1:1,db.example.test:5432/db_x?sslmode=disable", true},
		{creds + "127.0.0.1:1,db.example.test:5432/db_x?sslmode=require", true},
		{creds + "127.0.0.1:1/db_x?sslmode=disable", false},
		{creds + "127.0.0.1:1/db_x?sslmode=prefer", false},
		{creds + "127.0.0.1:1/db_x?sslmode=require", false},
		{creds + "127.0.0.1:1/db_x", false},
		{creds + "[::1]:1/db_x?sslmode=disable", false},
		{creds + "127.0.0.1:1,[::1]:1/db_x?sslmode=allow", false},
		{"host=/nodekit-no-such-dir port=1 user=role-x password=secret-x dbname=db_x sslmode=disable", false},
	} {
		err := open(c.dsn, 0)
		if err == nil {
			t.Fatalf("%s: opened", c.dsn)
		}
		if got := errors.Is(err, store.ErrConnectionString); got != c.refused {
			t.Errorf("%s: refused %t, want %t: %v", c.dsn, got, c.refused, err)
		}
		if c.refused && (!strings.Contains(err.Error(), "sslmode") || !strings.Contains(err.Error(), "verify-full or verify-ca")) {
			t.Errorf("%s: refusal %q does not name sslmode and the accepted modes", c.dsn, err)
		}
		for _, v := range []string{"role-x", "secret-x", "db_x", "example.test", ca} {
			if strings.Contains(err.Error(), v) {
				t.Errorf("%s: error %q holds %q", c.dsn, err, v)
			}
		}
	}
}

// hermetic keeps the environment's PG* settings and home directory, which pgx reads, out of a test.
func hermetic(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, v := range []string{"PGSSLMODE", "PGSSLROOTCERT", "PGHOST", "PGSSLNEGOTIATION"} {
		t.Setenv(v, "")
		_ = os.Unsetenv(v)
	}
	return home
}

// TestVerifyCANeedsARootSet: verify-ca checks the chain but not the name, so without a CA of the operator's
// choosing any certificate a public CA issued would pass; it is accepted only with a root file loaded.
func TestVerifyCANeedsARootSet(t *testing.T) {
	const dsn = "postgres://role-x@db.example.test:5432/db_x?connect_timeout=1"
	const needsRoot = "sslmode=verify-ca needs the CA file named by sslrootcert"
	refused := func(t *testing.T, dsn string) bool {
		t.Helper()
		err := open(dsn, 0)
		if errors.Is(err, store.ErrConnectionString) && !strings.Contains(err.Error(), needsRoot) {
			t.Errorf("refusal %q does not say %q", err, needsRoot)
		}
		return errors.Is(err, store.ErrConnectionString)
	}
	t.Run("in the string", func(t *testing.T) {
		hermetic(t)
		if !refused(t, dsn+"&sslmode=verify-ca") {
			t.Error("verify-ca without a root accepted")
		}
		if refused(t, dsn+"&sslmode=verify-ca&sslrootcert="+caFile(t)) {
			t.Error("verify-ca with sslrootcert refused")
		}
	})
	t.Run("from the environment", func(t *testing.T) {
		hermetic(t)
		t.Setenv("PGSSLMODE", "verify-ca")
		if !refused(t, dsn) {
			t.Error("PGSSLMODE=verify-ca without a root accepted")
		}
		t.Setenv("PGSSLROOTCERT", caFile(t))
		if refused(t, dsn) {
			t.Error("PGSSLMODE=verify-ca with PGSSLROOTCERT refused")
		}
	})
	t.Run("the default root file", func(t *testing.T) {
		home := hermetic(t)
		if err := os.Mkdir(filepath.Join(home, ".postgresql"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(caFile(t), filepath.Join(home, ".postgresql", "root.crt")); err != nil {
			t.Fatal(err)
		}
		if refused(t, dsn+"&sslmode=verify-ca") || refused(t, dsn+"&sslmode=require") {
			t.Error("verify-ca, or require, with ~/.postgresql/root.crt refused")
		}
	})
}

// TestAnUnreadableCAFileIsRefusedAsSuch: the refusal says what is wrong with the file and never names it.
func TestAnUnreadableCAFileIsRefusedAsSuch(t *testing.T) {
	hermetic(t)
	missing := filepath.Join(t.TempDir(), "no-such-ca.pem")
	notPEM := filepath.Join(t.TempDir(), "not-a-ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		missing: "the CA file named by sslrootcert cannot be read",
		notPEM:  "the CA file named by sslrootcert holds no PEM certificate",
	} {
		err := open("postgres://role-x@db.example.test:5432/db_x?sslmode=verify-full&sslrootcert="+path, 0)
		if !errors.Is(err, store.ErrConnectionString) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal saying %q", filepath.Base(path), err, want)
		}
		if err != nil && strings.Contains(err.Error(), filepath.Base(path)) {
			t.Errorf("error %q names the file", err)
		}
	}
}

func TestPoolSizeIsBounded(t *testing.T) {
	for _, n := range []int{-1, store.MaxConnsLimit + 1} {
		if err := open("postgres://127.0.0.1:1/x?sslmode=disable", n); !errors.Is(err, store.ErrMaxConns) {
			t.Errorf("MaxConns %d: %v, want ErrMaxConns", n, err)
		}
	}
}

// fake serves one connection on loopback with serve and returns its address.
func fake(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return ln.Addr().String()
}

// readMessage reads a startup-phase message: a length then its body.
func readMessage(c net.Conn) {
	var n [4]byte
	if _, err := io.ReadFull(c, n[:]); err == nil {
		_, _ = io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(n[:]))-4)
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestConnectFailuresKeepTheirClass: an operator learns what failed, never where or as whom.
func TestConnectFailuresKeepTheirClass(t *testing.T) {
	cert := selfSigned(t)
	refuseTLS := fake(t, func(c net.Conn) { readMessage(c); _, _ = c.Write([]byte{'N'}) })
	badCert := fake(t, func(c net.Conn) {
		readMessage(c)
		_, _ = c.Write([]byte{'S'})
		_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	})
	badPassword := fake(t, func(c net.Conn) {
		readMessage(c)
		body := "SFATAL\x00C28P01\x00Mpassword authentication failed for user \"role-x\"\x00\x00"
		msg := append([]byte{'E', 0, 0, 0, 0}, body...)
		binary.BigEndian.PutUint32(msg[1:], uint32(len(body)+4))
		_, _ = c.Write(msg)
	})
	const creds = "postgres://role-x:secret-x@"
	for want, dsn := range map[string]string{
		"does not resolve":      creds + "nodekit-no-such-host.invalid:5432/db_x?sslmode=verify-full&connect_timeout=3",
		"unreachable":           creds + "127.0.0.1:1/db_x?sslmode=disable",
		"TLS":                   creds + refuseTLS + "/db_x?sslmode=require",
		"certificate":           creds + badCert + "/db_x?sslmode=verify-full",
		"authentication failed": creds + badPassword + "/db_x?sslmode=disable",
	} {
		err := open(dsn, 0)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one saying %q", dsn, err, want)
			continue
		}
		for _, v := range []string{"role-x", "secret-x", "db_x", "nodekit-no-such-host", "127.0.0.1"} {
			if strings.Contains(err.Error(), v) {
				t.Errorf("%s: error %q holds %q", dsn, err, v)
			}
		}
	}
}

// TestAWaitForABusyPoolEnds: with every connection in use and no deadline on the caller's context, the wait
// ends with an error saying so; the pool never opens more than its maximum.
func TestAWaitForABusyPoolEnds(t *testing.T) {
	defer postgres.SetAcquireTimeout(300 * time.Millisecond)()
	cfg := storetest.Config(t, "postgres")
	cfg.MaxConns = 2
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	var held []interface{ Rollback() error }
	for range 2 {
		tx, err := db.Writer().BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.ExecContext(ctx, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
		held = append(held, tx)
	}
	start := time.Now()
	third, err := db.Writer().BeginTx(ctx, nil)
	if err == nil {
		t.Cleanup(func() { _ = third.Rollback() })
	}
	if err == nil || !strings.Contains(err.Error(), "busy") || time.Since(start) > 3*time.Second {
		t.Fatalf("a third transaction: %v after %v, want a busy-pool error within the bound", err, time.Since(start))
	}
	if n := db.Writer().Stats().OpenConnections; n > 2 {
		t.Fatalf("%d connections open, the maximum is 2", n)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := db.Writer().BeginTx(short, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("with the caller's deadline: %v, want it to end the wait", err)
	}
	_ = held[0].Rollback()
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("after a release: %v", err)
	}
	_ = tx.Rollback()
	_ = held[1].Rollback()
}
