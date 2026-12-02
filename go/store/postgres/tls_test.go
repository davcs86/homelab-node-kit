package postgres_test

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/migrate/kit"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// EnvTLS names the directory scripts/postgres-tls-certs.sh wrote for a PostgreSQL server with TLS on a
// non-loopback address.
const EnvTLS = "NODEKIT_TEST_POSTGRES_TLS"

type tlsServer struct {
	Server    string `json:"server"`
	InCert    string `json:"in_cert"`
	NotInCert string `json:"not_in_cert"`
	User      string `json:"user"`
	Password  string `json:"password"`
	dir       string
}

func tlsServerOf(t *testing.T) tlsServer {
	t.Helper()
	dir := os.Getenv(EnvTLS)
	switch {
	case dir == "" && os.Getenv("CI") != "":
		t.Fatal(EnvTLS + " is unset under CI, where the TLS end-to-end test must run")
	case dir == "":
		t.Skip(EnvTLS + " is unset: the TLS end-to-end test skipped")
	}
	b, err := os.ReadFile(filepath.Join(dir, "tls.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s tlsServer
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	s.dir = dir
	if s.InCert == s.NotInCert {
		t.Fatalf("%s: the certificate's host and the other host must differ", EnvTLS)
	}
	return s
}

// counter relays connections to target and counts them, so a test can prove none was made.
type counter struct {
	ln     net.Listener
	n      atomic.Int64
	target string
}

func relay(t *testing.T, target string) *counter {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &counter{ln: ln, target: target}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			c.n.Add(1)
			go func() {
				defer in.Close()
				out, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer out.Close()
				var wg sync.WaitGroup
				wg.Go(func() { _, _ = io.Copy(out, in); _ = out.(*net.TCPConn).CloseWrite() })
				_, _ = io.Copy(in, out)
				wg.Wait()
			}()
		}
	}()
	return c
}

func (c *counter) port() string { return strconv.Itoa(c.ln.Addr().(*net.TCPAddr).Port) }

func (s tlsServer) dsn(host, port, database, query string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(s.User, s.Password), Host: net.JoinHostPort(host, port),
		Path: "/" + database, RawQuery: "connect_timeout=5&" + query}
	return u.String()
}

// otherCA writes a CA certificate unrelated to the server's.
func otherCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "another CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "other-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// expiredLeaf returns a certificate for host, signed by the server's CA, that expired an hour ago.
func expiredLeaf(t *testing.T, s tlsServer, host string) tls.Certificate {
	t.Helper()
	caPair, err := tls.LoadX509KeyPair(filepath.Join(s.dir, "ca.pem"), filepath.Join(s.dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter: time.Now().Add(-time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

const certificateClass = "TLS: the server's certificate did not verify"

// TestTLSEndToEnd dials a real PostgreSQL server with TLS on a non-loopback address through the store's own
// open path, so the kit's rule and the driver's verification both apply.
func TestTLSEndToEnd(t *testing.T) {
	s := tlsServerOf(t)
	hermetic(t)
	ca := filepath.Join(s.dir, "ca.pem")
	other := otherCA(t)
	relayed := relay(t, s.Server)
	port := relayed.port()
	ctx := context.Background()

	open := func(t *testing.T, dsn string) (*store.DB, error) {
		t.Helper()
		db, err := store.Open(ctx, store.Config{Driver: "postgres", DSN: dsn})
		if err == nil {
			t.Cleanup(func() { _ = db.Close() })
		}
		return db, err
	}

	t.Run("verify-full with the CA and the certificate's address migrates and queries", func(t *testing.T) {
		admin, err := open(t, s.dsn(s.InCert, port, "postgres", "sslmode=verify-full&sslrootcert="+ca))
		if err != nil {
			t.Fatal(err)
		}
		var b [8]byte
		_, _ = rand.Read(b[:])
		name := "nodekit_tls_" + hex.EncodeToString(b[:])
		if _, err := admin.Writer().ExecContext(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = admin.Writer().ExecContext(ctx, `DROP DATABASE "`+name+`" WITH (FORCE)`) })
		db, err := open(t, s.dsn(s.InCert, port, name, "sslmode=verify-full&sslrootcert="+ca))
		if err != nil {
			t.Fatal(err)
		}
		stream, err := kit.Stream(db.Dialect())
		if err != nil {
			t.Fatal(err)
		}
		if err := migrate.Run(ctx, db, stream); err != nil {
			t.Fatal(err)
		}
		var users int
		var ssl bool
		if err := db.Reader().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM users),
			(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())`).Scan(&users, &ssl); err != nil || users != 0 || !ssl {
			t.Fatalf("users %d, ssl %t, err %v", users, ssl, err)
		}
		t.Logf("over TLS (pg_stat_ssl.ssl = %t), kit stream migrated, users = %d", ssl, users)
	})

	t.Run("verify-ca with the CA, dialling an address not in the certificate, connects", func(t *testing.T) {
		db, err := open(t, s.dsn(s.NotInCert, port, "postgres", "sslmode=verify-ca&sslrootcert="+ca))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Check().Func(ctx); err != nil {
			t.Fatal(err)
		}
	})

	for name, dsn := range map[string]string{
		"verify-full dialling an address not in the certificate": s.dsn(s.NotInCert, port, "postgres", "sslmode=verify-full&sslrootcert="+ca),
		"verify-full with another CA":                            s.dsn(s.InCert, port, "postgres", "sslmode=verify-full&sslrootcert="+other),
		"verify-ca with another CA":                              s.dsn(s.InCert, port, "postgres", "sslmode=verify-ca&sslrootcert="+other),
	} {
		t.Run(name+" is refused as a certificate failure", func(t *testing.T) {
			before := relayed.n.Load()
			_, err := open(t, dsn)
			if err == nil || errors.Is(err, store.ErrConnectionString) || !strings.Contains(err.Error(), certificateClass) {
				t.Fatalf("err %v, want %q", err, certificateClass)
			}
			if relayed.n.Load() == before {
				t.Fatal("no connection was attempted")
			}
			t.Logf("%v", err)
		})
	}

	for _, query := range []string{"sslmode=require", "sslmode=prefer", "sslmode=disable", "", "sslmode=verify-ca"} {
		t.Run("the rule refuses "+cmp.Or(query, "no sslmode")+" before connecting", func(t *testing.T) {
			before := relayed.n.Load()
			_, err := open(t, s.dsn(s.InCert, port, "postgres", query))
			if !errors.Is(err, store.ErrConnectionString) {
				t.Fatalf("err %v, want the kit's refusal", err)
			}
			if n := relayed.n.Load() - before; n != 0 {
				t.Fatalf("%d connections reached the server", n)
			}
			t.Logf("%v", err)
		})
	}

	t.Run("an expired certificate from the right CA is refused", func(t *testing.T) {
		leaf := expiredLeaf(t, s, s.InCert)
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					readMessage(c)
					_, _ = c.Write([]byte{'S'})
					_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}}).Handshake()
				}()
			}
		}()
		expiredPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
		_, err = open(t, s.dsn(s.InCert, expiredPort, "postgres", "sslmode=verify-full&sslrootcert="+ca))
		if err == nil || !strings.Contains(err.Error(), certificateClass) {
			t.Fatalf("err %v, want %q", err, certificateClass)
		}
		t.Logf("%v", err)
	})
}
