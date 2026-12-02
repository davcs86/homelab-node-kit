package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"

	"github.com/davcs86/homelab-node-kit/go/principal"
)

// TLSConfig is mutual TLS between directly connected services: this side's key pair, the one CA
// both sides trust, and the DNS SAN names whose holders the server admits.
type TLSConfig struct {
	CertFile, KeyFile, CAFile string
	AllowedPeers              []string
}

// PeerAuthenticator turns the verified client certificate of an mTLS connection into a service
// principal named by its one allowed DNS SAN. It never produces principal.InternalService.
type PeerAuthenticator struct {
	allowed []string
}

type peerConnKey struct{}

var errPeerNotAllowed = errors.New("rpc: no single DNS SAN of the peer certificate is in AllowedPeers")

// ConfigureServer makes srv require TLS 1.3 and a client certificate verified against CAFile
// whose DNS SAN is in AllowedPeers; an empty list admits no one. Certificates are re-read on change.
func (c TLSConfig) ConfigureServer(srv *http.Server, log *slog.Logger) (*PeerAuthenticator, error) {
	if log == nil {
		return nil, errors.New("rpc: a logger is required")
	}
	if slices.Contains(c.AllowedPeers, "") || slices.Contains(c.AllowedPeers, principal.InternalService) {
		return nil, errors.New("rpc: TLS AllowedPeers holds an empty name or the internal service's name")
	}
	pool, err := c.caPool()
	if err != nil {
		return nil, err
	}
	kp, err := loadKeyPair(c.CertFile, c.KeyFile, log)
	if err != nil {
		return nil, err
	}
	allowed := slices.Clone(c.AllowedPeers)
	srv.TLSConfig = &tls.Config{
		MinVersion:     tls.VersionTLS13,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return kp.get(), nil },
		VerifyConnection: func(cs tls.ConnectionState) error {
			if peerName(cs, allowed) == "" {
				return errPeerNotAllowed
			}
			return nil
		},
	}
	prev := srv.ConnContext
	srv.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if prev != nil {
			ctx = prev(ctx, conn)
		}
		if tc, ok := conn.(*tls.Conn); ok {
			ctx = context.WithValue(ctx, peerConnKey{}, tc)
		}
		return ctx
	}
	return &PeerAuthenticator{allowed: allowed}, nil
}

// ConfigureClient replaces hc's transport with one that dials directly (no proxy), over TLS 1.3,
// presenting CertFile and verifying the server against CAFile and serverName.
func (c TLSConfig) ConfigureClient(hc *http.Client, serverName string, log *slog.Logger) error {
	if log == nil {
		return errors.New("rpc: a logger is required")
	}
	if serverName == "" {
		return errors.New("rpc: TLS client needs the server name to verify")
	}
	pool, err := c.caPool()
	if err != nil {
		return err
	}
	kp, err := loadKeyPair(c.CertFile, c.KeyFile, log)
	if err != nil {
		return err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return kp.get(), nil
		},
	}
	hc.Transport = t
	return nil
}

// Authenticate has no opinion (ok false) on a connection ConfigureServer did not set up.
func (a *PeerAuthenticator) Authenticate(ctx context.Context, _ http.Header) (principal.Principal, bool, error) {
	conn, ok := ctx.Value(peerConnKey{}).(*tls.Conn)
	if !ok {
		return principal.Principal{}, false, nil
	}
	name := peerName(conn.ConnectionState(), a.allowed)
	if name == "" {
		return principal.Principal{}, false, errPeerNotAllowed
	}
	return principal.Principal{Kind: principal.Service, Service: name}, true, nil
}

// peerName returns the verified leaf's one DNS SAN in allowed; the Common Name is never read.
func peerName(cs tls.ConnectionState, allowed []string) string {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return ""
	}
	var name string
	for _, san := range cs.VerifiedChains[0][0].DNSNames {
		if !slices.Contains(allowed, san) || san == name {
			continue
		}
		if name != "" {
			return ""
		}
		name = san
	}
	return name
}

func (c TLSConfig) caPool() (*x509.CertPool, error) {
	b, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, errors.New("rpc: TLS CAFile cannot be read")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("rpc: TLS CAFile holds no PEM certificate")
	}
	return pool, nil
}

// keyPair re-reads its files at every handshake and keeps the last pair that loaded.
type keyPair struct {
	certFile, keyFile string
	log               *slog.Logger

	mu              sync.Mutex
	certPEM, keyPEM []byte
	cert            *tls.Certificate
	failing         string // error class last logged; empty once a pair loads
}

func loadKeyPair(certFile, keyFile string, log *slog.Logger) (*keyPair, error) {
	kp := &keyPair{certFile: certFile, keyFile: keyFile, log: log}
	if kp.get() == nil {
		return nil, errors.New("rpc: TLS CertFile and KeyFile do not load as a key pair")
	}
	return kp, nil
}

func (k *keyPair) get() *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	certPEM, err1 := os.ReadFile(k.certFile)
	keyPEM, err2 := os.ReadFile(k.keyFile)
	if err1 != nil || err2 != nil {
		k.fail("read_failed")
		return k.cert
	}
	if bytes.Equal(certPEM, k.certPEM) && bytes.Equal(keyPEM, k.keyPEM) {
		if k.failing == "read_failed" {
			k.failing = ""
		}
		return k.cert
	}
	k.certPEM, k.keyPEM = certPEM, keyPEM
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		k.fail("invalid_pair")
		return k.cert
	}
	if k.cert != nil {
		k.log.Info("tls: key pair reloaded", slog.String("setting", "CertFile, KeyFile"))
	}
	k.cert, k.failing = &pair, ""
	return k.cert
}

// fail logs class once per run of failures; the error text is not logged, it may quote file bytes.
func (k *keyPair) fail(class string) {
	if k.cert == nil || k.failing == class {
		return
	}
	k.failing = class
	k.log.Error("tls: key pair not reloaded, keeping the last one", slog.String("setting", "CertFile, KeyFile"), slog.String("error_class", class))
}
