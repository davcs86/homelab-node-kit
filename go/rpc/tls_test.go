package rpc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/internal/refsvc"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

const (
	serverName = "reports.home"
	peerName   = "billing.home"
)

// testCA issues leaf certificates; nothing it makes is ever written outside t.TempDir.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

var serial int64

func nextSerial() *big.Int { serial++; return big.NewInt(serial) }

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

type leafOpts struct {
	cn                  string
	dnsNames            []string
	notBefore, notAfter time.Time
	eku                 []x509.ExtKeyUsage
}

// issue returns PEM cert and key for a leaf usable as client and server.
func (ca *testCA) issue(t *testing.T, o leafOpts) (certPEM, keyPEM []byte, serialNo *big.Int) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(time.Hour)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-2 * time.Hour)
	}
	if o.eku == nil {
		o.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: o.cn},
		DNSNames:     o.dnsNames,
		NotBefore:    o.notBefore,
		NotAfter:     o.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  o.eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), tmpl.SerialNumber
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// files writes a leaf and the CA into a fresh directory and returns their TLSConfig.
func (ca *testCA) files(t *testing.T, o leafOpts, allowed ...string) rpc.TLSConfig {
	t.Helper()
	dir := t.TempDir()
	c := rpc.TLSConfig{
		CertFile:     filepath.Join(dir, "tls.crt"),
		KeyFile:      filepath.Join(dir, "tls.key"),
		CAFile:       filepath.Join(dir, "ca.crt"),
		AllowedPeers: allowed,
	}
	cert, key, _ := ca.issue(t, o)
	writeFile(t, c.CertFile, cert)
	writeFile(t, c.KeyFile, key)
	writeFile(t, c.CAFile, ca.pem)
	return c
}

type tlsEnv struct {
	url    string
	svc    *refsvc.Server
	logs   *syncBuffer // the rpc chain's call lines
	tlsLog *syncBuffer // the TLS configuration's own lines
}

// startTLS serves the reference service over mTLS with the peer and internal-token authenticators;
// GET /serial answers with the serial of the client certificate the connection presented.
func startTLS(t *testing.T, cfg rpc.TLSConfig, internalToken string) *tlsEnv {
	t.Helper()
	e := &tlsEnv{svc: refsvc.NewServer(), logs: &syncBuffer{}, tlsLog: &syncBuffer{}}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	peers, err := cfg.ConfigureServer(srv, slog.New(slog.NewJSONHandler(e.tlsLog, nil)))
	if err != nil {
		t.Fatal(err)
	}
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	authz := &roleAuthz{roles: map[string][]string{"editor": {refv1.PermReportRead, refv1.PermReportWrite}}}
	opt := rpc.NewHandler(refv1.Methods, []rpc.Authenticator{internal, peers}, authz,
		rpc.WithLogger(slog.New(slog.NewJSONHandler(e.logs, nil))))
	mux := http.NewServeMux()
	mux.Handle(refv1connect.NewReportServiceHandler(e.svc, opt))
	mux.HandleFunc("GET /serial", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
	})
	srv.Handler = mux
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	e.url = "https://" + ln.Addr().String()
	return e
}

func mtlsClient(t *testing.T, cfg rpc.TLSConfig, name string) *http.Client {
	t.Helper()
	hc := &http.Client{Timeout: 5 * time.Second}
	if err := cfg.ConfigureClient(hc, name, slog.New(slog.NewJSONHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hc.CloseIdleConnections)
	return hc
}

const testToken = "0123456789abcdef0123456789abcdef"

// pair sets up a server for serverName that allows allowed, and a client presenting o.
func pair(t *testing.T, o leafOpts, allowed ...string) (*tlsEnv, refv1connect.ReportServiceClient) {
	t.Helper()
	ca := newCA(t)
	e := startTLS(t, ca.files(t, leafOpts{dnsNames: []string{serverName}}, allowed...), testToken)
	hc := mtlsClient(t, ca.files(t, o), serverName)
	return e, refv1connect.NewReportServiceClient(hc, e.url)
}

func status(c refv1connect.ReportServiceClient) error {
	_, err := c.GetStatus(context.Background(), connect.NewRequest(&refv1.GetStatusRequest{}))
	return err
}

func wantRefusedAtConnection(t *testing.T, e *tlsEnv, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("call accepted")
	}
	if n := e.svc.Calls(refv1connect.ReportServiceGetStatusProcedure); n != 0 {
		t.Fatalf("service method ran %d times", n)
	}
	if e.logs.String() != "" {
		t.Fatalf("a call reached the chain:\n%s", e.logs)
	}
}

func TestPeerNotInAllowListRefused(t *testing.T) {
	cases := []struct {
		name    string
		leaf    leafOpts
		allowed []string
	}{
		{"SAN not in the allow-list", leafOpts{dnsNames: []string{"reports-other.home"}}, []string{peerName}},
		{"allowed name in the Common Name only", leafOpts{cn: peerName, dnsNames: []string{"x.home"}}, []string{peerName}},
		{"empty allow-list", leafOpts{dnsNames: []string{peerName}}, nil},
		{"two allowed SANs", leafOpts{dnsNames: []string{peerName, "audit.home"}}, []string{peerName, "audit.home"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, client := pair(t, c.leaf, c.allowed...)
			wantRefusedAtConnection(t, e, status(client))
		})
	}
}

func TestBadClientCertificateRefused(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	e := startTLS(t, ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName), testToken)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	cases := map[string]struct {
		ca *testCA
		o  leafOpts
	}{
		"expired":             {ca, leafOpts{dnsNames: []string{peerName}, notAfter: time.Now().Add(-time.Minute)}},
		"another CA":          {other, leafOpts{dnsNames: []string{peerName}}},
		"serverAuth EKU only": {ca, leafOpts{dnsNames: []string{peerName}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// A hand-built client: ConfigureClient itself refuses an expired pair.
			certPEM, keyPEM, _ := c.ca.issue(t, c.o)
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: pool, ServerName: serverName, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
			}}}
			defer hc.CloseIdleConnections()
			wantRefusedAtConnection(t, e, status(refv1connect.NewReportServiceClient(hc, e.url)))
		})
	}
}

func TestPlainClientRefusedWhenMTLSRequired(t *testing.T) {
	ca := newCA(t)
	e := startTLS(t, ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName), testToken)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	noCert := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS13},
	}}
	plain := &http.Client{Timeout: 5 * time.Second}
	for name, hc := range map[string]struct {
		hc  *http.Client
		url string
	}{"TLS without a client certificate": {noCert, e.url}, "plain HTTP": {plain, "http" + strings.TrimPrefix(e.url, "https")}} {
		t.Run(name, func(t *testing.T) {
			defer hc.hc.CloseIdleConnections()
			client := refv1connect.NewReportServiceClient(hc.hc, hc.url)
			wantRefusedAtConnection(t, e, status(client))
		})
	}
}

func TestClientVerifiesServer(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	e := startTLS(t, ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName), testToken)
	good := ca.files(t, leafOpts{dnsNames: []string{peerName}})

	wrongName := refv1connect.NewReportServiceClient(mtlsClient(t, good, "elsewhere.home"), e.url)
	wantRefusedAtConnection(t, e, status(wrongName))

	otherCA := good
	otherCA.CAFile = other.files(t, leafOpts{dnsNames: []string{peerName}}).CAFile
	wantRefusedAtConnection(t, e, status(refv1connect.NewReportServiceClient(mtlsClient(t, otherCA, serverName), e.url)))

	if err := status(refv1connect.NewReportServiceClient(mtlsClient(t, good, serverName), e.url)); err != nil {
		t.Fatalf("good client refused: %v", err)
	}
}

func TestTLSBelow13Refused(t *testing.T) {
	ca := newCA(t)
	e := startTLS(t, ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName), testToken)
	cfg := ca.files(t, leafOpts{dnsNames: []string{peerName}})
	pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: serverName, Certificates: []tls.Certificate{pair}, MaxVersion: tls.VersionTLS12,
	}}}
	defer hc.CloseIdleConnections()
	wantRefusedAtConnection(t, e, status(refv1connect.NewReportServiceClient(hc, e.url)))
}

func TestPeerBecomesServicePrincipal(t *testing.T) {
	e, client := pair(t, leafOpts{cn: "ignored", dnsNames: []string{"x.home", peerName}}, peerName)
	if err := status(client); err != nil {
		t.Fatal(err)
	}
	lines := logLines(t, e.logs)
	if len(lines) != 1 || lines[0]["principal"] != "service" || lines[0]["service"] != peerName {
		t.Fatalf("log lines %v, want one naming service %s", lines, peerName)
	}
}

// A verified peer is one more service principal: it still passes validate and authorize,
// is refused where the token-based internal caller is, and is never that internal caller.
func TestPeerStillPassesValidateAndAuthorize(t *testing.T) {
	e, client := pair(t, leafOpts{dnsNames: []string{peerName}}, peerName)
	ctx := context.Background()
	update := func(kv ...string) error {
		_, err := client.UpdateReport(ctx, withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, kv...))
		return err
	}
	purge := func(kv ...string) error {
		_, err := client.PurgeReports(ctx, withHeaders(&refv1.PurgeReportsRequest{OlderThanDays: 30}, kv...))
		return err
	}

	wantCode(t, update(), connect.CodePermissionDenied)
	wantCode(t, update("Authorization", "Bearer "+testToken), connect.CodePermissionDenied)
	wantCode(t, update("Authorization", "Bearer "+strings.Repeat("f", len(testToken))), connect.CodeUnauthenticated)
	wantCode(t, purge("Authorization", "Bearer "+strings.Repeat("f", len(testToken))), connect.CodeUnauthenticated)
	_, err := client.UpdateReport(ctx, connect.NewRequest(&refv1.UpdateReportRequest{ReportId: "r1"}))
	wantCode(t, err, connect.CodeInvalidArgument)
	if n := e.svc.Calls(refv1connect.ReportServiceUpdateReportProcedure); n != 0 {
		t.Fatalf("permission-gated method ran %d times", n)
	}

	wantCode(t, purge(), connect.CodePermissionDenied)
	if n := e.svc.Calls(refv1connect.ReportServicePurgeReportsProcedure); n != 0 {
		t.Fatalf("service-only method ran %d times for a peer", n)
	}
	if err := purge("Authorization", "Bearer "+testToken); err != nil {
		t.Fatalf("internal token over mTLS refused: %v", err)
	}
}

func TestPeerAuthenticatorIgnoresPlainConnections(t *testing.T) {
	ca := newCA(t)
	srv := &http.Server{}
	peers, err := ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName).ConfigureServer(srv, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if p, ok, err := peers.Authenticate(context.Background(), http.Header{}); ok || err != nil || p.Kind != principal.Anonymous {
		t.Fatalf("got %+v ok=%v err=%v, want no opinion", p, ok, err)
	}
}

func TestConfigureRefusesBadSettings(t *testing.T) {
	ca := newCA(t)
	good := ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	missing := filepath.Join(t.TempDir(), "absent")
	notPEM := filepath.Join(t.TempDir(), "junk")
	writeFile(t, notPEM, []byte("not a certificate"))

	cases := []struct {
		name, want string
		mutate     func(*rpc.TLSConfig)
	}{
		{"internal peer", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{peerName, principal.InternalService} }},
		{"empty peer", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{""} }},
		{"uppercase peer", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"Billing.home"} }},
		{"trailing dot", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"billing.home."} }},
		{"wildcard", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"*.home"} }},
		{"space", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"billing home"} }},
		{"underscore", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"bill_ing.home"} }},
		{"leading hyphen", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"-billing.home"} }},
		{"empty label", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{"billing..home"} }},
		{"long label", "AllowedPeers", func(c *rpc.TLSConfig) { c.AllowedPeers = []string{strings.Repeat("a", 64) + ".home"} }},
		{"expired cert", "CertFile", func(c *rpc.TLSConfig) {
			x := ca.files(t, leafOpts{dnsNames: []string{serverName}, notAfter: time.Now().Add(-time.Minute)})
			c.CertFile, c.KeyFile = x.CertFile, x.KeyFile
		}},
		{"cert not yet valid", "CertFile", func(c *rpc.TLSConfig) {
			x := ca.files(t, leafOpts{dnsNames: []string{serverName}, notBefore: time.Now().Add(time.Hour), notAfter: time.Now().Add(2 * time.Hour)})
			c.CertFile, c.KeyFile = x.CertFile, x.KeyFile
		}},
		{"missing cert", "CertFile", func(c *rpc.TLSConfig) { c.CertFile = missing }},
		{"mismatched key", "KeyFile", func(c *rpc.TLSConfig) { c.KeyFile = ca.files(t, leafOpts{dnsNames: []string{serverName}}).KeyFile }},
		{"missing CA", "CAFile", func(c *rpc.TLSConfig) { c.CAFile = missing }},
		{"CA not PEM", "CAFile", func(c *rpc.TLSConfig) { c.CAFile = notPEM }},
	}
	for _, c := range cases {
		cfg := good
		c.mutate(&cfg)
		err := func() error { _, err := cfg.ConfigureServer(&http.Server{}, logger); return err }()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: server err %v, want one naming %s", c.name, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), missing) || strings.Contains(err.Error(), "home")) {
			t.Errorf("%s: err %q echoes a value", c.name, err)
		}
		if c.want == "AllowedPeers" {
			continue
		}
		if err := cfg.ConfigureClient(&http.Client{}, serverName, logger); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: client err %v, want one naming %s", c.name, err, c.want)
		}
	}
	if err := good.ConfigureClient(&http.Client{}, "", logger); err == nil {
		t.Error("client with no server name accepted")
	}
	if _, err := good.ConfigureServer(&http.Server{}, nil); err == nil {
		t.Error("server with no logger accepted")
	}
	if _, err := good.ConfigureServer(&http.Server{TLSConfig: &tls.Config{}}, logger); err == nil || !strings.Contains(err.Error(), "TLSConfig") {
		t.Errorf("server with a TLSConfig already set: err %v, want one naming TLSConfig", err)
	}
	ok := good
	ok.AllowedPeers = []string{"billing.home", "a-1.b2.example", "single"}
	if _, err := ok.ConfigureServer(&http.Server{}, logger); err != nil {
		t.Errorf("valid peer names refused: %v", err)
	}
}

func TestCertificatesReloadWhenFilesChange(t *testing.T) {
	ca := newCA(t)
	srvCfg := ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName)
	e := startTLS(t, srvCfg, testToken)
	cliCfg := ca.files(t, leafOpts{dnsNames: []string{peerName}})
	logs := &syncBuffer{}
	hc := &http.Client{Timeout: 5 * time.Second}
	if err := cliCfg.ConfigureClient(hc, serverName, slog.New(slog.NewJSONHandler(logs, nil))); err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()

	// get makes a fresh connection and returns the server's leaf serial and the client serial it saw.
	get := func() (server, client string) {
		t.Helper()
		hc.CloseIdleConnections()
		res, err := hc.Get(e.url + "/serial")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.TLS.PeerCertificates[0].SerialNumber.String(), string(b)
	}
	rotate := func(cfg rpc.TLSConfig, name string) string {
		cert, key, sn := ca.issue(t, leafOpts{dnsNames: []string{name}})
		writeFile(t, cfg.CertFile, cert)
		writeFile(t, cfg.KeyFile, key)
		return sn.String()
	}

	srv0, cli0 := get()
	srv1, cli1 := rotate(srvCfg, serverName), rotate(cliCfg, peerName)
	if s, c := get(); s != srv1 || c != cli1 || s == srv0 || c == cli0 {
		t.Fatalf("after rotation got server %s client %s, want %s %s", s, c, srv1, cli1)
	}

	// A well-formed pair outside its validity keeps the last good one.
	for _, o := range []leafOpts{
		{dnsNames: []string{serverName}, notAfter: time.Now().Add(-time.Minute)},
		{dnsNames: []string{serverName}, notBefore: time.Now().Add(time.Hour), notAfter: time.Now().Add(2 * time.Hour)},
	} {
		cert, key, _ := ca.issue(t, o)
		writeFile(t, srvCfg.CertFile, cert)
		writeFile(t, srvCfg.KeyFile, key)
		for range 2 {
			if s, _ := get(); s != srv1 {
				t.Fatalf("pair outside validity: server %s, want last good %s", s, srv1)
			}
		}
	}
	if n := strings.Count(e.tlsLog.String(), `"error_class":"outside_validity"`); n != 2 {
		t.Fatalf("%d outside_validity lines for two bad pairs, want 2:\n%s", n, e.tlsLog)
	}

	// A half-written pair keeps the last good one and says why, without the file's contents.
	newCert, _, _ := ca.issue(t, leafOpts{dnsNames: []string{peerName}})
	writeFile(t, cliCfg.CertFile, newCert)
	writeFile(t, srvCfg.KeyFile, []byte("garbage"))
	for range 2 {
		if s, c := get(); s != srv1 || c != cli1 {
			t.Fatalf("broken files: got server %s client %s, want last good %s %s", s, c, srv1, cli1)
		}
	}
	for name, l := range map[string]*syncBuffer{"server": e.tlsLog, "client": logs} {
		if n := strings.Count(l.String(), `"error_class":"invalid_pair"`); n != 1 {
			t.Errorf("%s: %d invalid_pair lines, want 1:\n%s", name, n, l)
		}
		if strings.Contains(l.String(), "BEGIN") || strings.Contains(l.String(), "garbage") {
			t.Errorf("%s: log carries file contents:\n%s", name, l)
		}
	}
	if err := os.Remove(srvCfg.CertFile); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if s, _ := get(); s != srv1 {
			t.Fatalf("missing file: server %s, want last good %s", s, srv1)
		}
	}
	if n := strings.Count(e.tlsLog.String(), `"error_class":"read_failed"`); n != 1 {
		t.Fatalf("%d read_failed lines, want 1:\n%s", n, e.tlsLog)
	}
	if !strings.Contains(e.tlsLog.String(), "CertFile") {
		t.Fatalf("log does not name the setting:\n%s", e.tlsLog)
	}
}

// The files are read again only when a file's modification time or size changes.
func TestKeyPairReadOnlyWhenFileStatChanges(t *testing.T) {
	ca := newCA(t)
	srvCfg := ca.files(t, leafOpts{dnsNames: []string{serverName}}, peerName)
	e := startTLS(t, srvCfg, testToken)
	hc := mtlsClient(t, ca.files(t, leafOpts{dnsNames: []string{peerName}}), serverName)
	get := func() string {
		t.Helper()
		hc.CloseIdleConnections()
		res, err := hc.Get(e.url + "/serial")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.TLS.PeerCertificates[0].SerialNumber.String()
	}
	first := get()
	info, err := os.Stat(srvCfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, srvCfg.KeyFile, bytes.Repeat([]byte("x"), int(info.Size())))
	if err := os.Chtimes(srvCfg.KeyFile, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if s := get(); s != first || strings.Contains(e.tlsLog.String(), "error_class") {
		t.Fatalf("unchanged stat: server %s (want %s), log:\n%s", s, first, e.tlsLog)
	}
	later := info.ModTime().Add(time.Second)
	if err := os.Chtimes(srvCfg.KeyFile, later, later); err != nil {
		t.Fatal(err)
	}
	if s := get(); s != first || !strings.Contains(e.tlsLog.String(), `"error_class":"invalid_pair"`) {
		t.Fatalf("changed stat: server %s (want %s), log:\n%s", s, first, e.tlsLog)
	}
}
