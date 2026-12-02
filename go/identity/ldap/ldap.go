// Package ldap is the directory identity source: it proves a password by binding to the platform's LDAP directory as
// the person, and reads the person's groups as the tenant's read-only service account.
package ldap

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/davcs86/homelab-node-kit/go/identity"
)

// Issuer is the issuer of every identity this source proves; a person's subject is their entryUUID.
const Issuer = "ldap"

// The limits on each directory operation, and on how many sign-ins use the directory at once.
const (
	dialTimeout   = 5 * time.Second
	bindTimeout   = 5 * time.Second
	searchTimeout = 5 * time.Second
	// maxConcurrent sign-ins hold a directory connection at a time (each holds one); others wait up to queueTimeout.
	maxConcurrent = 8
	queueTimeout  = 5 * time.Second
	// maxPasswordLen bounds what is sent to the directory, as the local source bounds what it hashes.
	maxPasswordLen = 1024
	// refusalFloor is the least time a refusal the directory decided takes, so an unknown username and a wrong
	// password take the same time; the platform's directory decides either in under 200 ms.
	refusalFloor = 500 * time.Millisecond
)

// Settings are the API's LDAP_* variables, which the platform sets for a tenant listing ldap in identity.
type Settings struct {
	// URL is ldaps://host[:port]; ldap:// only to a loopback host, for tests.
	URL    string `env:"LDAP_URL,required"`
	BaseDN string `env:"LDAP_BASE_DN,required"`
	// BindDN and BindPassword are the tenant's read-only service account; the password is a secret.
	BindDN       string `env:"LDAP_BIND_DN,required"`
	BindPassword string `env:"LDAP_BIND_PASSWORD,required"`
	// CAFile holds the PEM certificate of the CA that signed the directory's; needed for ldaps.
	CAFile string `env:"LDAP_CA_FILE"`
}

// Source proves people against the directory.
type Source struct {
	url, bindDN, bindPassword string
	tls                       *tls.Config
	people, groups            *goldap.DN
	peopleBase                string
	tenant                    string
	slots                     chan struct{}
	queueTimeout, floor       time.Duration
}

var _ identity.Source = (*Source)(nil)

var (
	// The URL as written: a lower-case scheme, a host and an optional port, nothing else.
	ldapsURL = regexp.MustCompile(`^ldaps://([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:.]+\])(:[0-9]{1,5})?$`)
	// loopbackLDAP is plain ldap to a loopback host as written: the kit's loopback rule for plain http issuers.
	loopbackLDAP = regexp.MustCompile(`^ldap://(localhost|127(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}|\[::1\])(:[0-9]{1,5})?$`)
)

// New checks s and returns the source for the tenant named tenant. Every refusal names the variable and the rule,
// never a value.
func New(s Settings, tenant string) (*Source, error) {
	src := &Source{url: s.URL, bindDN: s.BindDN, bindPassword: s.BindPassword, tenant: tenant,
		slots: make(chan struct{}, maxConcurrent), queueTimeout: queueTimeout, floor: refusalFloor}
	switch {
	case ldapsURL.MatchString(s.URL):
		if s.CAFile == "" {
			return nil, errors.New("config: LDAP_CA_FILE is required for ldaps: the directory's certificate is verified against it")
		}
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, errors.New("config: LDAP_CA_FILE cannot be read")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("config: LDAP_CA_FILE holds no PEM certificate")
		}
		u, err := url.Parse(s.URL)
		if err != nil {
			return nil, errors.New("config: LDAP_URL is not a URL")
		}
		src.tls = &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	case loopbackLDAP.MatchString(s.URL):
	default:
		return nil, errors.New("config: LDAP_URL must be ldaps://<host>[:<port>], or ldap:// only to localhost, 127.x.y.z " +
			"or [::1], with nothing after the port; StartTLS is not used")
	}
	if u, err := url.Parse(s.URL); err != nil || !validPort(u.Port()) {
		return nil, errors.New("config: LDAP_URL has a port outside 1 to 65535")
	}
	base, err := goldap.ParseDN(s.BaseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, errors.New("config: LDAP_BASE_DN is not a distinguished name such as dc=example,dc=test")
	}
	if dn, err := goldap.ParseDN(s.BindDN); err != nil || len(dn.RDNs) == 0 {
		return nil, errors.New("config: LDAP_BIND_DN is not a distinguished name")
	}
	src.peopleBase = "ou=people," + s.BaseDN
	if src.people, err = goldap.ParseDN(src.peopleBase); err != nil {
		return nil, errors.New("config: LDAP_BASE_DN is not a distinguished name such as dc=example,dc=test")
	}
	if src.groups, err = goldap.ParseDN("ou=groups," + s.BaseDN); err != nil {
		return nil, errors.New("config: LDAP_BASE_DN is not a distinguished name such as dc=example,dc=test")
	}
	return src, nil
}

func validPort(p string) bool {
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// Name is the source's issuer.
func (s *Source) Name() string { return Issuer }

// UnavailableError is a sign-in the directory could not decide; Reason names the step for the server's log.
type UnavailableError struct {
	Reason string
	Err    error
}

func (e *UnavailableError) Error() string {
	if e.Err == nil {
		return "ldap: unavailable (" + e.Reason + ")"
	}
	return "ldap: unavailable (" + e.Reason + "): " + e.Err.Error()
}

func (e *UnavailableError) Is(target error) bool { return target == identity.ErrUnavailable }
func (e *UnavailableError) Unwrap() error        { return e.Err }

func unavailable(reason string, err error) error { return &UnavailableError{Reason: reason, Err: err} }

// Authenticate proves username's password. A wrong password, an unknown username, one held by several entries and
// a username no account could carry are each ErrInvalidCredentials; a directory that cannot answer is an
// *UnavailableError. Groups are the names of the person's groups under ou=groups, and none outside the tenant's
// access group.
func (s *Source) Authenticate(ctx context.Context, username, password string) (identity.Result, error) {
	name := identity.FoldUsername(username)
	// An empty password would be an unauthenticated bind, which succeeds.
	if password == "" || len(password) > maxPasswordLen || !identity.UsernamePattern.MatchString(name) {
		return identity.Result{}, identity.ErrInvalidCredentials
	}
	start := time.Now()
	res, err := s.decide(ctx, name, password)
	if errors.Is(err, identity.ErrInvalidCredentials) {
		wait := time.NewTimer(s.floor - time.Since(start))
		defer wait.Stop()
		select {
		case <-wait.C:
		case <-ctx.Done():
		}
	}
	return res, err
}

// decide asks the directory, holding one of the slots that bound its load.
func (s *Source) decide(ctx context.Context, name, password string) (identity.Result, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return identity.Result{}, err
	}
	defer release()
	entry, err := s.find(ctx, name)
	if err != nil {
		return identity.Result{}, err
	}
	// Someone no single entry holds costs the same bind: a random password against an entry that exists, so the
	// directory verifies a password either way.
	dn, secret := s.bindDN, rand.Text()
	if entry != nil {
		dn, secret = entry.DN, password
	}
	if err := s.prove(ctx, dn, secret); err != nil {
		return identity.Result{}, err
	}
	if entry == nil {
		return identity.Result{}, identity.ErrInvalidCredentials
	}
	subject := entry.GetEqualFoldAttributeValues("entryUUID")
	if len(subject) != 1 || subject[0] == "" {
		return identity.Result{}, unavailable("entry", errors.New("the person's entry has no single entryUUID"))
	}
	return identity.Result{Issuer: Issuer, Subject: subject[0], Username: entry.GetEqualFoldAttributeValue("uid"),
		Groups: s.groupNames(entry.GetEqualFoldAttributeValues("memberOf"))}, nil
}

func (s *Source) acquire(ctx context.Context) (func(), error) {
	timer := time.NewTimer(s.queueTimeout)
	defer timer.Stop()
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	case <-timer.C:
		return nil, unavailable("busy", nil)
	case <-ctx.Done():
		return nil, unavailable("canceled", ctx.Err())
	}
}

// dial connects; the connection is closed when ctx ends, and the caller closes it on every path.
func (s *Source) dial(ctx context.Context) (*goldap.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, unavailable("canceled", err)
	}
	opts := []goldap.DialOpt{goldap.DialWithDialer(&net.Dialer{Timeout: dialTimeout})}
	if s.tls != nil {
		opts = append(opts, goldap.DialWithTLSConfig(s.tls))
	}
	conn, err := goldap.DialURL(s.url, opts...)
	if err != nil {
		var verify *tls.CertificateVerificationError
		var record tls.RecordHeaderError
		var alert tls.AlertError
		if errors.As(err, &verify) || errors.As(err, &record) || errors.As(err, &alert) {
			return nil, nil, unavailable("tls", err)
		}
		return nil, nil, unavailable("dial", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, func() { stop(); _ = conn.Close() }, nil
}

// find returns the one entry under ou=people whose uid is name, or nil when none or several are.
func (s *Source) find(ctx context.Context, name string) (*goldap.Entry, error) {
	conn, done, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	conn.SetTimeout(bindTimeout)
	if err := conn.Bind(s.bindDN, s.bindPassword); err != nil {
		return nil, unavailable("service_bind", err)
	}
	conn.SetTimeout(searchTimeout)
	res, err := conn.Search(goldap.NewSearchRequest(s.peopleBase, goldap.ScopeSingleLevel, goldap.NeverDerefAliases,
		2, int(searchTimeout/time.Second), false, personFilter(name), []string{"uid", "entryUUID", "memberOf"}, nil))
	switch {
	case goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded):
		return nil, nil
	case err != nil:
		return nil, unavailable("search", err)
	case len(res.Entries) != 1:
		return nil, nil
	}
	e := res.Entries[0]
	dn, err := goldap.ParseDN(e.DN)
	if err != nil || len(dn.RDNs) != len(s.people.RDNs)+1 || !s.people.AncestorOfFold(dn) ||
		identity.FoldUsername(e.GetEqualFoldAttributeValue("uid")) != name {
		return nil, nil
	}
	return e, nil
}

// prove binds as dn with password on a connection of its own; a wrong password is ErrInvalidCredentials.
func (s *Source) prove(ctx context.Context, dn, password string) error {
	conn, done, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer done()
	conn.SetTimeout(bindTimeout)
	err = conn.Bind(dn, password)
	switch {
	case err == nil:
		return nil
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials):
		return identity.ErrInvalidCredentials
	}
	return unavailable("user_bind", err)
}

// personFilter matches uid equal to name, every special character escaped (RFC 4515).
func personFilter(name string) string {
	return "(uid=" + goldap.EscapeFilter(identity.FoldUsername(name)) + ")"
}

// groupNames returns the cn of each memberOf value naming an entry directly under ou=groups; outside the tenant's
// access group (the group named after it) the person holds none of its groups, so none is returned.
func (s *Source) groupNames(memberOf []string) []string {
	names := []string{}
	access := false
	for _, v := range memberOf {
		dn, err := goldap.ParseDN(v)
		if err != nil || len(dn.RDNs) != len(s.groups.RDNs)+1 || !s.groups.AncestorOfFold(dn) ||
			len(dn.RDNs[0].Attributes) != 1 || !strings.EqualFold(dn.RDNs[0].Attributes[0].Type, "cn") {
			continue
		}
		cn := dn.RDNs[0].Attributes[0].Value
		access = access || cn == s.tenant
		names = append(names, cn)
	}
	if !access {
		return []string{}
	}
	return names
}
