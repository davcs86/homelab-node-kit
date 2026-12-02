package ldap

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/internal/ldaptest"
)

const (
	base   = "dc=example,dc=test"
	tenant = "ref"
)

type dir struct {
	srv      *ldaptest.Server
	svcDN    string
	svcPass  string
	people   map[string]string // uid -> password
	settings Settings
}

func dn(uid string) string { return "uid=" + uid + ",ou=people," + base }
func group(cn string) string {
	return "cn=" + cn + ",ou=groups," + base
}

// person adds a person in groups (by cn) and returns their password.
func (d *dir) person(uid string, groups ...string) string {
	pw := rand.Text()
	var member []string
	for _, g := range groups {
		member = append(member, group(g))
	}
	d.srv.Add(ldaptest.Entry{DN: dn(uid), Password: pw, Attrs: map[string][]string{
		"uid": {uid}, "entryUUID": {"uuid-" + uid}, "objectClass": {"person"}, "memberOf": member,
	}})
	d.people[uid] = pw
	return pw
}

func newDir(t *testing.T, srv *ldaptest.Server) *dir {
	t.Helper()
	d := &dir{srv: srv, svcDN: dn("svc-ref"), svcPass: rand.Text(), people: map[string]string{}}
	srv.Add(ldaptest.Entry{DN: d.svcDN, Password: d.svcPass, Reader: true, Attrs: map[string][]string{"uid": {"svc-ref"}}})
	d.settings = Settings{URL: srv.URL, BaseDN: base, BindDN: d.svcDN, BindPassword: d.svcPass}
	t.Cleanup(func() { srv.WaitClosed(t) })
	return d
}

func plainDir(t *testing.T) *dir { return newDir(t, ldaptest.Start(t)) }

// source returns the source over d without the refusal floor, which TestRefusalsTakeTheFloor covers.
func (d *dir) source(t *testing.T) *Source {
	t.Helper()
	s, err := New(d.settings, tenant)
	if err != nil {
		t.Fatal(err)
	}
	s.floor = 0
	s.dialTimeout, s.bindTimeout, s.searchTimeout = time.Second, 500*time.Millisecond, 500*time.Millisecond
	return s
}

func TestBindAsUserProvesPassword(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor", "staff")
	res, err := d.source(t).Authenticate(context.Background(), "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	want := identity.Result{Issuer: Issuer, Subject: "uuid-ana", Username: "ana", Groups: []string{"ref", "ref-editor", "staff"}}
	slices.Sort(res.Groups)
	if res.Issuer != want.Issuer || res.Subject != want.Subject || res.Username != want.Username || !slices.Equal(res.Groups, want.Groups) {
		t.Fatalf("result %+v, want %+v", res, want)
	}
	binds := d.srv.Binds()
	if len(binds) != 2 || binds[0].DN != d.svcDN || binds[1].DN != dn("ana") || !binds[1].Password {
		t.Fatalf("binds %+v: want the service account, then ana with her password", binds)
	}
}

func TestWrongPasswordRefused(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	_, err := d.source(t).Authenticate(context.Background(), "ana", pw+"-wrong")
	if !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("err %v, want ErrInvalidCredentials", err)
	}
}

func TestEmptyPasswordBindsNothing(t *testing.T) {
	d := plainDir(t)
	d.person("ana", "ref", "ref-editor")
	_, err := d.source(t).Authenticate(context.Background(), "ana", "")
	if !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("err %v, want ErrInvalidCredentials", err)
	}
	if b := d.srv.Binds(); len(b) != 0 {
		t.Fatalf("binds %+v: an empty password must reach no bind", b)
	}
}

func TestUnknownUserAndWrongPasswordAreIndistinguishable(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	s := d.source(t)
	_, wrong := s.Authenticate(context.Background(), "ana", pw+"-wrong")
	wrongBinds := len(d.srv.Binds())
	_, unknown := s.Authenticate(context.Background(), "nobody", pw)
	unknownBinds := len(d.srv.Binds()) - wrongBinds
	if wrong != unknown || !errors.Is(wrong, identity.ErrInvalidCredentials) {
		t.Fatalf("wrong password %v, unknown user %v: want the same ErrInvalidCredentials", wrong, unknown)
	}
	// No stand-in bind: an unknown user costs the service bind only; the floor hides the difference.
	if wrongBinds != 2 || unknownBinds != 1 {
		t.Fatalf("binds: wrong password %d, unknown user %d; want 2 and 1", wrongBinds, unknownBinds)
	}
}

// TestTheServiceAccountIsNoPerson: its name, with its password or any other, answers as an unknown user, and nothing
// binds as it but the service bind itself.
func TestTheServiceAccountIsNoPerson(t *testing.T) {
	d := plainDir(t)
	// Its entry as a person would be: in the tenant and a role group, with an entryUUID.
	d.srv.Replace(ldaptest.Entry{DN: d.svcDN, Password: d.svcPass, Reader: true, Attrs: map[string][]string{
		"uid": {"svc-ref"}, "entryUUID": {"uuid-svc"}, "memberOf": {group("ref"), group("ref-admin")}}})
	s := d.source(t)
	_, unknown := s.Authenticate(context.Background(), "nobody", d.svcPass)
	for _, pw := range []string{d.svcPass, "another-password"} {
		before := len(d.srv.Binds())
		_, err := s.Authenticate(context.Background(), "SVC-REF", pw)
		if err != unknown {
			t.Fatalf("err %v, want the unknown user's %v", err, unknown)
		}
		if n := len(d.srv.Binds()) - before; n != 1 {
			t.Fatalf("%d binds, want the service bind only", n)
		}
	}
}

// TestOutsideTheTenantIsNeverBoundAs: a person outside the tenant's access group gets the wrong-password answer
// whether the password is right or not, and is never bound as; the answer still names who they are, for recording.
func TestOutsideTheTenantIsNeverBoundAs(t *testing.T) {
	d := plainDir(t)
	pw := d.person("bob", "ref-editor", "other")
	s := d.source(t)
	var answers []error
	for _, try := range []string{pw, pw + "-wrong"} {
		before := len(d.srv.Binds())
		res, err := s.Authenticate(context.Background(), "bob", try)
		var out *NotInTenantError
		if !errors.Is(err, identity.ErrInvalidCredentials) || !errors.As(err, &out) || out.Result.Subject != "uuid-bob" ||
			res.Subject != "" {
			t.Fatalf("%+v, %v; want not-in-tenant naming uuid-bob, and no result", res, err)
		}
		if n := len(d.srv.Binds()) - before; n != 1 {
			t.Fatalf("%d binds, want the service bind only", n)
		}
		answers = append(answers, err)
	}
	if answers[0].Error() != answers[1].Error() || answers[0].Error() != identity.ErrInvalidCredentials.Error() {
		t.Fatalf("answers %q and %q, want both %q", answers[0], answers[1], identity.ErrInvalidCredentials)
	}
}

func TestHostileUsernamesNeverWidenTheSearch(t *testing.T) {
	d := plainDir(t)
	for _, uid := range []string{"ana", "admin", "bob"} {
		d.person(uid, "ref", "ref-editor")
	}
	pw := d.people["ana"]
	s := d.source(t)
	hostile := []string{"*", "a)(uid=*", "admin)(|(uid=*", "ana\x00", "an\x00a", "ana,ou=people", `ana\2a`, `\`,
		" ana", "ana ", " ana ", strings.Repeat("a", 10_000), "ANA*", "(uid=*)"}
	for _, u := range hostile {
		filters, conns := len(d.srv.Filters()), d.srv.Accepted()
		if res, err := s.Authenticate(context.Background(), u, pw); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("username %q: %+v, %v; want ErrInvalidCredentials", u, res, err)
		}
		got := d.srv.Filters()[filters:]
		switch want := "(uid=" + goldap.EscapeFilter(identity.FoldUsername(u)) + ")"; {
		case d.srv.Accepted() == conns:
			// Refused before any connection.
		case len(got) != 1 || got[0] != want:
			t.Fatalf("username %q reached the directory as filters %q, want exactly %q", u, got, want)
		}
	}
	// A name that is legal, in another case, is matched as itself.
	if _, err := s.Authenticate(context.Background(), "ANA", pw); err != nil {
		t.Fatalf("ANA: %v", err)
	}
}

func TestPersonFilterIsLiteral(t *testing.T) {
	for in, want := range map[string]string{
		"*":              `(uid=\2a)`,
		"a)(uid=*":       `(uid=a\29\28uid=\2a)`,
		"admin)(|(uid=*": `(uid=admin\29\28|\28uid=\2a)`,
		"a\x00b":         `(uid=a\00b)`,
		`a\b`:            `(uid=a\5cb)`,
		"a,b":            `(uid=a,b)`,
		" a ":            `(uid= a )`,
		"ANA":            `(uid=ana)`,
		"café":           `(uid=caf\c3\a9)`,
		"x\u2028":        `(uid=x\e2\80\a8)`,
	} {
		if got := personFilter(in); got != want {
			t.Errorf("personFilter(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTwoEntriesForOneUsernameRefused(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	d.srv.Add(ldaptest.Entry{DN: "uid=ana2,ou=people," + base, Password: pw, Attrs: map[string][]string{
		"uid": {"ana"}, "entryUUID": {"uuid-ana2"}, "memberOf": {group("ref"), group("ref-admin")},
	}})
	if _, err := d.source(t).Authenticate(context.Background(), "ana", pw); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("err %v, want ErrInvalidCredentials", err)
	}
}

func TestGroupsAreTheTenantsOnlyWithItsAccessGroup(t *testing.T) {
	d := plainDir(t)
	in := d.person("ana", "ref", "ref-editor")
	d.srv.Add(ldaptest.Entry{DN: dn("eve"), Password: in, Attrs: map[string][]string{
		"uid": {"eve"}, "entryUUID": {"uuid-eve"},
		// Group-like values outside ou=groups,<base> are not groups of this directory.
		"memberOf": {group("ref"), "cn=ref-admin,ou=groups,dc=other,dc=test", "cn=ref-admin,ou=people," + base,
			"cn=ref-admin+uid=x,ou=groups," + base, "not a dn", "cn=ref-editor,ou=groups," + base},
	}})
	s := d.source(t)
	res, err := s.Authenticate(context.Background(), "ana", in)
	if err != nil || !slices.Contains(res.Groups, "ref-editor") {
		t.Fatalf("ana: %+v, %v", res, err)
	}
	clara := d.person("clara", "ref")
	res, err = s.Authenticate(context.Background(), "clara", clara)
	if err != nil || !slices.Equal(res.Groups, []string{"ref"}) {
		t.Fatalf("clara, in the access group only: %+v, %v; want a proven identity holding that group", res, err)
	}
	res, err = s.Authenticate(context.Background(), "eve", in)
	slices.Sort(res.Groups)
	if err != nil || !slices.Equal(res.Groups, []string{"ref", "ref-editor"}) {
		t.Fatalf("eve: %+v, %v; want only the groups under ou=groups,%s", res, err, base)
	}
}

func TestDirectoryFailuresAreUnavailable(t *testing.T) {
	// checked: the person's password reached the directory before it failed.
	cases := map[string]struct {
		reason  string
		checked bool
		break_  func(*dir)
	}{
		"directory down":       {"dial", false, func(d *dir) { d.srv.Stop() }},
		"service bind refused": {"service_bind", false, func(d *dir) { d.srv.Fail(ldaptest.Failure{BindDN: d.svcDN, Code: goldap.LDAPResultInvalidCredentials}) }},
		"search fails": {"search", false, func(d *dir) {
			d.srv.Fail(ldaptest.Failure{Search: true, Code: goldap.LDAPResultOther, Message: "no entry " + dn("ana")})
		}},
		"person bind fails otherwise": {"user_bind", true, func(d *dir) {
			d.srv.Fail(ldaptest.Failure{BindDN: dn("ana"), Code: goldap.LDAPResultUnwillingToPerform})
		}},
		"entry without entryUUID": {"entry", true, func(d *dir) {
			d.srv.Add(ldaptest.Entry{DN: dn("nouuid"), Password: d.people["ana"], Attrs: map[string][]string{"uid": {"nouuid"},
				"memberOf": {group("ref")}}})
		}},
		"service bind never answered": {"service_bind", false, func(d *dir) { d.srv.Fail(ldaptest.Failure{BindDN: d.svcDN, Hang: true}) }},
		"search never answered":       {"search", false, func(d *dir) { d.srv.Fail(ldaptest.Failure{Search: true, Hang: true}) }},
		"person bind never answered":  {"user_bind", true, func(d *dir) { d.srv.Fail(ldaptest.Failure{BindDN: dn("ana"), Hang: true}) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d := plainDir(t)
			pw := d.person("ana", "ref", "ref-editor")
			s := d.source(t)
			c.break_(d)
			who := "ana"
			if c.reason == "entry" {
				who = "nouuid"
			}
			_, err := s.Authenticate(context.Background(), who, pw)
			var u *UnavailableError
			if !errors.Is(err, identity.ErrUnavailable) || !errors.As(err, &u) || u.Reason != c.reason || u.PasswordChecked != c.checked {
				t.Fatalf("err %v (%+v), want unavailable with reason %s, password checked %t", err, u, c.reason, c.checked)
			}
			if strings.Contains(u.Class(), "ana") || u.Class() == "" {
				t.Fatalf("class %q: want the kind of failure only, never the directory's text", u.Class())
			}
			if strings.Contains(err.Error(), pw) || strings.Contains(err.Error(), d.svcPass) {
				t.Fatalf("the error holds a password: %v", err)
			}
		})
	}
}

func TestBusyDirectoryIsUnavailable(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	s := d.source(t)
	s.queueTimeout = 50 * time.Millisecond
	for range cap(s.slots) {
		s.slots <- struct{}{}
	}
	_, err := s.Authenticate(context.Background(), "ana", pw)
	var u *UnavailableError
	if !errors.As(err, &u) || u.Reason != "busy" {
		t.Fatalf("err %v, want unavailable (busy)", err)
	}
	if len(d.srv.Binds()) != 0 {
		t.Fatal("a sign-in past the bound reached the directory")
	}
	for range cap(s.slots) {
		<-s.slots
	}
	if _, err := s.Authenticate(context.Background(), "ana", pw); err != nil {
		t.Fatal(err)
	}
	if cap(s.slots) != maxConcurrent {
		t.Fatalf("bound %d, want %d", cap(s.slots), maxConcurrent)
	}
}

func TestTransportRule(t *testing.T) {
	ca := ldaptest.NewCA(t).File(t)
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := Settings{BaseDN: base, BindDN: dn("svc"), BindPassword: "s3cret-bind-password"}
	accepted := map[string]string{
		"ldaps://ldap.example.test:6360": ca,
		"ldaps://ldap.example.test":      ca,
		"ldap://localhost:3890":          "",
		"ldap://127.0.0.1:3890":          "",
		"ldap://127.10.0.1":              "",
		"ldap://[::1]:3890":              "",
	}
	for u, caFile := range accepted {
		s := ok
		s.URL, s.CAFile = u, caFile
		if _, err := New(s, tenant); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	refused := map[string]struct{ url, ca, names string }{
		"ldap to a host that is not loopback":      {"ldap://ldap.example.test:3890", "", "LDAP_URL"},
		"ldap to a name that starts loopback":      {"ldap://127.0.0.1.nip.io:3890", "", "LDAP_URL"},
		"ldap to upper-case localhost":             {"ldap://LOCALHOST:3890", "", "LDAP_URL"},
		"ldap to a short loopback IPv4":            {"ldap://127.1:3890", "", "LDAP_URL"},
		"ldap to a mapped loopback IPv6":           {"ldap://[::ffff:127.0.0.1]:3890", "", "LDAP_URL"},
		"ldap to 0.0.0.0":                          {"ldap://0.0.0.0:3890", "", "LDAP_URL"},
		"upper-case scheme":                        {"LDAPS://ldap.example.test", ca, "LDAP_URL"},
		"another scheme":                           {"ldapi://%2Frun%2Fldap", "", "LDAP_URL"},
		"a path":                                   {"ldaps://ldap.example.test/dc=example", ca, "LDAP_URL"},
		"credentials in the URL":                   {"ldaps://u:p@ldap.example.test", ca, "LDAP_URL"},
		"no host":                                  {"ldaps://", ca, "LDAP_URL"},
		"ldaps without a CA file":                  {"ldaps://ldap.example.test", "", "LDAP_CA_FILE"},
		"ldaps with a CA file that is missing":     {"ldaps://ldap.example.test", filepath.Join(t.TempDir(), "none.pem"), "LDAP_CA_FILE"},
		"ldaps with a file holding no certificate": {"ldaps://ldap.example.test", empty, "LDAP_CA_FILE"},
	}
	for name, c := range refused {
		s := ok
		s.URL, s.CAFile = c.url, c.ca
		_, err := New(s, tenant)
		if err == nil || !strings.Contains(err.Error(), c.names) {
			t.Errorf("%s: err %v, want a refusal naming %s", name, err, c.names)
			continue
		}
		if strings.Contains(err.Error(), ok.BindPassword) {
			t.Errorf("%s: the refusal holds the bind password: %v", name, err)
		}
	}
	for name, s := range map[string]Settings{
		"LDAP_BASE_DN": {URL: "ldap://localhost", BaseDN: "not a dn", BindDN: dn("svc"), BindPassword: "x"},
		"LDAP_BIND_DN": {URL: "ldap://localhost", BaseDN: base, BindDN: "not a dn", BindPassword: "x"},
	} {
		if _, err := New(s, tenant); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("err %v, want a refusal naming %s", err, name)
		}
	}
}

func TestLDAPSVerifiesTheServer(t *testing.T) {
	ca := ldaptest.NewCA(t)
	other := ldaptest.NewCA(t)
	day := time.Now().Add(24 * time.Hour)
	run := func(t *testing.T, srv *ldaptest.Server, caFile string) error {
		d := newDir(t, srv)
		pw := d.person("ana", "ref", "ref-editor")
		d.settings.CAFile = caFile
		_, err := d.source(t).Authenticate(context.Background(), "ana", pw)
		return err
	}
	t.Run("signed by the CA, for the host", func(t *testing.T) {
		if err := run(t, ldaptest.StartTLS(t, ca.Issue(t, "localhost", day)), ca.File(t)); err != nil {
			t.Fatal(err)
		}
	})
	for name, c := range map[string]struct {
		srv    func(t *testing.T) *ldaptest.Server
		caFile func(t testing.TB) string
	}{
		"a CA that did not sign it": {func(t *testing.T) *ldaptest.Server { return ldaptest.StartTLS(t, ca.Issue(t, "localhost", day)) },
			other.File},
		"a certificate for another host": {func(t *testing.T) *ldaptest.Server {
			return ldaptest.StartTLS(t, ca.Issue(t, "ldap.example.test", day))
		}, ca.File},
		"an expired certificate": {func(t *testing.T) *ldaptest.Server {
			return ldaptest.StartTLS(t, ca.Issue(t, "localhost", time.Now().Add(-time.Hour)))
		}, ca.File},
	} {
		t.Run(name, func(t *testing.T) {
			err := run(t, c.srv(t), c.caFile(t))
			var u *UnavailableError
			if !errors.As(err, &u) || u.Reason != "tls" {
				t.Fatalf("err %v, want unavailable (tls)", err)
			}
		})
	}
}

func TestContextEndsTheAttempt(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var u *UnavailableError
	if _, err := d.source(t).Authenticate(ctx, "ana", pw); !errors.As(err, &u) || u.Reason != "canceled" || u.PasswordChecked {
		t.Fatalf("err %v, want canceled before any password was checked", err)
	}
}

// TestCanceledMidBind: a caller gone while the person's bind is pending ends the attempt as canceled, not as an outage,
// with the password counted as checked; the connection is closed.
func TestCanceledMidBind(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	d.srv.Fail(ldaptest.Failure{BindDN: dn("ana"), Hang: true})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var u *UnavailableError
	if _, err := d.source(t).Authenticate(ctx, "ana", pw); !errors.As(err, &u) || u.Reason != "canceled" || !u.PasswordChecked {
		t.Fatalf("err %v (%+v), want canceled after the password was checked", err, u)
	}
}

// TestADeadlineInsideTheFloorAnswersAlike: cut short before the floor, a wrong password and an unknown user get the
// same answer, never the wrong-password one; nor does a success.
func TestADeadlineInsideTheFloorAnswersAlike(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	s := d.source(t)
	s.floor = time.Second
	for _, c := range []struct{ user, password string }{{"ana", pw + "x"}, {"nobody", pw}} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := s.Authenticate(ctx, c.user, c.password)
		cancel()
		var u *UnavailableError
		if !errors.As(err, &u) || u.Reason != "canceled" {
			t.Fatalf("%s: %v, want canceled", c.user, err)
		}
	}
}

// TestRefusalsTakeTheFloor: a wrong password and an unknown username are each answered no sooner than refusalFloor
// after the attempt began; a success is not held back.
func TestRefusalsTakeTheFloor(t *testing.T) {
	d := plainDir(t)
	pw := d.person("ana", "ref", "ref-editor")
	s, err := New(d.settings, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if s.floor != refusalFloor {
		t.Fatalf("floor %v, want %v", s.floor, refusalFloor)
	}
	s.floor = 200 * time.Millisecond
	for _, c := range []struct{ user, password string }{{"ana", pw + "x"}, {"nobody", pw}} {
		start := time.Now()
		if _, err := s.Authenticate(context.Background(), c.user, c.password); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("%s: %v", c.user, err)
		}
		if took := time.Since(start); took < s.floor {
			t.Fatalf("%s: refused after %v, before the floor", c.user, took)
		}
	}
	start := time.Now()
	if _, err := s.Authenticate(context.Background(), "ana", pw); err != nil || time.Since(start) >= s.floor {
		t.Fatalf("a success: %v after %v", err, time.Since(start))
	}
}
