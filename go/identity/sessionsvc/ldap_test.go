package sessionsvc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	goldap "github.com/go-ldap/ldap/v3"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/ldap"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/internal/ldaptest"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const ldapBase = "dc=example,dc=test"

type ldapEnv struct {
	*env
	svc     *Service
	dir     *ldaptest.Server
	svcDN   string
	secrets []string // every password the test made; none may reach a log line
}

func ldapDN(uid string) string { return "uid=" + uid + ",ou=people," + ldapBase }

// newLDAPEnv serves the session service with the directory as a source, beside local passwords when withLocal.
func newLDAPEnv(t *testing.T, authMode string, accounts identity.ExternalAccounts, withLocal bool) *ldapEnv {
	t.Helper()
	db, roles := kittest.OpenWith(t, kittest.AdminRolesYAML)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e := &ldapEnv{env: &env{db: db, clock: &clock{t: time.Now()}, logs: &syncBuffer{}}, dir: ldaptest.Start(t),
		svcDN: ldapDN("svc-ref")}
	svcPass := e.secret()
	e.dir.Add(ldaptest.Entry{DN: e.svcDN, Password: svcPass, Reader: true, Attrs: map[string][]string{"uid": {"svc-ref"}}})
	t.Cleanup(func() { e.dir.WaitClosed(t) })
	src, err := ldap.New(ldap.Settings{URL: e.dir.URL, BaseDN: ldapBase, BindDN: e.svcDN, BindPassword: svcPass}, "ref")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(e.logs, nil))
	var pw *local.Source
	if withLocal {
		pw = local.NewSource(db)
	}
	svc, err := New(db, pw, sessions, roles, authMode, log, WithLDAP(LDAP{Source: src, GroupPrefix: prefix, Accounts: accounts}))
	if err != nil {
		t.Fatal(err)
	}
	svc.now = e.clock.now
	svc.floor = 0
	e.svc = svc
	chain := rpc.NewHandler(maps.Clone(identityv1.Methods), []rpc.Authenticator{internal, sessions}, acl.NewAuthorizer(db, roles),
		rpc.WithLogger(log))
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewSessionServiceHandler(svc, chain))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e.client = identityv1connect.NewSessionServiceClient(srv.Client(), srv.URL)
	t.Cleanup(func() {
		for _, s := range e.secrets {
			if strings.Contains(e.logs.String(), s) {
				t.Errorf("a password reached the logs")
			}
		}
	})
	return e
}

func (e *ldapEnv) secret() string {
	s := rand.Text()
	e.secrets = append(e.secrets, s)
	return s
}

// person puts uid in the directory, in the groups named, and returns their password.
func (e *ldapEnv) person(uid string, groups ...string) string {
	pw := e.secret()
	e.setGroups(uid, pw, groups...)
	return pw
}

func (e *ldapEnv) setGroups(uid, pw string, groups ...string) {
	var member []string
	for _, g := range groups {
		member = append(member, "cn="+g+",ou=groups,"+ldapBase)
	}
	e.dir.Replace(ldaptest.Entry{DN: ldapDN(uid), Password: pw, Attrs: map[string][]string{
		"uid": {uid}, "entryUUID": {"uuid-" + uid}, "memberOf": member}})
}

// audits returns the audit lines' outcome for action.
func (e *ldapEnv) audits(t *testing.T, action string) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, line := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil || m["msg"] != "audit" || m["action"] != action {
			continue
		}
		s := map[string]string{}
		for k, v := range m {
			if str, ok := v.(string); ok {
				s[k] = str
			}
		}
		out = append(out, s)
	}
	return out
}

func (e *ldapEnv) wrote(t *testing.T) int {
	return e.count(t, "users") + e.count(t, "identities") + e.count(t, "sessions") + e.count(t, "directory_roles")
}

func TestLDAPRolesFromGroups(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor", "other-admin", "ref-nosuchrole")
	res, err := e.signIn("Ana", pw, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	u := res.GetUser()
	if u.GetUsername() != "ana" || !slices.Equal(u.GetRoles(), []string{"editor"}) || !slices.Contains(u.GetPermissions(), "report:write") {
		t.Fatalf("user %+v", u)
	}
	who, err := e.whoAmI(res.GetSessionToken())
	if err != nil || !slices.Equal(who.GetRoles(), []string{"editor"}) {
		t.Fatalf("session: %+v, %v", who, err)
	}
	var issuer, subject string
	if err := e.db.Reader().QueryRow(`SELECT issuer, subject FROM identities`).Scan(&issuer, &subject); err != nil ||
		issuer != ldap.Issuer || subject != "uuid-ana" {
		t.Fatalf("identity (%s, %s), %v", issuer, subject, err)
	}
	if a := e.audits(t, "ProvisionUser"); len(a) != 1 || a[0]["outcome"] != "ok" {
		t.Fatalf("provision audit %v", a)
	}
}

func TestLDAPNoRoleGroupRefused(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	if _, err := e.signIn("ana", pw, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if e.count(t, "directory_roles") != 1 {
		t.Fatal("no role recorded")
	}
	// In the tenant's group but in none of its role groups: the recorded roles are cleared, then the person refused.
	e.setGroups("ana", pw, "ref", "other-admin")
	_, err := e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodePermissionDenied)
	if e.count(t, "directory_roles") != 0 || e.count(t, "users") != 1 {
		t.Fatalf("roles %d, users %d: want the roles cleared and the user kept", e.count(t, "directory_roles"), e.count(t, "users"))
	}
	// Outside the tenant's group, its role groups count for nothing: answered as a wrong password.
	e.setGroups("ana", pw, "ref-editor")
	_, err = e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodeUnauthenticated)
	// A newcomer without a role group gets no account.
	bob := e.person("bob", "ref")
	before := e.wrote(t)
	_, err = e.signIn("bob", bob, "192.0.2.1")
	wantCode(t, err, connect.CodePermissionDenied)
	if e.wrote(t) != before {
		t.Fatal("a refused newcomer wrote rows")
	}
	if a := e.audits(t, "ProvisionUser"); len(a) != 3 || a[1]["outcome"] != "no_role" || a[2]["outcome"] != "no_role" {
		t.Fatalf("audits %v", a)
	}
}

func TestLDAPWrongPasswordAndUnknownUserLookTheSame(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	_, wrong := e.signIn("ana", pw+"x", "192.0.2.1")
	_, unknown := e.signIn("nobody", pw, "192.0.2.2")
	for _, err := range []error{wrong, unknown} {
		wantCode(t, err, connect.CodeUnauthenticated)
		if err.Error() != wrong.Error() {
			t.Fatalf("%v differs from %v", err, wrong)
		}
	}
	// An empty password is refused by the contract's validation, before the service and the directory.
	binds := len(e.dir.Binds())
	_, err := e.signIn("ana", "", "192.0.2.3")
	wantCode(t, err, connect.CodeInvalidArgument)
	if len(e.dir.Binds()) != binds {
		t.Fatal("an empty password reached the directory")
	}
	a := e.audits(t, "SignIn")
	if len(a) != 2 || a[0]["outcome"] != "invalid_credentials" || a[1]["username"] != `"nobody"` || a[0]["actor_kind"] != "person" {
		t.Fatalf("audits %v", a)
	}
	if e.wrote(t) != 0 {
		t.Fatal("a refused sign-in wrote rows")
	}
}

func TestLDAPAuditBoundsTheAttemptedUsername(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	_, err := e.signIn(strings.Repeat("é", 60)+"\n\x00", "x", "192.0.2.1")
	wantCode(t, err, connect.CodeUnauthenticated)
	a := e.audits(t, "SignIn")
	if len(a) != 1 || len(a[0]["username"]) > 2+4*maxAuditedUsername || strings.ContainsAny(a[0]["username"], "\n\x00é") {
		t.Fatalf("audits %v", a)
	}
}

func TestLDAPUnavailableIsDistinctAndChangesNothing(t *testing.T) {
	for name, break_ := range map[string]func(e *ldapEnv){
		"directory down": func(e *ldapEnv) { e.dir.Stop() },
		"service bind refused": func(e *ldapEnv) {
			e.dir.Fail(ldaptest.Failure{BindDN: e.svcDN, Code: goldap.LDAPResultInvalidCredentials})
		},
		"group read fails": func(e *ldapEnv) { e.dir.Fail(ldaptest.Failure{Search: true, Code: goldap.LDAPResultBusy}) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newLDAPEnv(t, AuthModeLocal, "", false)
			pw := e.person("ana", "ref", "ref-editor")
			token := e.mustSignIn(t, "ana", pw, "192.0.2.1")
			before := e.wrote(t)
			break_(e)
			// Even with every role group gone, an undecided sign-in clears nothing.
			e.setGroups("ana", pw)
			_, err := e.signIn("ana", pw, "192.0.2.1")
			wantCode(t, err, connect.CodeUnavailable)
			if !strings.Contains(err.Error(), "sign-in is unavailable") || strings.Contains(err.Error(), "ldap") {
				t.Fatalf("answer %q", err)
			}
			if e.wrote(t) != before {
				t.Fatal("an unavailable directory changed rows")
			}
			if who, err := e.whoAmI(token); err != nil || !slices.Equal(who.GetRoles(), []string{"editor"}) {
				t.Fatalf("the session before: %+v, %v", who, err)
			}
			a := e.audits(t, "SignIn")
			if len(a) != 1 || a[0]["outcome"] != "unavailable" {
				t.Fatalf("audits %v", a)
			}
			if !strings.Contains(e.logs.String(), `"msg":"sessionsvc: directory unavailable"`) {
				t.Fatalf("no reason logged: %s", e.logs.String())
			}
			// An outage counts against no one's failure limit.
			for range 6 {
				_, err = e.signIn("ana", pw, "192.0.2.1")
				wantCode(t, err, connect.CodeUnavailable)
			}
		})
	}
}

func TestLDAPExternalAccounts(t *testing.T) {
	t.Run("existing", func(t *testing.T) {
		e := newLDAPEnv(t, AuthModeLocal, identity.ExistingAccounts, false)
		pw := e.person("ana", "ref", "ref-admin")
		_, err := e.signIn("ana", pw, "192.0.2.1")
		wantCode(t, err, connect.CodePermissionDenied)
		if e.wrote(t) != 0 {
			t.Fatal("existing wrote rows for a person with no account")
		}
		if _, err := useradmin.New(e.db, kittest.Roles(t, kittest.AdminRolesYAML), nil).CreateExternalUser(context.Background(),
			useradmin.HostOperator, "ana", ldap.Issuer, "uuid-ana"); err != nil {
			t.Fatal(err)
		}
		res, err := e.signIn("ana", pw, "192.0.2.1")
		if err != nil || !slices.Equal(res.GetUser().GetRoles(), []string{"admin"}) {
			t.Fatalf("a linked person: %+v, %v", res, err)
		}
	})
	t.Run("provision", func(t *testing.T) {
		e := newLDAPEnv(t, AuthModeLocal, identity.ProvisionAccounts, false)
		none := e.person("bob", "ref")
		_, err := e.signIn("bob", none, "192.0.2.1")
		wantCode(t, err, connect.CodePermissionDenied)
		pw := e.person("ana", "ref", "ref-reader")
		if _, err := e.signIn("ana", pw, "192.0.2.1"); err != nil || e.count(t, "users") != 1 {
			t.Fatalf("%v, %d users", err, e.count(t, "users"))
		}
	})
}

func TestLDAPDisabledUserRefused(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	res, err := e.signIn("ana", pw, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(e.db, kittest.Roles(t, kittest.AdminRolesYAML), nil).SetDisabled(context.Background(),
		useradmin.HostOperator, res.GetUser().GetId(), true); err != nil {
		t.Fatal(err)
	}
	_, err = e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodePermissionDenied)
}

// TestLDAPRolesChangeAtTheNextSignIn: sessions are not refreshed; every session of a person holds the roles their last
// sign-in recorded, read from the database on each call, never from the directory.
func TestLDAPRolesChangeAtTheNextSignIn(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	first := e.mustSignIn(t, "ana", pw, "192.0.2.1")
	e.setGroups("ana", pw, "ref", "ref-admin")
	binds := len(e.dir.Binds())
	for range 3 {
		if who, err := e.whoAmI(first); err != nil || !slices.Equal(who.GetRoles(), []string{"editor"}) {
			t.Fatalf("%+v, %v", who, err)
		}
	}
	if len(e.dir.Binds()) != binds {
		t.Fatal("a call on a session reached the directory")
	}
	e.mustSignIn(t, "ana", pw, "192.0.2.1")
	if who, err := e.whoAmI(first); err != nil || !slices.Equal(who.GetRoles(), []string{"admin"}) {
		t.Fatalf("the earlier session after the next sign-in: %+v, %v", who, err)
	}
	// Removed from the tenant: the next sign-in attempt clears the roles of every session.
	e.setGroups("ana", pw)
	_, err := e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodeUnauthenticated)
	if who, err := e.whoAmI(first); err != nil || len(who.GetRoles()) != 0 {
		t.Fatalf("%+v, %v; want a session holding no role", who, err)
	}
}

// TestLocalThenLDAP: with both sources, the local password is tried first; a directory person whose username a local
// user holds creates nothing until an operator links them, as with single sign-on.
func TestLocalThenLDAP(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", true)
	ctx := context.Background()
	// No local user yet closes local sign-in only: the directory is still asked.
	_, err := e.signIn("dora", "whatever", "192.0.2.9")
	wantCode(t, err, connect.CodeUnauthenticated)
	dora := e.person("dora", "ref", "ref-reader")
	res, err := e.signIn("dora", dora, "192.0.2.9")
	if err != nil || !slices.Equal(res.GetUser().GetRoles(), []string{"reader"}) {
		t.Fatalf("a directory person before any local user: %+v, %v", res, err)
	}
	anaID, err := local.Create(ctx, e.db, "ana", anaPassword, "editor")
	if err != nil {
		t.Fatal(err)
	}
	dirPW := e.person("ana", "ref", "ref-admin")
	res, err = e.signIn("ana", anaPassword, "192.0.2.1")
	if err != nil || res.GetUser().GetId() != anaID || !slices.Equal(res.GetUser().GetRoles(), []string{"editor"}) {
		t.Fatalf("the local password: %+v, %v", res, err)
	}
	before := e.wrote(t)
	_, err = e.signIn("ana", dirPW, "192.0.2.1")
	wantCode(t, err, connect.CodeAlreadyExists)
	if e.wrote(t) != before {
		t.Fatal("a collision wrote rows")
	}
	if err := useradmin.New(e.db, kittest.Roles(t, kittest.AdminRolesYAML), nil).LinkIdentity(ctx, useradmin.HostOperator, anaID,
		ldap.Issuer, "uuid-ana"); err != nil {
		t.Fatal(err)
	}
	res, err = e.signIn("ana", dirPW, "192.0.2.1")
	if err != nil || res.GetUser().GetId() != anaID || !slices.Equal(res.GetUser().GetRoles(), []string{"admin"}) {
		t.Fatalf("the directory password once linked: %+v, %v", res, err)
	}
}

func TestLDAPFailuresAreRateLimited(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	for range maxFailures {
		_, err := e.signIn("ana", "wrong", "192.0.2.1")
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	binds := len(e.dir.Binds())
	_, err := e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodeResourceExhausted)
	if len(e.dir.Binds()) != binds {
		t.Fatal("a limited attempt reached the directory")
	}
}

func TestLDAPOnlyHasNoLocalPasswords(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	token := e.mustSignIn(t, "ana", pw, "192.0.2.1")
	_, err := e.client.ChangePassword(context.Background(), userReq(token, &identityv1.ChangePasswordRequest{
		CurrentPassword: pw, NewPassword: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	o := newLDAPEnv(t, AuthModeOIDC, "", false)
	_, err = o.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodeFailedPrecondition)
}

// TestLDAPOutsideTheTenantAnswersAsAWrongPassword: a person removed from the tenant's group gets the wrong-password
// answer, byte for byte, right password or not, is never bound as, and the account linked to them loses its roles.
func TestLDAPOutsideTheTenantAnswersAsAWrongPassword(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	token := e.mustSignIn(t, "ana", pw, "192.0.2.1")
	e.setGroups("ana", pw, "ref-editor")
	var answers []string
	for _, try := range []string{pw, pw + "-wrong"} {
		before := e.dir.Binds()
		_, err := e.signIn("ana", try, "192.0.2.2")
		wantCode(t, err, connect.CodeUnauthenticated)
		answers = append(answers, err.Error())
		for _, b := range e.dir.Binds()[len(before):] {
			if b.DN == ldapDN("ana") {
				t.Fatal("a person outside the tenant was bound as")
			}
		}
	}
	_, unknown := e.signIn("nobody", pw, "192.0.2.3")
	if answers[0] != answers[1] || answers[0] != unknown.Error() {
		t.Fatalf("answers %q, %q; unknown user %q", answers[0], answers[1], unknown)
	}
	if e.count(t, "directory_roles") != 0 {
		t.Fatal("the linked account kept its roles")
	}
	if who, err := e.whoAmI(token); err != nil || len(who.GetRoles()) != 0 {
		t.Fatalf("the earlier session: %+v, %v", who, err)
	}
	if a := e.audits(t, "SignIn"); len(a) != 3 || a[0]["outcome"] != "not_in_tenant" || a[1]["outcome"] != "not_in_tenant" {
		t.Fatalf("audits %v", a)
	}
	// Someone outside the tenant with no account here gets nothing written.
	before := e.wrote(t)
	bob := e.person("bob", "ref-admin")
	_, err := e.signIn("bob", bob, "192.0.2.4")
	wantCode(t, err, connect.CodeUnauthenticated)
	if e.wrote(t) != before {
		t.Fatal("a stranger outside the tenant wrote rows")
	}
}

// TestLDAPOutageAfterAPasswordWasCheckedStillCounts: an attempt leaves the failure count only when no password was
// checked for it, neither a local one nor the person's at the directory.
func TestLDAPOutageAfterAPasswordWasCheckedStillCounts(t *testing.T) {
	t.Run("a local password was checked first", func(t *testing.T) {
		e := newLDAPEnv(t, AuthModeLocal, "", true)
		if _, err := local.Create(context.Background(), e.db, "ana", anaPassword, "editor"); err != nil {
			t.Fatal(err)
		}
		e.dir.Stop()
		for range maxFailures {
			_, err := e.signIn("ana", "a wrong password, long enough", "192.0.2.1")
			wantCode(t, err, connect.CodeUnavailable)
		}
		_, err := e.signIn("ana", anaPassword, "192.0.2.1")
		wantCode(t, err, connect.CodeResourceExhausted)
	})
	t.Run("the person's password reached the directory", func(t *testing.T) {
		e := newLDAPEnv(t, AuthModeLocal, "", false)
		pw := e.person("ana", "ref", "ref-editor")
		e.dir.Fail(ldaptest.Failure{BindDN: ldapDN("ana"), Code: goldap.LDAPResultUnwillingToPerform})
		for range maxFailures {
			_, err := e.signIn("ana", pw, "192.0.2.1")
			wantCode(t, err, connect.CodeUnavailable)
		}
		_, err := e.signIn("ana", pw, "192.0.2.1")
		wantCode(t, err, connect.CodeResourceExhausted)
	})
}

// TestLDAPUnavailableLogsNoDirectoryText: the warning names the kit's reason and the kind of failure, never the
// directory's own message, which can hold a person's DN.
func TestLDAPUnavailableLogsNoDirectoryText(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	e.dir.Fail(ldaptest.Failure{Search: true, Code: goldap.LDAPResultOther, Message: "while reading " + ldapDN("ana")})
	_, err := e.signIn("ana", pw, "192.0.2.1")
	wantCode(t, err, connect.CodeUnavailable)
	logs := e.logs.String()
	if strings.Contains(logs, "while reading") || strings.Contains(logs, ldapDN("ana")) {
		t.Fatalf("the directory's text reached the log: %s", logs)
	}
	if !strings.Contains(logs, `"reason":"search"`) || !strings.Contains(logs, `"class":"ldap_result_80"`) {
		t.Fatalf("no reason and class: %s", logs)
	}
}

// TestThrottledSignInsAreAuditedOncePerWindow: a spray past the limit writes one too_many line per key and window.
func TestThrottledSignInsAreAuditedOncePerWindow(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	for range maxFailures + 5 {
		_, _ = e.signIn("ana", "wrong", "192.0.2.1")
	}
	count := func() (n int) {
		for _, a := range e.audits(t, "SignIn") {
			if a["outcome"] == "too_many" {
				n++
			}
		}
		return n
	}
	if n := count(); n != 1 {
		t.Fatalf("%d too_many lines, want 1", n)
	}
	e.clock.advance(failureWindow)
	for range maxFailures + 2 {
		_, _ = e.signIn("ana", "wrong", "192.0.2.1")
	}
	if n := count(); n != 2 {
		t.Fatalf("%d too_many lines after a new window, want 2", n)
	}
}

// TestLDAPNoRoleAnswersAsSingleSignOn: both external sources refuse a person without a role group alike.
func TestLDAPNoRoleAnswersAsSingleSignOn(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref")
	_, err := e.signIn("ana", pw, "192.0.2.1")
	if want := errNoRole(); connect.CodeOf(err) != connect.CodeOf(want) || err.Error() != want.Error() {
		t.Fatalf("err %v, want %v", err, want)
	}
}

// TestDirectoryRefusalsTakeTheFloor: a wrong password, an unknown name and a person outside the tenant are each
// answered no sooner than the floor after the sign-in began; a success is not held back.
func TestDirectoryRefusalsTakeTheFloor(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	out := e.person("bob", "ref-editor")
	e.svc.floor = 200 * time.Millisecond
	for _, c := range []struct{ user, password string }{{"ana", pw + "x"}, {"nobody", pw}, {"bob", out}} {
		start := time.Now()
		_, err := e.signIn(c.user, c.password, "192.0.2."+strconv.Itoa(len(c.user)))
		wantCode(t, err, connect.CodeUnauthenticated)
		if took := time.Since(start); took < e.svc.floor {
			t.Fatalf("%s: refused after %v, before the floor", c.user, took)
		}
	}
	start := time.Now()
	if _, err := e.signIn("ana", pw, "192.0.2.9"); err != nil || time.Since(start) >= e.svc.floor {
		t.Fatalf("a success: %v after %v", err, time.Since(start))
	}
}

// TestADeadlineInsideTheFloorAnswersAlike: a sign-in cut short before the floor gets one answer, whatever the
// directory decided.
func TestADeadlineInsideTheFloorAnswersAlike(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	out := e.person("bob", "ref-editor")
	e.svc.floor = time.Second
	var answers []string
	for _, c := range []struct{ user, password string }{{"ana", pw + "x"}, {"nobody", pw}, {"bob", out}} {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_, err := e.svc.SignIn(ctx, internalReq(&identityv1.SignInRequest{Username: c.user, Password: c.password, ClientAddress: "192.0.2.1"}))
		cancel()
		wantCode(t, err, connect.CodeUnavailable)
		answers = append(answers, err.Error())
	}
	if answers[0] != answers[1] || answers[1] != answers[2] {
		t.Fatalf("answers %q", answers)
	}
	if strings.Contains(e.logs.String(), `"level":"WARN"`) {
		t.Fatalf("a canceled request was logged as a directory outage: %s", e.logs.String())
	}
	if a := e.audits(t, "SignIn"); len(a) != 3 || a[0]["outcome"] != "canceled" {
		t.Fatalf("audits %v", a)
	}
}

// TestOutsiderAndUnknownOpenNoWriteTransaction: with nothing linked, neither a person outside the tenant nor an unknown
// name writes: the store's writer is closed, and nothing fails.
func TestOutsiderAndUnknownOpenNoWriteTransaction(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	if e.db.Reader() == e.db.Writer() {
		t.Skip("this driver reads and writes through one pool")
	}
	out := e.person("bob", "ref-admin")
	if err := e.db.Writer().Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, password string }{{"bob", out}, {"nobody", out}} {
		_, err := e.signIn(c.user, c.password, "192.0.2.1")
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	if strings.Contains(e.logs.String(), `"level":"ERROR"`) {
		t.Fatalf("a write was attempted: %s", e.logs.String())
	}
}

// TestOutsiderAndUnknownLeaveTogether: the outsider's store work happens inside the floor, so a slow store does not
// set the two answers apart.
func TestOutsiderAndUnknownLeaveTogether(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	out := e.person("bob", "ref-admin")
	e.svc.floor = 400 * time.Millisecond
	withdraw := e.svc.withdraw
	e.svc.withdraw = func(ctx context.Context, res identity.Result) error {
		time.Sleep(150 * time.Millisecond)
		return withdraw(ctx, res)
	}
	took := map[string]time.Duration{}
	for _, user := range []string{"bob", "nobody"} {
		start := time.Now()
		_, err := e.signIn(user, out, "192.0.2.1")
		wantCode(t, err, connect.CodeUnauthenticated)
		took[user] = time.Since(start)
	}
	if d := took["bob"] - took["nobody"]; d > 40*time.Millisecond || d < -40*time.Millisecond {
		t.Fatalf("outsider %v, unknown %v: they leave apart", took["bob"], took["nobody"])
	}
}

// TestLDAPOutsiderRoleWithdrawalIsAudited: clearing a linked user's roles writes one audit line naming that user; an
// attempt that changes nothing writes none.
func TestLDAPOutsiderRoleWithdrawalIsAudited(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("ana", "ref", "ref-editor")
	res, err := e.signIn("ana", pw, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	e.setGroups("ana", pw, "ref-editor")
	for range 2 {
		_, err := e.signIn("ana", pw, "192.0.2.2")
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	a := e.audits(t, "WithdrawRoles")
	if len(a) != 1 || a[0]["target_id"] != res.GetUser().GetId() || a[0]["outcome"] != "ok" || a[0]["actor_kind"] != "issuer" {
		t.Fatalf("audits %v, want one naming %s", a, res.GetUser().GetId())
	}
}

// TestLDAPWithdrawalCanceledLogsNoError: a client gone while the roles are being withdrawn is not an error.
func TestLDAPWithdrawalCanceledLogsNoError(t *testing.T) {
	e := newLDAPEnv(t, AuthModeLocal, "", false)
	pw := e.person("bob", "ref-editor")
	e.svc.withdraw = func(ctx context.Context, _ identity.Result) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := e.svc.SignIn(ctx, internalReq(&identityv1.SignInRequest{Username: "bob", Password: pw, ClientAddress: "192.0.2.1"}))
	wantCode(t, err, connect.CodeUnavailable)
	if strings.Contains(e.logs.String(), `"level":"ERROR"`) {
		t.Fatalf("a canceled withdrawal logged an error: %s", e.logs.String())
	}
}
