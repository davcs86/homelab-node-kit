package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/internal/ldaptest"
)

// readPairs reads NAME=value lines.
func readPairs(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPlatformDirectory runs the source against the platform's pinned directory image, which
// scripts/ldap-integration-test.sh starts and fills: ana in ref and ref-editor, bob in ref, carol in ref-editor.
func TestPlatformDirectory(t *testing.T) {
	dir := os.Getenv("NODEKIT_TEST_LDAP")
	if dir == "" {
		t.Skip("NODEKIT_TEST_LDAP is unset: scripts/ldap-integration-test.sh runs this against the platform's directory")
	}
	env := readPairs(t, filepath.Join(dir, "directory.env"))
	people := readPairs(t, filepath.Join(dir, "people"))
	settings := Settings{URL: env["LDAP_URL"], BaseDN: env["LDAP_BASE_DN"], BindDN: env["LDAP_BIND_DN"],
		BindPassword: env["LDAP_BIND_PASSWORD"], CAFile: env["LDAP_CA_FILE"]}
	src, err := New(settings, "ref")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	t.Run("the right password proves the person, with their groups", func(t *testing.T) {
		res, err := src.Authenticate(ctx, "ana", people["ana"])
		slices.Sort(res.Groups)
		if err != nil || res.Issuer != Issuer || res.Subject == "" || res.Username != "ana" ||
			!slices.Equal(res.Groups, []string{"ref", "ref-editor"}) {
			t.Fatalf("%+v, %v", res, err)
		}
		again, err := src.Authenticate(ctx, "ANA", people["ana"])
		if err != nil || again.Subject != res.Subject {
			t.Fatalf("the same person in capitals: %+v, %v", again, err)
		}
	})
	t.Run("a wrong password and an unknown user are refused alike", func(t *testing.T) {
		_, wrong := src.Authenticate(ctx, "ana", people["ana"]+"x")
		_, unknown := src.Authenticate(ctx, "nobody", people["ana"])
		if !errors.Is(wrong, identity.ErrInvalidCredentials) || wrong != unknown {
			t.Fatalf("wrong %v, unknown %v", wrong, unknown)
		}
	})
	t.Run("groups count only with the access group", func(t *testing.T) {
		bob, err := src.Authenticate(ctx, "bob", people["bob"])
		if err != nil || !slices.Equal(bob.Groups, []string{"ref"}) {
			t.Fatalf("bob: %+v, %v", bob, err)
		}
		// Outside the tenant's group: the wrong-password answer, right password or not.
		for _, pw := range []string{people["carol"], people["carol"] + "x"} {
			var out *NotInTenantError
			if _, err := src.Authenticate(ctx, "carol", pw); !errors.As(err, &out) || out.Result.Subject == "" {
				t.Fatalf("carol: %v, want not in the tenant", err)
			}
		}
	})
	t.Run("the service account's name answers as an unknown user", func(t *testing.T) {
		uid := strings.TrimPrefix(strings.Split(settings.BindDN, ",")[0], "uid=")
		_, unknown := src.Authenticate(ctx, "nobody", settings.BindPassword)
		if _, err := src.Authenticate(ctx, uid, settings.BindPassword); err != unknown {
			t.Fatalf("err %v, want %v", err, unknown)
		}
	})
	t.Run("the service account's writes are refused", func(t *testing.T) {
		pem, err := os.ReadFile(settings.CAFile)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		conn, err := goldap.DialURL(settings.URL, goldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "localhost"}))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.Bind(settings.BindDN, settings.BindPassword); err != nil {
			t.Fatal(err)
		}
		ana := "uid=ana,ou=people," + settings.BaseDN
		modify := goldap.NewModifyRequest(ana, nil)
		modify.Replace("mail", []string{"changed@example.test"})
		add := goldap.NewAddRequest("uid=mallory,ou=people,"+settings.BaseDN, nil)
		add.Attribute("objectClass", []string{"person"})
		add.Attribute("uid", []string{"mallory"})
		for name, write := range map[string]func() error{
			"modify": func() error { return conn.Modify(modify) },
			"add":    func() error { return conn.Add(add) },
			"delete": func() error { return conn.Del(goldap.NewDelRequest("uid=bob,ou=people,"+settings.BaseDN, nil)) },
			"password change": func() error {
				_, err := conn.PasswordModify(goldap.NewPasswordModifyRequest(ana, "", "Changed-1"))
				return err
			},
		} {
			if err := write(); err == nil {
				t.Errorf("%s: the service account's write succeeded", name)
			}
		}
		if _, err := src.Authenticate(ctx, "ana", people["ana"]); err != nil {
			t.Fatalf("ana after the refused writes: %v", err)
		}
	})
	t.Run("a client trusting another CA is refused", func(t *testing.T) {
		other := settings
		other.CAFile = ldaptest.NewCA(t).File(t)
		s, err := New(other, "ref")
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Authenticate(ctx, "ana", people["ana"])
		var u *UnavailableError
		if !errors.As(err, &u) || u.Reason != "tls" {
			t.Fatalf("err %v, want unavailable (tls)", err)
		}
	})
}
