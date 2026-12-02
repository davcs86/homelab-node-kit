// Package ldaptest is an in-process LDAP server for the kit's tests: simple bind, search and unbind only. It records
// every bind (never its password) and every search filter, counts open connections and can be made to fail.
package ldaptest

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// Entry is one directory entry. Password, when set, is what a simple bind as DN must present. Reader lets a bind as
// this entry find every entry; any other bound entry finds only itself, as the platform's directory behaves.
type Entry struct {
	DN       string
	Attrs    map[string][]string
	Password string
	Reader   bool
	// Aliases are other spellings of DN, as a directory accepting another naming attribute would take them.
	Aliases []string
}

// is reports whether dn names e, by its DN or an alias.
func (e Entry) is(dn string) bool {
	if sameDN(e.DN, dn) {
		return true
	}
	for _, a := range e.Aliases {
		if sameDN(a, dn) {
			return true
		}
	}
	return false
}

// Bind is one bind request the server received.
type Bind struct {
	DN string
	// Password is whether a non-empty password was presented.
	Password bool
}

// Failure makes the server answer an operation with Code (an LDAP result code) and Message (its diagnostic text)
// instead of serving it, or, with Hang, never answer it.
type Failure struct {
	// BindDN fails binds as this DN; Search fails every search.
	BindDN  string
	Search  bool
	Code    int
	Message string
	Hang    bool
}

// Server is a running test directory.
type Server struct {
	// URL is ldap://127.0.0.1:<port>, or ldaps://localhost:<port> for a TLS server.
	URL string
	ln  net.Listener

	mu       sync.Mutex
	entries  []Entry
	binds    []Bind
	filters  []string
	fail     []Failure
	open     int
	accepted int
	wg       sync.WaitGroup
}

// Start runs a plain server on 127.0.0.1 until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serve(t, ln, "ldap://"+ln.Addr().String())
}

// StartTLS runs an LDAPS server on 127.0.0.1, presenting cert, reached as ldaps://localhost:<port>.
func StartTLS(t testing.TB, cert tls.Certificate) *Server {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return serve(t, ln, "ldaps://localhost:"+port)
}

func serve(t testing.TB, ln net.Listener, url string) *Server {
	s := &Server{URL: url, ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.open++
			s.accepted++
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handle(c)
			}()
		}
	}()
	t.Cleanup(s.Stop)
	return s
}

// Stop closes the listener and waits for every connection to end: the directory is down from then on.
func (s *Server) Stop() {
	_ = s.ln.Close()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// Add puts entries in the directory.
func (s *Server) Add(entries ...Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, entries...)
}

// Replace puts e in place of the entry with its DN; with Attrs nil, it removes that entry.
func (s *Server) Replace(e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if sameDN(s.entries[i].DN, e.DN) {
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			break
		}
	}
	if e.Attrs != nil {
		s.entries = append(s.entries, e)
	}
}

// Fail makes later operations fail as f says.
func (s *Server) Fail(f Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = append(s.fail, f)
}

// Accepted returns how many connections the server has accepted.
func (s *Server) Accepted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

// Binds returns the binds received so far.
func (s *Server) Binds() []Bind {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Bind(nil), s.binds...)
}

// Filters returns the filter of every search received so far, in RFC 4515 form.
func (s *Server) Filters() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.filters...)
}

// WaitClosed fails the test unless every connection the server accepted has ended within two seconds.
func (s *Server) WaitClosed(t testing.TB) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		open := s.open
		s.mu.Unlock()
		if open == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ldaptest: %d connections still open", open)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *Server) handle(c net.Conn) {
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		s.open--
		s.mu.Unlock()
	}()
	var bound *Entry
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case goldap.ApplicationBindRequest:
			var f Failure
			bound, f = s.bind(op)
			if f.Hang {
				continue
			}
			if write(c, result(id, goldap.ApplicationBindResponse, f.Code, f.Message)) != nil {
				return
			}
		case goldap.ApplicationSearchRequest:
			if s.search(c, id, op, bound) != nil {
				return
			}
		case goldap.ApplicationUnbindRequest:
			return
		default:
			if write(c, result(id, goldap.ApplicationExtendedResponse, goldap.LDAPResultUnwillingToPerform, "")) != nil {
				return
			}
		}
	}
}

// bind returns the entry bound as and the answer: a Failure whose Code is the result.
func (s *Server) bind(op *ber.Packet) (*Entry, Failure) {
	if len(op.Children) < 3 || op.Children[2].ClassType != ber.ClassContext || op.Children[2].Tag != 0 {
		return nil, Failure{Code: goldap.LDAPResultAuthMethodNotSupported}
	}
	dn, password := op.Children[1].Data.String(), op.Children[2].Data.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.binds = append(s.binds, Bind{DN: dn, Password: password != ""})
	for _, f := range s.fail {
		if f.BindDN != "" && sameDN(f.BindDN, dn) {
			return nil, f
		}
	}
	// An empty password is an unauthenticated bind (RFC 4513 5.1.2): it succeeds, as on many real servers.
	if password == "" {
		return nil, Failure{Code: goldap.LDAPResultSuccess}
	}
	for i := range s.entries {
		if e := &s.entries[i]; e.is(dn) && e.Password != "" && e.Password == password {
			return e, Failure{Code: goldap.LDAPResultSuccess}
		}
	}
	return nil, Failure{Code: goldap.LDAPResultInvalidCredentials}
}

func (s *Server) search(w io.Writer, id int64, op *ber.Packet, bound *Entry) error {
	if len(op.Children) < 8 {
		return write(w, result(id, goldap.ApplicationSearchResultDone, goldap.LDAPResultProtocolError, ""))
	}
	base := op.Children[0].Data.String()
	scope, _ := op.Children[1].Value.(int64)
	limit, _ := op.Children[3].Value.(int64)
	filter := op.Children[6]
	text, _ := goldap.DecompileFilter(filter)
	var attrs []string
	for _, a := range op.Children[7].Children {
		attrs = append(attrs, a.Data.String())
	}
	s.mu.Lock()
	s.filters = append(s.filters, text)
	var failed *Failure
	for _, f := range s.fail {
		if f.Search {
			failed = &f
		}
	}
	var found []Entry
	for _, e := range s.entries {
		visible := bound != nil && (bound.Reader || sameDN(bound.DN, e.DN))
		inBase := inScope(base, e.DN, scope) || (scope == goldap.ScopeBaseObject && e.is(base))
		if visible && inBase && matches(filter, e) {
			found = append(found, e)
		}
	}
	s.mu.Unlock()
	switch {
	case failed != nil && failed.Hang:
		return nil
	case failed != nil:
		return write(w, result(id, goldap.ApplicationSearchResultDone, failed.Code, failed.Message))
	}
	code := goldap.LDAPResultSuccess
	if limit > 0 && int64(len(found)) > limit {
		found, code = found[:limit], goldap.LDAPResultSizeLimitExceeded
	}
	for _, e := range found {
		if err := write(w, entry(id, e, attrs)); err != nil {
			return err
		}
	}
	return write(w, result(id, goldap.ApplicationSearchResultDone, code, ""))
}

func sameDN(a, b string) bool {
	x, err1 := goldap.ParseDN(a)
	y, err2 := goldap.ParseDN(b)
	return err1 == nil && err2 == nil && x.EqualFold(y)
}

func inScope(base, dn string, scope int64) bool {
	b, err1 := goldap.ParseDN(base)
	d, err2 := goldap.ParseDN(dn)
	if err1 != nil || err2 != nil {
		return false
	}
	switch scope {
	case goldap.ScopeBaseObject:
		return b.EqualFold(d)
	case goldap.ScopeSingleLevel:
		return len(d.RDNs) == len(b.RDNs)+1 && b.AncestorOfFold(d)
	default:
		return b.EqualFold(d) || b.AncestorOfFold(d)
	}
}

// matches evaluates and, or, not, equality, presence and substrings; every value compares without regard to case.
func matches(f *ber.Packet, e Entry) bool {
	values := func(attr string) []string {
		for k, v := range e.Attrs {
			if strings.EqualFold(k, attr) {
				return v
			}
		}
		return nil
	}
	switch f.Tag {
	case goldap.FilterAnd:
		for _, c := range f.Children {
			if !matches(c, e) {
				return false
			}
		}
		return true
	case goldap.FilterOr:
		for _, c := range f.Children {
			if matches(c, e) {
				return true
			}
		}
		return false
	case goldap.FilterNot:
		return len(f.Children) == 1 && !matches(f.Children[0], e)
	case goldap.FilterPresent:
		return len(values(f.Data.String())) > 0
	case goldap.FilterEqualityMatch:
		if len(f.Children) != 2 {
			return false
		}
		for _, v := range values(f.Children[0].Data.String()) {
			if strings.EqualFold(v, f.Children[1].Data.String()) {
				return true
			}
		}
		return false
	case goldap.FilterSubstrings:
		return len(f.Children) == 2 && len(values(f.Children[0].Data.String())) > 0
	}
	return false
}

func write(w io.Writer, p *ber.Packet) error {
	_, err := w.Write(p.Bytes())
	return err
}

func envelope(id int64, op *ber.Packet) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	p.AppendChild(op)
	return p
}

func result(id int64, app ber.Tag, code int, message string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, app, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, message, ""))
	return envelope(id, op)
}

func entry(id int64, e Entry, wanted []string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationSearchResultEntry, nil, "")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, ""))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for name, vals := range e.Attrs {
		if len(wanted) > 0 && !containsFold(wanted, name) {
			continue
		}
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	op.AppendChild(list)
	return envelope(id, op)
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
