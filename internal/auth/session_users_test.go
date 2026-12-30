package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/bab3l/cert-herder/internal/config"
)

// browser signs in and asks for a page, as the web interface does.
type browser struct {
	*testing.T
	cfg    config.AuthConfig
	opts   []MiddlewareOption
	sm     *scs.SessionManager
	page   http.Handler
	cookie *http.Cookie
}

func newBrowser(t *testing.T, cfg config.AuthConfig, sm *scs.SessionManager, opts ...MiddlewareOption) *browser {
	b := &browser{T: t, cfg: cfg, opts: opts, sm: sm}
	b.restart()
	return b
}

// restart forgets what the service remembers, except sessions.
func (b *browser) restart() {
	b.page = WebSessionMiddleware(b.cfg, b.sm, b.opts...)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
}

func (b *browser) send(h http.Handler) int {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	w := httptest.NewRecorder()
	b.sm.LoadAndSave(h).ServeHTTP(w, r)
	if c := w.Result().Cookies(); len(c) > 0 {
		b.cookie = c[0]
	}
	return w.Code
}

func (b *browser) login(user, password string) {
	b.Helper()
	stamp, err := ValidateCredentials(b.Context(), b.cfg, user, password, b.opts...)
	if err != nil {
		b.Fatal(err)
	}
	b.send(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b.sm.Put(r.Context(), SessionUserKey, user)
		b.sm.Put(r.Context(), SessionStampKey, stamp)
	}))
	b.want("after the login", http.StatusOK)
}

func (b *browser) want(when string, status int) {
	b.Helper()
	if got := b.send(b.page); got != status {
		b.Errorf("%s: status %d, want %d", when, got, status)
	}
}

func memorySessions(cfg config.AuthConfig) *scs.SessionManager {
	sm := NewSessionManager(config.Config{Auth: cfg})
	sm.Store = newMemoryStore(memstore.NewWithCleanupInterval(0))
	return sm
}

func bcryptHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestSession_basicUserChanges(t *testing.T) {
	alice, bob, changed := "alice:"+bcryptHash(t, "a")+"\n", "bob:"+bcryptHash(t, "b")+"\n", "bob:"+bcryptHash(t, "b")+"\n"
	path := filepath.Join(t.TempDir(), "users")
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: path}
	sm := memorySessions(cfg)
	write := func(text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	replace := func(text string) {
		if err := errors.Join(os.WriteFile(path+".new", []byte(text), 0o600), os.Rename(path+".new", path)); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change func()
		want   int
	}{
		"another user removed": {func() { write(bob) }, http.StatusOK},
		"removed in place":     {func() { write(alice) }, http.StatusSeeOther},
		"file replaced":        {func() { replace(alice) }, http.StatusSeeOther},
		"new password":         {func() { replace(alice + changed) }, http.StatusSeeOther},
		"last user removed":    {func() { write("") }, http.StatusSeeOther},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				write(alice + bob)
				b := newBrowser(t, cfg, sm)
				b.login("bob", "b")
				other := newBrowser(t, cfg, sm)
				other.login("bob", "b")
				tc.change()
				time.Sleep(time.Minute)
				b.want("a minute later", tc.want)
				write(alice + bob)
				b.want("when the user is back", tc.want)
				tc.change()
				other.restart()
				other.want("after a restart", tc.want)
			})
		})
	}

	t.Run("file missing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			write(alice + bob)
			b := newBrowser(t, cfg, sm)
			b.login("bob", "b")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			time.Sleep(maxUnchecked - time.Second)
			b.want("for a while", http.StatusOK)
			time.Sleep(time.Minute)
			b.want("later", http.StatusServiceUnavailable)
			write(alice + bob)
			time.Sleep(recheckUser)
			b.want("when the file is back", http.StatusOK)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			b.restart()
			b.want("after a restart without the file", http.StatusServiceUnavailable)
			write(alice)
			time.Sleep(recheckUser)
			b.want("when the file is back without the user", http.StatusSeeOther)
		})
	})

	t.Run("session of an earlier version", func(t *testing.T) {
		write(bob)
		b := newBrowser(t, cfg, sm)
		b.send(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { sm.Put(r.Context(), SessionUserKey, "bob") }))
		b.want("without a stamp", http.StatusSeeOther)
		b.send(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { sm.Put(r.Context(), SessionUserKey, "removed") }))
		b.want("without a stamp, of a user who does not exist", http.StatusSeeOther)
	})
}

// directory is an LDAP server with people by name, and the DNs in the group of administrators.
type directory struct {
	people map[string]string
	admins []string
	down   bool
	dials  int
	bound  string
	groups []string // filters of searches for the group
}

const adminGroup = "cn=admins,dc=test"

func (d *directory) DialURL(string) (LDAPConnection, error) {
	d.dials++
	if d.down {
		return nil, errors.New("connection refused")
	}
	return d, nil
}
func (*directory) Close() error { return nil }
func (d *directory) Bind(name, password string) error {
	if password != "right" {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("no"))
	}
	d.bound = name
	return nil
}

func (d *directory) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	out := &ldap.SearchResult{}
	if r.BaseDN == adminGroup {
		if d.bound != "cn=service" {
			return nil, errors.New("the user's own account reads the group")
		}
		d.groups = append(d.groups, r.Filter)
		for _, dn := range d.admins {
			if strings.Contains(r.Filter, "(member="+dn+")") {
				out.Entries = []*ldap.Entry{{DN: adminGroup}}
			}
		}
		return out, nil
	}
	for name, dn := range d.people {
		if r.Filter == "(uid="+name+")" {
			out.Entries = append(out.Entries, ldap.NewEntry(dn, map[string][]string{"uid": {name}}))
		}
	}
	return out, nil
}

func ldapConfig(group string) config.AuthConfig {
	return config.AuthConfig{Mode: "ldap", LDAPBindDN: "cn=service", LDAPBindPassword: "right", LDAPUserFilter: "(uid=%s)", LDAPAdminGroup: group}
}

func TestValidateCredentials_adminGroup(t *testing.T) {
	d := &directory{people: map[string]string{"alice": "uid=alice,dc=test", "bob": "uid=bob,dc=test"}, admins: []string{"uid=alice,dc=test"}}
	for name, tc := range map[string]struct {
		group, user, password string
		ok                    bool
	}{
		"member":                 {adminGroup, "alice", "right", true},
		"member, wrong password": {adminGroup, "alice", "wrong", false},
		"not a member":           {adminGroup, "bob", "right", false},
		"unknown":                {adminGroup, "carol", "right", false},
		"pattern":                {adminGroup, "*", "right", false},
		"without the setting":    {"", "bob", "right", true},
	} {
		t.Run(name, func(t *testing.T) {
			stamp, err := ValidateCredentials(t.Context(), ldapConfig(tc.group), tc.user, tc.password, WithLDAPDialer(d))
			if (err == nil) != tc.ok || (stamp != "") != tc.ok || (err != nil && !errors.Is(err, ErrInvalidCredentials)) {
				t.Errorf("%q, %v", stamp, err)
			}
		})
	}
	if !slices.Contains(d.groups, "(|(member=uid=alice,dc=test)(uniqueMember=uid=alice,dc=test)(memberUid=alice))") {
		t.Errorf("filters %q", d.groups)
	}
}

func TestSession_ldapUserChanges(t *testing.T) {
	cfg := ldapConfig(adminGroup)
	sm := memorySessions(cfg) // the one it replaces has a goroutine that never ends
	for name, tc := range map[string]struct {
		change func(*directory)
		want   int
	}{
		"nothing":        {func(*directory) {}, http.StatusOK},
		"removed":        {func(d *directory) { delete(d.people, "alice") }, http.StatusSeeOther},
		"left the group": {func(d *directory) { d.admins = nil }, http.StatusSeeOther},
		"another person": {func(d *directory) {
			d.people["alice"] = "uid=alice,ou=new,dc=test"
			d.admins = []string{d.people["alice"]}
		}, http.StatusSeeOther},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &directory{people: map[string]string{"alice": "uid=alice,dc=test"}, admins: []string{"uid=alice,dc=test"}}
				b := newBrowser(t, cfg, sm, WithLDAPDialer(d))
				b.login("alice", "right")
				before := d.dials
				for range 20 {
					b.want("at once", http.StatusOK)
				}
				if d.dials != before {
					t.Errorf("asked the server %d times for 20 pages", d.dials-before)
				}
				tc.change(d)
				time.Sleep(time.Minute)
				b.want("a minute later", tc.want)
			})
		})
	}
	t.Run("server down", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &directory{people: map[string]string{"alice": "uid=alice,dc=test"}, admins: []string{"uid=alice,dc=test"}}
			b := newBrowser(t, cfg, sm, WithLDAPDialer(d))
			b.login("alice", "right")
			d.down = true
			time.Sleep(maxUnchecked - time.Second)
			b.want("for a while", http.StatusOK)
			before := d.dials
			b.want("again", http.StatusOK)
			if d.dials != before {
				t.Error("asked a server that is down for each page")
			}
			time.Sleep(time.Second)
			b.want("later", http.StatusServiceUnavailable)
			d.down = false
			time.Sleep(recheckUser)
			b.want("when it is back", http.StatusOK)
		})
	})
}
