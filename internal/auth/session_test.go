package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"

	"github.com/bab3l/cert-herder/internal/config"
)

func TestSession_ends(t *testing.T) {
	cfg := config.Config{PublicURL: "https://certs.test", Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "/x"}}
	sm := NewSessionManager(cfg)
	sm.Store = newMemoryStore(memstore.NewWithCleanupInterval(0)) // the usual one has a goroutine that never ends
	for name, tc := range map[string]struct {
		pause time.Duration
		want  int // number of requests that work
	}{
		"unused":                {61 * time.Minute, 0},
		"used until its length": {50 * time.Minute, 14}, // 14 * 50 minutes are less than 12 hours
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cookie *http.Cookie
				send := func(h http.Handler) int {
					r := httptest.NewRequest(http.MethodGet, "/", nil)
					if cookie != nil {
						r.AddCookie(cookie)
					}
					w := httptest.NewRecorder()
					sm.LoadAndSave(h).ServeHTTP(w, r)
					if c := w.Result().Cookies(); len(c) > 0 {
						cookie = c[0]
					}
					return w.Code
				}
				send(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					sm.Put(r.Context(), SessionUserKey, "bob")
					sm.Put(r.Context(), SessionStampKey, basicStamp("hash"))
				}))
				page := WebSessionMiddleware(cfg.Auth, sm, WithBasicUsers(map[string]string{"bob": "hash"}))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				n := 0
				for time.Sleep(tc.pause); send(page) == http.StatusOK && n < 100; time.Sleep(tc.pause) {
					n++
				}
				if n != tc.want {
					t.Errorf("%d requests worked, want %d", n, tc.want)
				}
			})
		})
	}
}

func TestSession_staysEnded(t *testing.T) {
	cfg := config.Config{Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "/x"}}
	checkStaysEnded(t, NewSessionManager(cfg))
}

// checkStaysEnded ends a session while a request that uses it is running.
func checkStaysEnded(t *testing.T, sm *scs.SessionManager) {
	t.Helper()
	send := func(cookie *http.Cookie, h http.HandlerFunc) *http.Cookie {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		sm.LoadAndSave(h).ServeHTTP(w, r)
		if c := w.Result().Cookies(); len(c) > 0 {
			return c[0]
		}
		return nil
	}
	user := func(cookie *http.Cookie) (name string) {
		send(cookie, func(_ http.ResponseWriter, r *http.Request) { name = sm.GetString(r.Context(), SessionUserKey) })
		return name
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Error(err)
		}
	}
	login := func(_ http.ResponseWriter, r *http.Request) {
		check(sm.RenewToken(r.Context()))
		sm.Put(r.Context(), SessionUserKey, "bob")
	}
	for name, end := range map[string]http.HandlerFunc{
		"logout":      func(_ http.ResponseWriter, r *http.Request) { check(sm.Destroy(r.Context())) },
		"login again": login,
	} {
		t.Run(name, func(t *testing.T) {
			old := send(nil, login)
			if user(old) != "bob" {
				t.Fatal("not logged in")
			}
			var renewed *http.Cookie
			send(old, func(http.ResponseWriter, *http.Request) { renewed = send(old, end) })
			if got := user(old); got != "" {
				t.Errorf("the old cookie still works for %q", got)
			}
			if name == "login again" && user(renewed) != "bob" {
				t.Error("the new cookie does not work")
			}
			// The session can also end between looking it up and extending it.
			gone, err := sm.Store.(idleStore).extend("gone", time.Now().Add(time.Hour))
			if _, found, _ := sm.Store.Find("gone"); gone || found || err != nil {
				t.Errorf("extending created a session: %t, %t, %v", gone, found, err)
			}
		})
	}
}
