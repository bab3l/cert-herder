package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alexedwards/scs/v2/memstore"

	"github.com/cert-herder/cert-herder/internal/config"
)

func TestSession_ends(t *testing.T) {
	cfg := config.Config{PublicURL: "https://certs.test", Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "/x"}}
	sm := NewSessionManager(cfg)
	sm.Store = memstore.NewWithCleanupInterval(0) // the usual one has a goroutine that never ends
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
				send(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { sm.Put(r.Context(), SessionUserKey, "bob") }))
				page := WebSessionMiddleware(cfg.Auth, sm)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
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
