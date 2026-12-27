package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alexedwards/scs/redisstore"
	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/gomodule/redigo/redis"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// SessionUserKey is the [scs.SessionManager] string key for the signed-in principal name.
const SessionUserKey = "user"

const (
	sessionLifetime = 12 * time.Hour
	sessionIdle     = time.Hour
)

// NewSessionManager returns an HTTP session manager for web login when auth is enabled, or nil when disabled.
func NewSessionManager(cfg config.Config) *scs.SessionManager {
	if cfg.Auth.Mode == "disabled" {
		return nil
	}
	sm := scs.New()
	if addr := strings.TrimSpace(cfg.SessionRedisAddr); addr != "" {
		pool := &redis.Pool{
			MaxIdle:     10,
			IdleTimeout: 240 * time.Second,
			Dial: func() (redis.Conn, error) {
				return redis.Dial("tcp", addr)
			},
			TestOnBorrow: func(c redis.Conn, t time.Time) error {
				if time.Since(t) < time.Minute {
					return nil
				}
				_, err := c.Do("PING")
				return err
			},
		}
		sm.Store = redisstore.New(pool)
	} else {
		sm.Store = memstore.New()
	}
	sm.Lifetime, sm.IdleTimeout = sessionLifetime, sessionIdle
	sm.HashTokenInStore = true
	sm.Cookie.Name = "cert_herder_session"
	sm.Cookie.HttpOnly = true
	sm.Cookie.SameSite = http.SameSiteLaxMode
	sm.Cookie.Secure = strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://")
	return sm
}

// WebSessionMiddleware enforces browser session login for basic/LDAP, or anonymous access when auth is disabled.
func WebSessionMiddleware(cfg config.AuthConfig, sessionManager *scs.SessionManager) func(http.Handler) http.Handler {
	if cfg.Mode == "disabled" {
		return MiddlewareDisabled()
	}
	if sessionManager == nil {
		return serviceUnavailableMiddleware("session manager required for web auth")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := sessionManager.GetString(r.Context(), SessionUserKey)
			if user != "" {
				next.ServeHTTP(w, r.WithContext(withWebUser(r.Context(), user)))
				return
			}
			if r.Header.Get("HX-Request") != "" {
				// Otherwise htmx would put the login form in the middle of the page.
				w.Header().Set("HX-Refresh", "true")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			nextURL := "/web/login"
			if r.Method == http.MethodGet {
				nextURL += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, nextURL, http.StatusSeeOther)
		})
	}
}

// withWebUser gives every web user the rights of an administrator of the default tenant, until
// people have roles.
func withWebUser(ctx context.Context, name string) context.Context {
	return WithPrincipal(ctx, domain.Principal{TenantID: domain.DefaultTenant, Role: domain.RoleAdmin, Actor: name})
}

// MiddlewareDisabled allows all requests with actor "anonymous".
func MiddlewareDisabled() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(withWebUser(r.Context(), "anonymous")))
		})
	}
}

func serviceUnavailableMiddleware(msg string) func(http.Handler) http.Handler {
	return func(_ http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, msg, http.StatusServiceUnavailable)
		})
	}
}
