package auth

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/gomodule/redigo/redis"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
)

// Keys in the [scs.SessionManager] for who signed in, and for the stamp from [ValidateCredentials].
const (
	SessionUserKey  = "user"
	SessionStampKey = "stamp"
)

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
	if cfg.SessionRedisAddr != "" {
		pool := &redis.Pool{
			MaxIdle:     10,
			IdleTimeout: 240 * time.Second,
			Dial: func() (redis.Conn, error) {
				if !strings.Contains(cfg.SessionRedisAddr, "://") {
					return redis.Dial("tcp", cfg.SessionRedisAddr)
				}
				return redis.DialURL(cfg.SessionRedisAddr, redis.DialTLSConfig(&tls.Config{RootCAs: cfg.SessionRedisCAs, MinVersion: tls.VersionTLS12}))
			},
			TestOnBorrow: func(c redis.Conn, t time.Time) error {
				if time.Since(t) < time.Minute {
					return nil
				}
				_, err := c.Do("PING")
				return err
			},
		}
		sm.Store = newRedisStore(pool)
	} else {
		sm.Store = newMemoryStore(memstore.New())
	}
	sm.Lifetime = sessionLifetime // see idleStore for sessionIdle
	sm.HashTokenInStore = true
	sm.Cookie.Name = "cert_herder_session"
	sm.Cookie.HttpOnly = true
	sm.Cookie.SameSite = http.SameSiteLaxMode
	sm.Cookie.Secure = strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://")
	return sm
}

// WebSessionMiddleware enforces browser session login for basic/LDAP, or anonymous access when auth is disabled. It
// ends sessions of users who may no longer sign in.
func WebSessionMiddleware(cfg config.AuthConfig, sessionManager *scs.SessionManager, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	if cfg.Mode == "disabled" {
		return MiddlewareDisabled()
	}
	if sessionManager == nil {
		return serviceUnavailableMiddleware("session manager required for web auth")
	}
	mo := collectOpts(opts)
	users := &sessionUsers{stamp: func(ctx context.Context, user string) (string, error) { return userStamp(ctx, cfg, user, mo) }}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if user := sessionManager.GetString(ctx, SessionUserKey); user != "" {
				valid, err := users.check(ctx, identity{user, sessionManager.GetString(ctx, SessionStampKey)})
				if err != nil {
					http.Error(w, "It is not possible to check your account at the moment. The reason is in the service's log. Try again later.", http.StatusServiceUnavailable)
					return
				}
				if valid {
					next.ServeHTTP(w, r.WithContext(withWebUser(ctx, user)))
					return
				}
				slog.InfoContext(ctx, "ended the session of a user who was removed or changed", "user", user)
				if err := sessionManager.Destroy(ctx); err != nil {
					slog.ErrorContext(ctx, "web session", "error", err)
				}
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
			} else {
				// What was sent is dropped, not kept for later: it can hold secrets.
				nextURL += "?ended=1"
				if mo.formPage != nil {
					nextURL += "&next=" + url.QueryEscape(mo.formPage(r))
				}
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
