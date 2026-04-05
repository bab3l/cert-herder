package auth

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func Middleware(cfg config.AuthConfig, audit port.AuditRepository, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	var mo middlewareOpts
	for _, o := range opts {
		o(&mo)
	}
	if cfg.Mode == "disabled" {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), "anonymous")))
			})
		}
	}
	if cfg.Mode == "ldap" {
		return ldapMiddleware(cfg, audit, mo.ldapDialer)
	}
	return basicMiddleware(cfg, audit, mo.basicUserLoader)
}

func basicMiddleware(cfg config.AuthConfig, audit port.AuditRepository, loadUsers func(string) (map[string]string, error)) func(http.Handler) http.Handler {
	if loadUsers == nil {
		loadUsers = LoadBcryptUsers
	}
	users, err := loadUsers(cfg.BasicUsersFile)
	if err != nil || len(users) == 0 {
		return basicAuthUnavailableMiddleware()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, p, ok := r.BasicAuth()
			if !ok {
				challenge(w)
				return
			}
			hash, found := users[u]
			if !found || bcrypt.CompareHashAndPassword([]byte(hash), []byte(p)) != nil {
				_ = auditAppend(r, audit, u, domain.AuditLoginFailure)
				challenge(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), u)))
		})
	}
}

func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="cert-herder"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func basicAuthUnavailableMiddleware() func(http.Handler) http.Handler {
	return func(_ http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Basic authentication unavailable", http.StatusServiceUnavailable)
		})
	}
}

// LoadBcryptUsers reads username:bcrypt_hash lines from a file (same format as CERT_HERDER_BASIC_USERS_FILE).
func LoadBcryptUsers(path string) (map[string]string, error) {
	if path == "" {
		return nil, fmt.Errorf("CERT_HERDER_BASIC_USERS_FILE is required for basic auth")
	}
	f, err := os.Open(path) // #nosec G304 -- path from CERT_HERDER_BASIC_USERS_FILE (operator-controlled)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := make(map[string]string)
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid line in users file (expected username:bcrypt_hash)")
		}
		out[parts[0]] = parts[1]
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no users loaded from %s", path)
	}
	return out, nil
}

func ldapMiddleware(cfg config.AuthConfig, audit port.AuditRepository, dialer LDAPDialer) func(http.Handler) http.Handler {
	if dialer == nil {
		dialer = defaultLDAPDialer{}
	}
	addr := fmt.Sprintf("%s:%d", cfg.LDAPHost, cfg.LDAPPort)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, p, ok := r.BasicAuth()
			if !ok {
				challenge(w)
				return
			}
			conn, err := dialer.DialURL("ldap://" + addr)
			if err != nil {
				http.Error(w, "LDAP unavailable", http.StatusServiceUnavailable)
				return
			}
			defer func() { _ = conn.Close() }()
			if err := conn.Bind(cfg.LDAPBindDN, cfg.LDAPBindPassword); err != nil {
				http.Error(w, "LDAP misconfigured", http.StatusServiceUnavailable)
				return
			}
			filter := fmt.Sprintf(cfg.LDAPUserFilter, ldap.EscapeFilter(u))
			sr, err := conn.Search(ldap.NewSearchRequest(
				cfg.LDAPBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
				filter, []string{"dn"}, nil))
			if err != nil || len(sr.Entries) != 1 {
				_ = auditAppend(r, audit, u, domain.AuditLoginFailure)
				challenge(w)
				return
			}
			userDN := sr.Entries[0].DN
			if err := conn.Bind(userDN, p); err != nil {
				_ = auditAppend(r, audit, u, domain.AuditLoginFailure)
				challenge(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), u)))
		})
	}
}

func auditAppend(r *http.Request, repo port.AuditRepository, actor string, action domain.AuditAction) error {
	if repo == nil {
		return nil
	}
	return repo.Append(r.Context(), &domain.AuditEvent{
		Actor:        actor,
		Action:       action,
		ResourceType: "http",
		ResourceID:   r.URL.Path,
	})
}
