package auth

import "maps"

// MiddlewareOption configures web login credential checks (LDAP dialer, basic user source, etc.).
type MiddlewareOption func(*middlewareOpts)

type middlewareOpts struct {
	ldapDialer      LDAPDialer
	basicUserLoader func(path string) (map[string]string, error)
}

// WithLDAPDialer sets the LDAP dialer used when CERT_HERDER_AUTH_MODE=ldap (for tests or custom transports).
func WithLDAPDialer(d LDAPDialer) MiddlewareOption {
	return func(o *middlewareOpts) {
		o.ldapDialer = d
	}
}

// WithBasicUserLoader replaces file-based loading for basic auth. The function receives
// cfg.BasicUsersFile (may be empty) and must return username → bcrypt hash entries.
func WithBasicUserLoader(load func(path string) (map[string]string, error)) MiddlewareOption {
	return func(o *middlewareOpts) {
		o.basicUserLoader = load
	}
}

// WithBasicUsers supplies a static user map for basic auth (tests or in-memory setups).
func WithBasicUsers(users map[string]string) MiddlewareOption {
	if users == nil {
		users = map[string]string{}
	}
	cp := maps.Clone(users)
	return WithBasicUserLoader(func(string) (map[string]string, error) {
		return cp, nil
	})
}
