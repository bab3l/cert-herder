package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bab3l/cert-herder/internal/bcryptgate"
	"github.com/bab3l/cert-herder/internal/config"
)

func collectOpts(opts []MiddlewareOption) middlewareOpts {
	var mo middlewareOpts
	for _, o := range opts {
		o(&mo)
	}
	return mo
}

// ValidateCredentials checks username and password for basic or LDAP modes (used after session login form). stamp is to
// be kept with the session, which ends when the user has another one: after a new password in the users file, or if
// the directory has another entry for the name.
//
// Refusing a name that does not exist takes less time: hide that with [LoginLimiter.Delay]. The error is
// [bcryptgate.ErrBusy] if there are too many logins.
func ValidateCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, opts ...MiddlewareOption) (stamp string, err error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return "", ErrInvalidCredentials
	}
	mo := collectOpts(opts)
	switch cfg.Mode {
	case "basic":
		return validateBasicCredentials(ctx, cfg, username, password, mo.basicUserLoader)
	case "ldap":
		return validateLDAPCredentials(ctx, cfg, username, password, mo.ldapDialer)
	default:
		return "", fmt.Errorf("unsupported auth mode for login")
	}
}

func validateBasicCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, loadUsers func(string) (map[string]string, error)) (stamp string, err error) {
	users, err := loadBasicUsers(cfg, loadUsers)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrAuthUnavailable, err)
	}
	if len(users) == 0 {
		return "", ErrAuthUnavailable
	}
	hash, found := users[username]
	if !found {
		if err := bcryptgate.Logins.Pass(ctx); err != nil { // as for a name that exists
			return "", err
		}
		return "", ErrInvalidCredentials
	}
	ok, err := bcryptgate.Logins.Matches(ctx, "", hash, password)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrInvalidCredentials
	}
	return basicStamp(hash), nil
}

// userStamp returns the present stamp of a user, or "" if they may no longer sign in.
func userStamp(ctx context.Context, cfg config.AuthConfig, username string, mo middlewareOpts) (string, error) {
	if cfg.Mode == "ldap" {
		return ldapStamp(ctx, cfg, username, mo.ldapDialer)
	}
	users, err := loadBasicUsers(cfg, mo.basicUserLoader)
	if errors.Is(err, errNoUsers) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return basicStamp(users[username]), nil
}

func loadBasicUsers(cfg config.AuthConfig, load func(string) (map[string]string, error)) (map[string]string, error) {
	if load == nil {
		load = LoadBcryptUsers
	}
	return load(cfg.BasicUsersFile)
}

// basicStamp stands for a password's hash in sessions, which can be stored outside this process.
func basicStamp(hash string) string {
	if hash == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])
}

// ErrAuthUnavailable means the operator auth backend (e.g. users file) is missing or invalid.
var ErrAuthUnavailable = fmt.Errorf("authentication unavailable")

// ErrLDAPDown means the LDAP server could not be reached.
var ErrLDAPDown = fmt.Errorf("ldap unavailable")

// ErrLDAPMisconfigured means service bind or LDAP settings failed.
var ErrLDAPMisconfigured = fmt.Errorf("ldap misconfigured")

// ErrInvalidCredentials means the username/password pair was rejected.
var ErrInvalidCredentials = fmt.Errorf("invalid username or password")
