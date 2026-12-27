package auth

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func collectOpts(opts []MiddlewareOption) middlewareOpts {
	var mo middlewareOpts
	for _, o := range opts {
		o(&mo)
	}
	return mo
}

// ValidateCredentials checks username and password for basic or LDAP modes (used after session login form).
func ValidateCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, audit port.AuditRepository, opts ...MiddlewareOption) error {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return ErrInvalidCredentials
	}
	mo := collectOpts(opts)
	switch cfg.Mode {
	case "basic":
		return validateBasicCredentials(ctx, cfg, username, password, audit, mo.basicUserLoader)
	case "ldap":
		return validateLDAPCredentials(ctx, cfg, username, password, audit, mo.ldapDialer)
	default:
		return fmt.Errorf("unsupported auth mode for login")
	}
}

// unknownUserHash is the hash of a random password that nobody has.
var unknownUserHash = sync.OnceValue(func() string {
	h, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
	if err != nil {
		return ""
	}
	return string(h)
})

func validateBasicCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, audit port.AuditRepository, loadUsers func(string) (map[string]string, error)) error {
	if loadUsers == nil {
		loadUsers = LoadBcryptUsers
	}
	users, err := loadUsers(cfg.BasicUsersFile)
	if err != nil || len(users) == 0 {
		return ErrAuthUnavailable
	}
	hash, found := users[username]
	if !found {
		hash = unknownUserHash() // same work as for a real user, so timing does not reveal names
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || !found {
		_ = auditAppendLogin(ctx, audit, username, domain.AuditLoginFailure)
		return ErrInvalidCredentials
	}
	return nil
}

func validateLDAPCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, audit port.AuditRepository, dialer LDAPDialer) error {
	if dialer == nil {
		var err error
		if dialer, err = newLDAPDialer(cfg); err != nil {
			return fmt.Errorf("%w: %w", ErrLDAPMisconfigured, err)
		}
	}
	dialer = tracedLDAP{ctx, dialer}
	conn, err := dialer.DialURL(ldapURL(cfg))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLDAPDown, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Bind(cfg.LDAPBindDN, cfg.LDAPBindPassword); err != nil {
		return fmt.Errorf("%w: %w", ErrLDAPMisconfigured, err)
	}
	filter := fmt.Sprintf(cfg.LDAPUserFilter, ldap.EscapeFilter(username))
	sr, err := conn.Search(ldap.NewSearchRequest(
		cfg.LDAPBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"dn"}, nil))
	if err != nil || len(sr.Entries) != 1 {
		_ = auditAppendLogin(ctx, audit, username, domain.AuditLoginFailure)
		return ErrInvalidCredentials
	}
	userDN := sr.Entries[0].DN
	if err := conn.Bind(userDN, password); err != nil {
		_ = auditAppendLogin(ctx, audit, username, domain.AuditLoginFailure)
		return ErrInvalidCredentials
	}
	return nil
}

const maxAuditedName = 200 // bytes

func auditAppendLogin(ctx context.Context, repo port.AuditRepository, actor string, action domain.AuditAction) error {
	if repo == nil {
		return nil
	}
	if len(actor) > maxAuditedName { // anyone can send one
		actor = strings.ToValidUTF8(actor[:maxAuditedName], "") + "..."
	}
	return repo.Append(ctx, domain.DefaultTenant, &domain.AuditEvent{
		Actor:        actor,
		Action:       action,
		ResourceType: "http",
		ResourceID:   "/web/login",
	})
}

// ErrAuthUnavailable means the operator auth backend (e.g. users file) is missing or invalid.
var ErrAuthUnavailable = fmt.Errorf("authentication unavailable")

// ErrLDAPDown means the LDAP server could not be reached.
var ErrLDAPDown = fmt.Errorf("ldap unavailable")

// ErrLDAPMisconfigured means service bind or LDAP settings failed.
var ErrLDAPMisconfigured = fmt.Errorf("ldap misconfigured")

// ErrInvalidCredentials means the username/password pair was rejected.
var ErrInvalidCredentials = fmt.Errorf("invalid username or password")
