package auth

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/bab3l/cert-herder/internal/config"
)

// openLDAP connects and signs in with the service's own account.
func openLDAP(ctx context.Context, cfg config.AuthConfig, dialer LDAPDialer) (LDAPConnection, error) {
	if dialer == nil {
		var err error
		if dialer, err = newLDAPDialer(cfg); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLDAPMisconfigured, err)
		}
	}
	conn, err := tracedLDAP{ctx, dialer}.DialURL(ldapURL(cfg))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLDAPDown, err)
	}
	if err := conn.Bind(cfg.LDAPBindDN, cfg.LDAPBindPassword); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrLDAPMisconfigured, err)
	}
	return conn, nil
}

// findLDAPUser returns the DN of the one user whom the filter finds, or "", and whether they are an administrator.
func findLDAPUser(conn LDAPConnection, cfg config.AuthConfig, username string) (dn string, admin bool, err error) {
	filter := fmt.Sprintf(cfg.LDAPUserFilter, ldap.EscapeFilter(username))
	found, err := conn.Search(ldap.NewSearchRequest(
		cfg.LDAPBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"uid"}, nil))
	if err != nil {
		return "", false, fmt.Errorf("%w: search for the user: %w", ErrLDAPDown, err)
	}
	if len(found.Entries) != 1 {
		return "", false, nil
	}
	user := found.Entries[0]
	if cfg.LDAPAdminGroup == "" {
		return user.DN, true, nil
	}
	// memberUid holds names instead of DNs. The one from the entry counts, because the filter may also find people by
	// attributes that they can change themselves.
	member := "(member=" + ldap.EscapeFilter(user.DN) + ")(uniqueMember=" + ldap.EscapeFilter(user.DN) + ")"
	var names strings.Builder
	for _, uid := range user.GetAttributeValues("uid") {
		names.WriteString("(memberUid=" + ldap.EscapeFilter(uid) + ")")
	}
	group, err := conn.Search(ldap.NewSearchRequest(
		cfg.LDAPAdminGroup, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(|"+member+names.String()+")", []string{"1.1"}, nil))
	if err != nil {
		return "", false, fmt.Errorf("%w: read the group of administrators: %w", ErrLDAPMisconfigured, err)
	}
	return user.DN, len(group.Entries) == 1, nil
}

func validateLDAPCredentials(ctx context.Context, cfg config.AuthConfig, username, password string, dialer LDAPDialer) (stamp string, err error) {
	conn, err := openLDAP(ctx, cfg, dialer)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	dn, admin, err := findLDAPUser(conn, cfg, username)
	if err != nil {
		return "", err
	}
	if dn == "" {
		return "", ErrInvalidCredentials
	}
	if err := conn.Bind(dn, password); ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		return "", fmt.Errorf("%w: %w", ErrLDAPDown, err)
	} else if err != nil {
		return "", ErrInvalidCredentials
	}
	if !admin {
		slog.WarnContext(ctx, "refused a login with the right password: not a member of CERT_HERDER_LDAP_ADMIN_GROUP", "user", dn)
		return "", ErrInvalidCredentials
	}
	return dn, nil
}

// ldapStamp is the DN of a user, or "" if they may no longer sign in.
func ldapStamp(ctx context.Context, cfg config.AuthConfig, username string, dialer LDAPDialer) (string, error) {
	conn, err := openLDAP(ctx, cfg, dialer)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	dn, admin, err := findLDAPUser(conn, cfg, username)
	if err != nil || !admin {
		return "", err
	}
	return dn, nil
}
