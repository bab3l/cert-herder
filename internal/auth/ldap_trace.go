package auth

import (
	"context"
	"errors"
	"strconv"

	"github.com/go-ldap/ldap/v3"

	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// tracedLDAP records requests to the LDAP server, without the names in them.
type tracedLDAP struct {
	ctx  context.Context
	next LDAPDialer
}

func (t tracedLDAP) DialURL(url string) (LDAPConnection, error) {
	_, end := telemetry.Request(t.ctx, "ldap", "connect")
	c, err := t.next.DialURL(url)
	end(ldapResult(err))
	if err != nil {
		return nil, err
	}
	return tracedLDAPConnection{c, t.ctx}, nil
}

type tracedLDAPConnection struct {
	LDAPConnection
	ctx context.Context
}

func (c tracedLDAPConnection) Bind(username, password string) error {
	_, end := telemetry.Request(c.ctx, "ldap", "bind")
	err := c.LDAPConnection.Bind(username, password)
	end(ldapResult(err))
	return err
}

func (c tracedLDAPConnection) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	_, end := telemetry.Request(c.ctx, "ldap", "search")
	out, err := c.LDAPConnection.Search(r)
	end(ldapResult(err))
	return out, err
}

// ldapCode reports an LDAP result code as the kind of error.
type ldapCode uint16

func (c ldapCode) Error() string     { return "LDAP result " + strconv.Itoa(int(c)) }
func (c ldapCode) ErrorCode() string { return "LDAP_" + strconv.Itoa(int(c)) }

func ldapResult(err error) error {
	var e *ldap.Error
	if errors.As(err, &e) {
		return ldapCode(e.ResultCode)
	}
	return err
}
