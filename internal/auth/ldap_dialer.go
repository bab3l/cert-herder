package auth

import (
	"github.com/go-ldap/ldap/v3"
)

// LDAPConnection is the subset of [ldap.Conn] used for bind/search authentication.
type LDAPConnection interface {
	Close() error
	Bind(username, password string) error
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

var _ LDAPConnection = (*ldap.Conn)(nil)

// LDAPDialer opens LDAP connections (production uses [ldap.DialURL]).
type LDAPDialer interface {
	DialURL(url string) (LDAPConnection, error)
}

type defaultLDAPDialer struct{}

func (defaultLDAPDialer) DialURL(url string) (LDAPConnection, error) {
	return ldap.DialURL(url)
}
