package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/cert-herder/cert-herder/internal/config"
)

const ldapTimeout = 10 * time.Second

// LDAPConnection is the subset of [ldap.Conn] used for bind/search authentication.
type LDAPConnection interface {
	Close() error
	Bind(username, password string) error
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

var _ LDAPConnection = (*ldap.Conn)(nil)

// LDAPDialer opens LDAP connections.
type LDAPDialer interface {
	DialURL(url string) (LDAPConnection, error)
}

// tlsLDAPDialer connects according to the configured TLS mode and verifies the server certificate.
type tlsLDAPDialer struct {
	tls      *tls.Config
	startTLS bool
}

func newLDAPDialer(cfg config.AuthConfig) (LDAPDialer, error) {
	tc := &tls.Config{ServerName: cfg.LDAPHost, MinVersion: tls.VersionTLS12}
	if cfg.LDAPCAFile != "" {
		b, err := os.ReadFile(cfg.LDAPCAFile)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("no certificates in %s", cfg.LDAPCAFile)
		}
	}
	return tlsLDAPDialer{tls: tc, startTLS: cfg.LDAPTLS != "ldaps" && cfg.LDAPTLS != "none"}, nil
}

func (d tlsLDAPDialer) DialURL(url string) (LDAPConnection, error) {
	conn, err := ldap.DialURL(url, ldap.DialWithTLSConfig(d.tls), ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(ldapTimeout)
	if d.startTLS {
		if err := conn.StartTLS(d.tls); err != nil {
			return nil, errors.Join(fmt.Errorf("starttls: %w", err), conn.Close())
		}
	}
	return conn, nil
}

func ldapURL(cfg config.AuthConfig) string {
	scheme := "ldap"
	if cfg.LDAPTLS == "ldaps" {
		scheme = "ldaps"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(cfg.LDAPHost, fmt.Sprint(cfg.LDAPPort)))
}
