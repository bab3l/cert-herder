//go:build integration

package auth

import (
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_LDAP_AdminBind(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:389")

	conn, err := ldap.DialURL("ldap://127.0.0.1:389")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	if err := conn.Bind("cn=admin,dc=herder,dc=test", "integration"); err != nil {
		t.Fatal(err)
	}
}
