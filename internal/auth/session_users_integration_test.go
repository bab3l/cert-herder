//go:build integration

package auth

import (
	"errors"
	"net/http"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/integrationtests"
)

// The kinds of groups differ in how they name members.
func TestIntegration_LDAP_AdminGroup(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:389")
	const service, password = "cn=admin,dc=herder,dc=test", "integration"
	conn, err := ldap.DialURL("ldap://127.0.0.1:389")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Bind(service, password); err != nil {
		t.Fatal(err)
	}
	base := "ou=" + uuid.NewString() + ",dc=herder,dc=test"
	add := func(dn string, attributes map[string][]string) {
		t.Helper()
		r := ldap.NewAddRequest(dn, nil)
		for k, v := range attributes {
			r.Attribute(k, v)
		}
		if err := conn.Add(r); err != nil {
			t.Fatal(dn, err)
		}
		t.Cleanup(func() { _ = conn.Del(ldap.NewDelRequest(dn, nil)) })
	}
	add(base, map[string][]string{"objectClass": {"organizationalUnit"}})
	dn := func(name string) string { return "uid=" + name + "," + base }
	for _, name := range []string{"alice", "bob"} {
		// Bob claims to be Alice in an attribute that people may often change themselves.
		add(dn(name), map[string][]string{"objectClass": {"inetOrgPerson"}, "cn": {"alice"}, "sn": {"x"}, "mail": {name + "@herder.test"}, "userPassword": {name}})
	}
	groups := map[string]string{"names": "cn=names," + base, "unique": "cn=unique," + base, "posix": "cn=posix," + base}
	add(groups["names"], map[string][]string{"objectClass": {"groupOfNames"}, "member": {dn("alice")}})
	add(groups["unique"], map[string][]string{"objectClass": {"groupOfUniqueNames"}, "uniqueMember": {dn("alice")}})
	add(groups["posix"], map[string][]string{"objectClass": {"posixGroup"}, "gidNumber": {"500"}, "memberUid": {"alice"}})

	for kind, group := range groups {
		cfg := config.AuthConfig{
			Mode: "ldap", LDAPHost: "127.0.0.1", LDAPPort: 389, LDAPTLS: "none", LDAPBindDN: service, LDAPBindPassword: password,
			LDAPBaseDN: base, LDAPUserFilter: "(mail=%s)", LDAPAdminGroup: group,
		}
		stamp, err := ValidateCredentials(t.Context(), cfg, "alice@herder.test", "alice")
		if err != nil || stamp != dn("alice") {
			t.Errorf("%s: member: %q, %v", kind, stamp, err)
		}
		if _, err := ValidateCredentials(t.Context(), cfg, "alice@herder.test", "bob"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: wrong password: %v", kind, err)
		}
		if _, err := ValidateCredentials(t.Context(), cfg, "bob@herder.test", "bob"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: not a member: %v", kind, err)
		}
	}

	cfg := config.AuthConfig{
		Mode: "ldap", LDAPHost: "127.0.0.1", LDAPPort: 389, LDAPTLS: "none", LDAPBindDN: service, LDAPBindPassword: password,
		LDAPBaseDN: base, LDAPUserFilter: "(uid=%s)", LDAPAdminGroup: "cn=none," + base,
	}
	if _, err := ValidateCredentials(t.Context(), cfg, "alice", "alice"); !errors.Is(err, ErrLDAPMisconfigured) {
		t.Errorf("a group that does not exist: %v", err)
	}
	cfg.LDAPAdminGroup = groups["posix"]
	b := newBrowser(t, cfg, memorySessions(cfg))
	b.login("alice", "alice")
	change := ldap.NewModifyRequest(groups["posix"], nil)
	change.Delete("memberUid", []string{"alice"})
	if err := conn.Modify(change); err != nil {
		t.Fatal(err)
	}
	b.want("before the next check", http.StatusOK)
	b.restart()
	b.want("after leaving the group", http.StatusSeeOther)
}

// A session in Redis outlives a restart, but not the removal of its user.
func TestIntegration_SessionRedis_removedUser(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:6379")
	conn, err := redis.Dial("tcp", "127.0.0.1:6379")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	name, password := "test-"+uuid.NewString(), uuid.NewString()
	if _, err := conn.Do("ACL", "SETUSER", name, "on", ">"+password, "~"+redisPrefix+"*", "+@all"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Do("ACL", "DELUSER", name) }()

	cfg := config.AuthConfig{Mode: "basic"}
	users := map[string]string{"alice": bcryptHash(t, "a"), "bob": bcryptHash(t, "b")}
	loader := WithBasicUserLoader(func(string) (map[string]string, error) { return users, nil })
	sessions := func(password string) *browser {
		return newBrowser(t, cfg, NewSessionManager(config.Config{Auth: cfg, SessionRedisAddr: "redis://" + name + ":" + password + "@127.0.0.1:6379/1"}), loader)
	}
	if _, _, err := sessions("wrong").sm.Store.Find("x"); err == nil {
		t.Error("the password in the URL was not used")
	}
	alice, bob := sessions(password), sessions(password)
	alice.login("alice", "a")
	bob.login("bob", "b")
	hash := users["bob"]
	delete(users, "bob")
	for _, b := range []*browser{alice, bob} {
		b.sm = sessions(password).sm
		b.restart()
	}
	alice.want("restarted", http.StatusOK)
	bob.want("restarted without the user", http.StatusSeeOther)
	users["bob"] = hash
	bob.want("the session is gone from Redis", http.StatusSeeOther)
}
