package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_DB_DRIVER", "")
	t.Setenv("CERT_HERDER_AUTH_MODE", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DBDriver != "sqlite" || c.Auth.Mode != "disabled" {
		t.Fatalf("%+v", c)
	}
}

func TestLoad_InvalidDBDriver(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_DB_DRIVER", "mysql")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_DB_DRIVER", "") })
	_, err := Load()
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestLoad_InvalidAuthMode(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_AUTH_MODE", "oauth")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_AUTH_MODE", "") })
	_, err := Load()
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestLoad_PublicURLTrimSlash(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_PUBLIC_URL", "https://x.example/")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_PUBLIC_URL", "") })
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://x.example" {
		t.Fatal(c.PublicURL)
	}
}

func TestRenewalLead(t *testing.T) {
	if RenewalLead() <= 0 {
		t.Fatal(RenewalLead())
	}
}

func TestLoad_LDAPPort_InvalidFallsBackToDefault(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_LDAP_PORT", "not-a-number")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_LDAP_PORT", "") })
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.LDAPPort != 389 {
		t.Fatalf("got %d", c.Auth.LDAPPort)
	}
}

func TestLoad_MasterKey(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "")
	t.Setenv("CERT_HERDER_MASTER_KEY", "")
	t.Setenv("CERT_HERDER_MASTER_KEY_FILE", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error without a master key")
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERT_HERDER_MASTER_KEY_FILE", path)
	c, err := Load()
	if err != nil || c.MasterKey != "from-file" {
		t.Fatalf("key %q err %v", c.MasterKey, err)
	}
	t.Setenv("CERT_HERDER_MASTER_KEY", "from-env")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error when both are set")
	}
}
