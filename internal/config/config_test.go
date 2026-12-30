package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bab3l/cert-herder/internal/certtest"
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
	t.Setenv("CERT_HERDER_AUTH_MODE", "basic")
	t.Setenv("CERT_HERDER_BASIC_USERS_FILE", "/users")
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

func TestLoad_OtherMasterKeys(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_MASTER_KEY", "a")
	path := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(path, []byte("b\nc, d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERT_HERDER_OTHER_MASTER_KEYS_FILE", path)
	if c, err := Load(); err != nil || !slices.Equal(c.OtherMasterKeys, []string{"b", "c", "d"}) {
		t.Errorf("got %q %v", c.OtherMasterKeys, err)
	}
	t.Setenv("CERT_HERDER_MASTER_KEY", "")
	if _, err := Load(); err == nil {
		t.Error("accepted without a master key")
	}
}

func TestLoad_sessionStore(t *testing.T) {
	const addr, addrFile, ca = "CERT_HERDER_SESSION_REDIS_ADDR", "CERT_HERDER_SESSION_REDIS_ADDR_FILE", "CERT_HERDER_SESSION_REDIS_CA_FILE"
	dir := t.TempDir()
	write := func(name, text string) string {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, name)
	}
	const secret = "s3cret" // pragma: allowlist secret
	url := "rediss://:" + secret + "@redis.test:6380/1"
	pem, bad := write("ca.pem", string(certtest.CA(t, nil, "Redis CA").PEM())), write("bad.pem", "x")
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
		ok   bool
	}{
		"memory":                {nil, "", true},
		"host and port":         {map[string]string{addr: " redis:6379 "}, "redis:6379", true},
		"URL":                   {map[string]string{addr: "redis://redis.test"}, "redis://redis.test", true},
		"URL in a file":         {map[string]string{addrFile: write("url", url+"\n")}, url, true},
		"with a CA":             {map[string]string{addr: url, ca: pem}, url, true},
		"CA without TLS":        {map[string]string{addr: "redis:6379", ca: pem}, "", false},
		"bad CA":                {map[string]string{addr: url, ca: bad}, "", false},
		"missing CA":            {map[string]string{addr: url, ca: dir + "/none"}, "", false},
		"another scheme":        {map[string]string{addr: "https://:" + secret + "@redis.test"}, "", false},
		"no host":               {map[string]string{addr: "redis://:" + secret + "@/1"}, "", false},
		"not a URL":             {map[string]string{addr: "redis://:" + secret + "%zz@redis.test"}, "", false},
		"slash in a password":   {map[string]string{addr: "rediss://herder:12/" + secret + "rest@redis.test:6380"}, "", false},
		"slash, no user":        {map[string]string{addr: "rediss://12/" + secret + "@redis.test:6380"}, "", false},
		"question mark":         {map[string]string{addr: "rediss://herder:12?" + secret + "@redis.test:6380"}, "", false},
		"hash":                  {map[string]string{addr: "rediss://herder:12#" + secret + "@redis.test:6380"}, "", false},
		"no such database":      {map[string]string{addr: "redis://redis.test/" + secret}, "", false},
		"port is not a number":  {map[string]string{addr: "redis:" + secret}, "", false},
		"port out of range":     {map[string]string{addr: "redis://redis.test:99999"}, "", false},
		"no port":               {map[string]string{addr: secret}, "", false},
		"path without a scheme": {map[string]string{addr: secret + "/x:6379"}, "", false},
		"IPv6":                  {map[string]string{addr: "rediss://:x@[fd00::1]:6380/"}, "rediss://:x@[fd00::1]:6380/", true},
		"only a port":           {map[string]string{addr: ":6379"}, ":6379", true},
		"password, not a URL":   {map[string]string{addr: ":" + secret + "@redis.test:6379"}, "", false},
		"parameters in a URL":   {map[string]string{addr: url + "?password=" + secret}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CERT_HERDER_DEV_MODE", "true")
			for _, k := range []string{addr, addrFile, ca} {
				t.Setenv(k, tc.env[k])
			}
			c, err := Load()
			if (err == nil) != tc.ok || c.SessionRedisAddr != tc.want || (c.SessionRedisCAs != nil) != (tc.ok && tc.env[ca] != "") {
				t.Errorf("%q, %v", c.SessionRedisAddr, err)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("the error has the password: %v", err)
			}
		})
	}
}

func TestLoad_AuthRules(t *testing.T) {
	const mode, users, host, tls, dev, plain = "CERT_HERDER_AUTH_MODE", "CERT_HERDER_BASIC_USERS_FILE",
		"CERT_HERDER_LDAP_HOST", "CERT_HERDER_LDAP_TLS", "CERT_HERDER_DEV_MODE", "CERT_HERDER_LDAP_ALLOW_UNENCRYPTED"
	for name, tc := range map[string]struct {
		env      map[string]string
		ok       bool
		wantPort int
	}{
		"login required":              {env: map[string]string{}},
		"disabled outside dev mode":   {env: map[string]string{mode: "disabled"}},
		"disabled in dev mode":        {env: map[string]string{mode: "disabled", dev: "true"}, ok: true, wantPort: 389},
		"basic without users file":    {env: map[string]string{mode: "basic"}},
		"basic":                       {env: map[string]string{mode: "basic", users: "/u"}, ok: true, wantPort: 389},
		"ldap without host":           {env: map[string]string{mode: "ldap"}},
		"ldap defaults to starttls":   {env: map[string]string{mode: "ldap", host: "h"}, ok: true, wantPort: 389},
		"ldaps":                       {env: map[string]string{mode: "ldap", host: "h", tls: "ldaps"}, ok: true, wantPort: 636},
		"plain ldap":                  {env: map[string]string{mode: "ldap", host: "h", tls: "none"}},
		"plain ldap refused":          {env: map[string]string{mode: "ldap", host: "h", tls: "none", plain: "false"}},
		"plain ldap allowed":          {env: map[string]string{mode: "ldap", host: "h", tls: "none", plain: "true"}, ok: true, wantPort: 389},
		"plain ldap in dev mode":      {env: map[string]string{mode: "ldap", host: "h", tls: "none", dev: "true"}, ok: true, wantPort: 389},
		"plain ldap, unclear":         {env: map[string]string{mode: "ldap", host: "h", tls: "none", plain: "maybe"}},
		"allowing it permits no more": {env: map[string]string{mode: "disabled", plain: "true"}},
		"invalid tls":                 {env: map[string]string{mode: "ldap", host: "h", tls: "maybe"}},
		"invalid dev mode":            {env: map[string]string{mode: "basic", users: "/u", dev: "maybe"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CERT_HERDER_MASTER_KEY", "k")
			t.Setenv("CERT_HERDER_LDAP_PORT", "")
			for _, k := range []string{mode, users, host, tls, dev, plain} {
				t.Setenv(k, tc.env[k])
			}
			c, err := Load()
			if (err == nil) != tc.ok {
				t.Fatalf("err %v", err)
			}
			if tc.ok && c.Auth.LDAPPort != tc.wantPort {
				t.Fatalf("port %d", c.Auth.LDAPPort)
			}
		})
	}
}

func TestLoad_StaleAfterTooShort(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_RENEWAL_STALE_AFTER", "0s")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "STALE_AFTER") {
		t.Fatalf("got %v", err)
	}
}

func TestLoad_outgoing(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_AUTH_MODE", "disabled")
	cfg, err := Load()
	if err != nil || cfg.Outgoing.Private != nil || cfg.Outgoing.CustomACME != nil {
		t.Errorf("by default: %+v %v", cfg.Outgoing, err)
	}
	t.Setenv("CERT_HERDER_PRIVATE_NETWORKS", "10.0.0.0/8, fd12::/64")
	t.Setenv("CERT_HERDER_CUSTOM_ACME_NETWORKS", "0.0.0.0/0")
	if cfg, err = Load(); err != nil || len(cfg.Outgoing.Private) != 2 || len(cfg.Outgoing.CustomACME) != 1 {
		t.Errorf("lists: %+v %v", cfg.Outgoing, err)
	}
	t.Setenv("CERT_HERDER_PRIVATE_NETWORKS", "none")
	if cfg, err = Load(); err != nil || cfg.Outgoing.Private == nil || len(cfg.Outgoing.Private) != 0 {
		t.Errorf("none: %+v %v", cfg.Outgoing, err)
	}
	for _, name := range []string{"CERT_HERDER_PRIVATE_NETWORKS", "CERT_HERDER_CUSTOM_ACME_NETWORKS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "ca.test")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestLoad_TrustedProxies(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_AUTH_MODE", "disabled")
	const spaced = " 10.1.2.3/8 , fd00::1/64,"
	for value, want := range map[string]string{
		"": "", "10.0.0.7": "10.0.0.7/32", spaced: "10.1.2.3/8 fd00::1/64",
		"0.0.0.0/0": "error", "::/0": "error", "proxy.test": "error", "10.0.0.0/33": "error", "::ffff:10.0.0.1": "error",
	} {
		t.Setenv("CERT_HERDER_TRUSTED_PROXIES", value)
		cfg, err := Load()
		var got []string
		for _, p := range cfg.TrustedProxies {
			got = append(got, p.String())
		}
		if s := strings.Join(got, " "); (err != nil) != (want == "error") || err == nil && s != want {
			t.Errorf("%q: %q, %v", value, s, err)
		}
	}
}
