package config

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bab3l/cert-herder/internal/outgoing"
)

type Config struct {
	ListenAddr, PublicURL, DatabaseURL, DBDriver string
	APIBootstrapJSON                             string
	// SessionRedisAddr is the host:port of Redis, or its URL, which can hold a password. Empty keeps sessions in memory.
	SessionRedisAddr string
	// SessionRedisCAs are what the certificate of Redis is checked with; nil uses the system roots.
	SessionRedisCAs *x509.CertPool
	// TrustedProxies are the networks of reverse proxies whose X-Forwarded-For header is believed.
	TrustedProxies []netip.Prefix
	// MasterKey encrypts private keys at rest (base64, 32 bytes). Empty only in development mode.
	MasterKey string
	// OtherMasterKeys are accepted too, while the master key is being replaced.
	OtherMasterKeys []string
	// DevMode allows running without the protections a real deployment needs.
	DevMode bool
	Auth    AuthConfig
	ACME    ACMEConfig

	// MetricsListenAddr, if set, is where /metrics is served, and then only there.
	MetricsListenAddr string
	// Outgoing limits the addresses that users can make the server connect to.
	Outgoing outgoing.Policy
}

type AuthConfig struct {
	Mode, BasicUsersFile, LDAPHost, LDAPBindDN, LDAPBindPassword, LDAPBaseDN, LDAPUserFilter string
	LDAPPort                                                                                 int
	// LDAPTLS is starttls, ldaps, or none (only with CERT_HERDER_LDAP_ALLOW_UNENCRYPTED or in development mode).
	LDAPTLS string
	// LDAPCAFile is an optional PEM bundle for the LDAP server; empty uses the system roots.
	LDAPCAFile string
	// LDAPAdminGroup is the DN of the group whose members may log in. Empty admits all that LDAPUserFilter finds.
	LDAPAdminGroup string
}

func Load() (Config, error) {
	c := Config{
		ListenAddr:       getenv("CERT_HERDER_LISTEN", ":8080"),
		PublicURL:        strings.TrimRight(getenv("CERT_HERDER_PUBLIC_URL", "http://127.0.0.1:8080"), "/"),
		DatabaseURL:      getenv("CERT_HERDER_DATABASE_URL", "file:cert-herder.db?cache=shared&mode=rwc"),
		DBDriver:         getenv("CERT_HERDER_DB_DRIVER", "sqlite"),
		APIBootstrapJSON: getenv("CERT_HERDER_API_BOOTSTRAP_JSON", ""),
		Auth: AuthConfig{
			Mode:             getenv("CERT_HERDER_AUTH_MODE", ""),
			BasicUsersFile:   getenv("CERT_HERDER_BASIC_USERS_FILE", ""),
			LDAPHost:         getenv("CERT_HERDER_LDAP_HOST", ""),
			LDAPTLS:          getenv("CERT_HERDER_LDAP_TLS", "starttls"),
			LDAPCAFile:       getenv("CERT_HERDER_LDAP_CA_FILE", ""),
			LDAPBindDN:       getenv("CERT_HERDER_LDAP_BIND_DN", ""),
			LDAPBindPassword: getenv("CERT_HERDER_LDAP_BIND_PASSWORD", ""),
			LDAPBaseDN:       getenv("CERT_HERDER_LDAP_BASE_DN", ""),
			LDAPUserFilter:   getenv("CERT_HERDER_LDAP_USER_FILTER", "(uid=%s)"),
			LDAPAdminGroup:   strings.TrimSpace(os.Getenv("CERT_HERDER_LDAP_ADMIN_GROUP")),
		},
	}
	if c.DBDriver != "sqlite" && c.DBDriver != "postgres" {
		return Config{}, fmt.Errorf("CERT_HERDER_DB_DRIVER must be sqlite or postgres")
	}
	var err error
	if c.DevMode, err = getenvBool("CERT_HERDER_DEV_MODE"); err != nil {
		return Config{}, err
	}
	if c.TrustedProxies, err = parseNetworks("CERT_HERDER_TRUSTED_PROXIES"); err != nil {
		return Config{}, err
	}
	for _, p := range c.TrustedProxies {
		if p.Bits() == 0 {
			return Config{}, fmt.Errorf("CERT_HERDER_TRUSTED_PROXIES must not contain %s: every client could then claim any address", p)
		}
	}
	if err := c.Auth.finish(c.DevMode); err != nil {
		return Config{}, err
	}
	if c.MasterKey, err = secretFromEnv("CERT_HERDER_MASTER_KEY"); err != nil {
		return Config{}, err
	}
	others, err := secretFromEnv("CERT_HERDER_OTHER_MASTER_KEYS")
	if err != nil {
		return Config{}, err
	}
	c.OtherMasterKeys = strings.FieldsFunc(others, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if c.MasterKey == "" && len(c.OtherMasterKeys) > 0 {
		return Config{}, fmt.Errorf("CERT_HERDER_OTHER_MASTER_KEYS is set, but not CERT_HERDER_MASTER_KEY")
	}
	if c.MasterKey == "" && !c.DevMode {
		return Config{}, fmt.Errorf("CERT_HERDER_MASTER_KEY or CERT_HERDER_MASTER_KEY_FILE is required to encrypt private keys; " +
			"create a key with: cert-herder generate-master-key (for local development only, set CERT_HERDER_DEV_MODE=true instead)")
	}
	if err := c.loadSessionStore(); err != nil {
		return Config{}, err
	}
	ac, err := loadACMEConfig()
	if err != nil {
		return Config{}, err
	}
	c.ACME = ac
	c.MetricsListenAddr = getenv("CERT_HERDER_METRICS_LISTEN", "")
	if c.Outgoing, err = loadOutgoing(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// finish applies defaults that depend on other settings and rejects unsafe combinations.
func (a *AuthConfig) finish(devMode bool) error {
	if a.Mode == "" && devMode {
		a.Mode = "disabled"
	}
	switch a.Mode {
	case "":
		return fmt.Errorf("CERT_HERDER_AUTH_MODE is required: basic or ldap")
	case "disabled":
		if !devMode {
			return fmt.Errorf("CERT_HERDER_AUTH_MODE=disabled lets anyone create API keys; it is allowed only with CERT_HERDER_DEV_MODE=true")
		}
	case "basic":
		if a.BasicUsersFile == "" {
			return fmt.Errorf("CERT_HERDER_BASIC_USERS_FILE is required for basic auth; create entries with: cert-herder hash-password")
		}
	case "ldap":
		if a.LDAPHost == "" {
			return fmt.Errorf("CERT_HERDER_LDAP_HOST is required for ldap auth")
		}
	default:
		return fmt.Errorf("CERT_HERDER_AUTH_MODE must be basic, ldap, or disabled")
	}
	port := 389
	switch a.LDAPTLS {
	case "starttls":
	case "ldaps":
		port = 636
	case "none":
		allowed, err := getenvBool("CERT_HERDER_LDAP_ALLOW_UNENCRYPTED")
		if err != nil {
			return err
		}
		if !allowed && !devMode {
			return fmt.Errorf("CERT_HERDER_LDAP_TLS=none sends passwords unencrypted; to accept that, set CERT_HERDER_LDAP_ALLOW_UNENCRYPTED=true")
		}
	default:
		return fmt.Errorf("CERT_HERDER_LDAP_TLS must be starttls, ldaps, or none")
	}
	a.LDAPPort = getenvInt("CERT_HERDER_LDAP_PORT", port)
	return nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func getenvBool(k string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", k)
	}
	return b, nil
}

// parseNetworks reads a comma-separated list of networks and single addresses.
func parseNetworks(k string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for s := range strings.SplitSeq(os.Getenv(k), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if a, aerr := netip.ParseAddr(s); aerr == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%s must list networks such as 10.0.0.0/8 or addresses, separated by commas; %q is neither", k, s)
		}
		out = append(out, p)
	}
	return out, nil
}

// secretFromEnv reads a secret from the variable k, or from the file named by k_FILE.
func secretFromEnv(k string) (string, error) {
	v, path := strings.TrimSpace(os.Getenv(k)), os.Getenv(k+"_FILE")
	if path == "" {
		return v, nil
	}
	if v != "" {
		return "", fmt.Errorf("set only one of %s and %s_FILE", k, k)
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- path set by the operator
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", k, err)
	}
	if v = strings.TrimSpace(string(b)); v == "" {
		return "", fmt.Errorf("%s_FILE: file is empty", k)
	}
	return v, nil
}

func getenvInt(k string, def int) int {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func RenewalLead() time.Duration { return 30 * 24 * time.Hour }
