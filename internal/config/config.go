package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr, PublicURL, DatabaseURL, DBDriver string
	OTLPEndpoint, ServiceName                    string
	APIBootstrapJSON                             string
	// SessionRedisAddr is a host:port TCP address for Redis (gomodule/redigo). Empty uses in-memory session store.
	SessionRedisAddr string
	Auth             AuthConfig
	ACME             ACMEConfig
}

type AuthConfig struct {
	Mode, BasicUsersFile, LDAPHost, LDAPBindDN, LDAPBindPassword, LDAPBaseDN, LDAPUserFilter string
	LDAPPort                                                                                 int
}

func Load() (Config, error) {
	c := Config{
		ListenAddr:       getenv("CERT_HERDER_LISTEN", ":8080"),
		PublicURL:        strings.TrimRight(getenv("CERT_HERDER_PUBLIC_URL", "http://127.0.0.1:8080"), "/"),
		DatabaseURL:      getenv("CERT_HERDER_DATABASE_URL", "file:cert-herder.db?cache=shared&mode=rwc"),
		DBDriver:         getenv("CERT_HERDER_DB_DRIVER", "sqlite"),
		OTLPEndpoint:     getenv("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		ServiceName:      getenv("OTEL_SERVICE_NAME", "cert-herder"),
		APIBootstrapJSON: getenv("CERT_HERDER_API_BOOTSTRAP_JSON", ""),
		SessionRedisAddr: strings.TrimSpace(getenv("CERT_HERDER_SESSION_REDIS_ADDR", "")),
		Auth: AuthConfig{
			Mode:             getenv("CERT_HERDER_AUTH_MODE", "disabled"),
			BasicUsersFile:   getenv("CERT_HERDER_BASIC_USERS_FILE", ""),
			LDAPHost:         getenv("CERT_HERDER_LDAP_HOST", ""),
			LDAPPort:         getenvInt("CERT_HERDER_LDAP_PORT", 389),
			LDAPBindDN:       getenv("CERT_HERDER_LDAP_BIND_DN", ""),
			LDAPBindPassword: getenv("CERT_HERDER_LDAP_BIND_PASSWORD", ""),
			LDAPBaseDN:       getenv("CERT_HERDER_LDAP_BASE_DN", ""),
			LDAPUserFilter:   getenv("CERT_HERDER_LDAP_USER_FILTER", "(uid=%s)"),
		},
	}
	if c.DBDriver != "sqlite" && c.DBDriver != "postgres" {
		return Config{}, fmt.Errorf("CERT_HERDER_DB_DRIVER must be sqlite or postgres")
	}
	if c.Auth.Mode != "basic" && c.Auth.Mode != "ldap" && c.Auth.Mode != "disabled" {
		return Config{}, fmt.Errorf("CERT_HERDER_AUTH_MODE must be basic, ldap, or disabled")
	}
	ac, err := loadACMEConfig()
	if err != nil {
		return Config{}, err
	}
	c.ACME = ac
	return c, nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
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
