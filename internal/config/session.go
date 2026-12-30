package config

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// loadSessionStore reads where web sessions are kept. Its errors do not repeat the address, which can hold a password.
func (c *Config) loadSessionStore() error {
	const name, caName = "CERT_HERDER_SESSION_REDIS_ADDR", "CERT_HERDER_SESSION_REDIS_CA_FILE"
	addr, err := secretFromEnv(name)
	if err != nil {
		return err
	}
	isTLS := strings.HasPrefix(addr, "rediss://")
	if addr != "" && !validRedis(addr) {
		return fmt.Errorf("%s must be host:port, or a URL such as rediss://:password@host:6379/0 with special characters of the password written as %%XX", name)
	}
	c.SessionRedisAddr = addr
	path := os.Getenv(caName)
	if path == "" {
		return nil
	}
	if !isTLS {
		return fmt.Errorf("%s has an effect only if %s begins with rediss://", caName, name)
	}
	text, err := os.ReadFile(path) // #nosec G304 G703 -- path set by the operator
	if err != nil {
		return fmt.Errorf("%s: %w", caName, err)
	}
	c.SessionRedisCAs = x509.NewCertPool()
	if !c.SessionRedisCAs.AppendCertsFromPEM(text) {
		return fmt.Errorf("%s: no certificate in PEM format in %s", caName, path)
	}
	return nil
}

// validRedis is strict, because an unescaped character in a password makes parts of it look like the host, port or
// path, which appear in errors when connecting.
func validRedis(addr string) bool {
	var port string
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || strings.ContainsAny(addr, "?#") || !hostName.MatchString(u.Hostname()) ||
			!databasePath.MatchString(u.EscapedPath()) {
			return false
		}
		if port = u.Port(); port == "" {
			return !strings.HasSuffix(u.Host, ":")
		}
	} else {
		host, p, err := net.SplitHostPort(addr)
		if err != nil || (host != "" && !hostName.MatchString(host)) {
			return false
		}
		port = p
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

var (
	hostName     = regexp.MustCompile(`^[A-Za-z0-9_.:%-]+$`) // or an IPv6 address
	databasePath = regexp.MustCompile(`^(/[0-9]{0,4})?$`)
)
