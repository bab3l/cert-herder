//go:build integration

package integrationtests

import (
	"net"
	"os"
	"testing"
	"time"
)

const envIntegration = "CERT_HERDER_INTEGRATION"

// SkipUnlessEnabled skips unless CERT_HERDER_INTEGRATION=1 (compose stack is expected to be up).
func SkipUnlessEnabled(t *testing.T) {
	t.Helper()
	if os.Getenv(envIntegration) != "1" {
		t.Skipf("set %s=1 and run docker compose -f docker-compose.integration.yml up -d", envIntegration)
	}
}

// RequireTCP waits until addr accepts connections or fails the test.
func RequireTCP(t *testing.T, network, addr string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout(network, addr, 2*time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		last = err
		time.Sleep(400 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s %s: %v", network, addr, last)
}
