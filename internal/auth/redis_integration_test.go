//go:build integration

package auth

import (
	"testing"

	"github.com/gomodule/redigo/redis"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_Redis_SessionBackendPing(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:6379")

	conn, err := redis.Dial("tcp", "127.0.0.1:6379")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Do("PING"); err != nil {
		t.Fatal(err)
	}
}
