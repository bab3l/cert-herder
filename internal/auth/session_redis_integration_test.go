//go:build integration

package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gomodule/redigo/redis"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

// TestIntegration_SessionRedis_RoundTrip checks scs + redisstore against the compose Redis service.
func TestIntegration_SessionRedis_RoundTrip(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:6379")

	cfg := config.Config{
		PublicURL:        "http://127.0.0.1:8080",
		SessionRedisAddr: "127.0.0.1:6379",
		Auth:             config.AuthConfig{Mode: "basic", BasicUsersFile: "/nonexistent"},
	}
	sm := NewSessionManager(cfg)
	if sm == nil {
		t.Fatal("expected session manager when auth is enabled and Redis is configured")
	}

	writeH := sm.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), SessionUserKey, "redis-roundtrip-user")
	}))
	rec1 := httptest.NewRecorder()
	writeH.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("write handler status %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rec1.Result().Cookies() {
		req2.AddCookie(c)
	}

	var got string
	readH := sm.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = sm.GetString(r.Context(), SessionUserKey)
	}))
	rec2 := httptest.NewRecorder()
	readH.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("read handler status %d", rec2.Code)
	}
	if got != "redis-roundtrip-user" {
		t.Fatalf("session round-trip: got %q", got)
	}

	checkStaysEnded(t, sm)

	key := func(cookie *http.Cookie) string { // as the session manager hashes it
		sum := sha256.Sum256([]byte(cookie.Value))
		return redisPrefix + base64.RawURLEncoding.EncodeToString(sum[:])
	}(rec1.Result().Cookies()[0])
	conn, err := redis.Dial("tcp", cfg.SessionRedisAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if left, err := redis.Int(conn.Do("TTL", key)); err != nil || left < 3500 || left > 3600 {
		t.Errorf("the session ends in %d seconds, want an hour: %v", left, err)
	}
}
