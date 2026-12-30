package sqlstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/bab3l/cert-herder/internal/apikey"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/store/sql/sqlcgen"
)

func adminCredential(name string, expiresIn time.Duration) *domain.Credential {
	return &domain.Credential{Name: name, Role: domain.RoleAdmin, ExpiresAt: time.Now().Add(expiresIn)}
}

func TestStore_APIKeys_createValidateRevoke(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)

	meta := adminCredential("ci", 2*time.Hour)
	plain, err := s.CreateCredential(ctx, meta)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "ch_") || meta.Name != "ci" {
		t.Fatalf("unexpected create result %q %+v", plain, meta)
	}

	p, err := s.ValidateCredential(ctx, plain)
	if err != nil || p.Actor != "apikey:ci" || p.Role != domain.RoleAdmin || p.TenantID != domain.DefaultTenant {
		t.Fatalf("validate: %v %+v", err, p)
	}

	if err := s.RevokeCredential(ctx, meta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateCredential(ctx, plain); err == nil {
		t.Fatal("expected invalid after revoke")
	}

	if err := s.RevokeCredential(ctx, uuid.New()); err == nil {
		t.Fatal("expected error revoking unknown id")
	}
}

func TestStore_APIKeys_expired(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)

	if _, e := s.CreateCredential(ctx, adminCredential("old", -time.Hour)); e == nil {
		t.Fatal("expected error for past expiry")
	}
	meta := adminCredential("soon", time.Minute)
	plain, err := s.CreateCredential(ctx, meta)
	if err != nil {
		t.Fatal(err)
	}
	const q = `UPDATE credentials SET expires_at = ? WHERE id = ?`
	if _, err := s.db.ExecContext(ctx, q, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), meta.ID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateCredential(ctx, plain); err == nil {
		t.Fatal("expected invalid when expired")
	}
}

func TestStore_APIKeys_rehash(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(t.Context(), db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(db, dialectSQLite)
	checkRehash(t, s)

	// A database that refuses the change does not make the key fail.
	key, id := oldKey(t, s, "stuck", 43)
	if _, err := db.Exec("CREATE TRIGGER stuck BEFORE UPDATE ON credentials BEGIN SELECT RAISE(ABORT, 'no'); END"); err != nil {
		t.Fatal(err)
	}
	if p, err := s.ValidateCredential(t.Context(), key); err != nil || p.CredentialID != id {
		t.Errorf("refused: %v", err)
	}
	if h := storedHash(t, s, id); !strings.HasPrefix(h, "$2a$") {
		t.Errorf("hash %.7s", h)
	}
}

// oldKey creates a key as versions up to 0.3 stored it.
func oldKey(t *testing.T, s testStore, name string, length int) (key string, id uuid.UUID) {
	t.Helper()
	key, _, secret, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key = key[:len(key)-len(secret)+length]
	c := adminCredential(name, time.Hour)
	if err := s.CreateCredentialWithKey(t.Context(), c, key); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret[:length]), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(s.db.Rebind("UPDATE credentials SET secret_hash = ? WHERE id = ?"), string(hash), c.ID.String()); err != nil {
		t.Fatal(err)
	}
	return key, c.ID
}

func storedHash(t *testing.T, s testStore, id uuid.UUID) (hash string) {
	t.Helper()
	if err := s.db.Get(&hash, s.db.Rebind("SELECT secret_hash FROM credentials WHERE id = ?"), id.String()); err != nil {
		t.Fatal(err)
	}
	return hash
}

// checkRehash covers how keys of earlier versions, with bcrypt, change to SHA-256.
func checkRehash(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	key, id := oldKey(t, s, "used", 43)
	old := storedHash(t, s, id)
	if _, err := s.ValidateCredential(ctx, key+"x"); !errors.Is(err, port.ErrInvalidCredential) || storedHash(t, s, id) != old {
		t.Errorf("a wrong secret: %v, or it changed the hash", err)
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if p, err := s.ValidateCredential(ctx, key); err != nil || p.CredentialID != id {
				t.Errorf("one of the first uses at the same time: %v", err)
			}
		})
	}
	wg.Wait()
	converted := storedHash(t, s, id)
	if !strings.HasPrefix(converted, "sha256:") {
		t.Errorf("hash %.7s", converted)
	}
	if _, err := s.ValidateCredential(ctx, key); err != nil || storedHash(t, s, id) != converted {
		t.Errorf("later use: %v, or the hash changed again", err)
	}
	if _, err := s.ValidateCredential(ctx, key+"x"); !errors.Is(err, port.ErrInvalidCredential) {
		t.Errorf("a wrong secret after the change: %v", err)
	}
	if err := s.RevokeCredential(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateCredential(ctx, key); !errors.Is(err, port.ErrInvalidCredential) {
		t.Errorf("revoked after the change: %v", err)
	}

	revoked, revokedID := oldKey(t, s, "revoked", 43)
	expired, expiredID := oldKey(t, s, "expired", 43)
	if err := s.RevokeCredential(ctx, revokedID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(s.db.Rebind("UPDATE credentials SET expires_at = ? WHERE id = ?"), formatTime(time.Now().Add(-time.Minute)), expiredID.String()); err != nil {
		t.Fatal(err)
	}
	for key, id := range map[string]uuid.UUID{revoked: revokedID, expired: expiredID} {
		if _, err := s.ValidateCredential(ctx, key); !errors.Is(err, port.ErrInvalidCredential) || !strings.HasPrefix(storedHash(t, s, id), "$2a$") {
			t.Errorf("a revoked or expired key: %v, or its hash changed", err)
		}
	}

	// Short secrets, which only the bootstrap setting can have, may be guessable.
	short, shortID := oldKey(t, s, "short", 42)
	if _, err := s.ValidateCredential(ctx, short); err != nil || !strings.HasPrefix(storedHash(t, s, shortID), "$2a$") {
		t.Errorf("a short secret: %v, or its hash changed", err)
	}

	// bcrypt takes 72 characters followed by anything for the same.
	long, longID := oldKey(t, s, "long", 43)
	secret72 := strings.Repeat("k", 72)
	hash72, err := bcrypt.GenerateFromPassword([]byte(secret72), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(s.db.Rebind("UPDATE credentials SET secret_hash = ? WHERE id = ?"), string(hash72), longID.String()); err != nil {
		t.Fatal(err)
	}
	long = apikey.Prefix(long) + secret72
	if _, err := s.ValidateCredential(ctx, long+"zz"); !errors.Is(err, port.ErrInvalidCredential) {
		t.Errorf("a longer secret: %v", err)
	}
	if _, err := s.ValidateCredential(ctx, long); err != nil || !strings.HasPrefix(storedHash(t, s, longID), "sha256:") {
		t.Errorf("the right one of 72 characters: %v, or its hash stayed", err)
	}

	// Between reading a key and replacing its hash, it can be revoked, or changed by another request.
	_, raceID := oldKey(t, s, "race", 43)
	before := storedHash(t, s, raceID)
	replace := func(tenant string, old string) {
		if err := s.q.ReplaceSecretHash(ctx, sqlcgen.ReplaceSecretHashParams{NewHash: "sha256:x", TenantID: tenant, ID: raceID.String(), OldHash: old}); err != nil {
			t.Fatal(err)
		}
	}
	replace(s.tenant, "another")
	replace("other", before)
	if storedHash(t, s, raceID) != before {
		t.Error("replaced a hash that is not the one that was read")
	}
	if err := s.RevokeCredential(ctx, raceID); err != nil {
		t.Fatal(err)
	}
	if replace(s.tenant, before); storedHash(t, s, raceID) != before {
		t.Error("replaced the hash of a revoked key")
	}

	// The bootstrap setting neither changes a key that exists nor brings back a revoked one.
	boot, bootID := oldKey(t, s, "boot", 43)
	setting := fmt.Sprintf(`[{"name":"boot","key":%q,"expires_at":"2099-01-01T00:00:00Z"},{"name":"revoked","key":%q,"expires_at":"2099-01-01T00:00:00Z"},
		{"name":"new","key":"ch_abc123.deadbeef","expires_at":"2099-01-01T00:00:00Z"}]`, boot, revoked)
	for range 2 {
		if err := BootstrapAPIKeys(ctx, s.Store, setting); err != nil {
			t.Fatal(err)
		}
		if p, err := s.ValidateCredential(ctx, boot); err != nil || p.CredentialID != bootID || !strings.HasPrefix(storedHash(t, s, bootID), "sha256:") {
			t.Errorf("bootstrapped key: %v", err)
		}
		if _, err := s.ValidateCredential(ctx, revoked); !errors.Is(err, port.ErrInvalidCredential) {
			t.Errorf("a revoked key is back: %v", err)
		}
		if _, err := s.ValidateCredential(ctx, "ch_abc123.deadbeef"); err != nil {
			t.Errorf("a short bootstrapped key: %v", err)
		}
	}
}

func TestBootstrapAPIKeys(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)

	full, _, _, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	row := struct {
		Name      string `json:"name"`
		Key       string `json:"key"`
		ExpiresAt string `json:"expires_at"`
	}{Name: "boot", Key: full, ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	b, _ := json.Marshal([]any{row})
	if err := BootstrapAPIKeys(ctx, s.Store, string(b)); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "boot" || list[0].Role != domain.RoleAdmin {
		t.Fatalf("unexpected list: %+v", list)
	}
	if err := BootstrapAPIKeys(ctx, s.Store, string(b)); err != nil {
		t.Fatal(err)
	}
	list2, err := s.ListCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list2) != 1 {
		t.Fatalf("want still 1 key after idempotent bootstrap, got %d", len(list2))
	}

	if err := errors.Join(s.RevokeCredential(ctx, list[0].ID), s.DeleteCredential(ctx, list[0].ID), BootstrapAPIKeys(ctx, s.Store, string(b))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateCredential(ctx, full); !errors.Is(err, port.ErrInvalidCredential) {
		t.Fatalf("a deleted key works again after a restart: %v", err)
	}
	late := strings.Replace(string(b), row.ExpiresAt, "9999-12-31T23:59:59-01:00", 1)
	if err := BootstrapAPIKeys(ctx, s.Store, late); err == nil {
		t.Fatal("accepted an expiry that cannot be read back")
	}
}
