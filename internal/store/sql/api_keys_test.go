package sqlstore

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/apikey"
)

func TestStore_APIKeys_createValidateRevoke(t *testing.T) {
	ctx := t.Context()
	db, err := Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	s := New(db, dialectSQLite)

	plain, meta, err := s.CreateAPIKey(ctx, "ci", time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "ch_") || meta.Name != "ci" {
		t.Fatalf("unexpected create result %q %+v", plain, meta)
	}

	p, err := s.ValidateAPIKey(ctx, plain)
	if err != nil || p.Name != "ci" || p.ID != meta.ID {
		t.Fatalf("validate: %v %+v", err, p)
	}

	if err := s.RevokeAPIKey(ctx, meta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateAPIKey(ctx, plain); err == nil {
		t.Fatal("expected invalid after revoke")
	}

	if err := s.RevokeAPIKey(ctx, uuid.New()); err == nil {
		t.Fatal("expected error revoking unknown id")
	}
}

func TestStore_APIKeys_expired(t *testing.T) {
	ctx := t.Context()
	db, err := Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	s := New(db, dialectSQLite)

	if _, _, e := s.CreateAPIKey(ctx, "old", time.Now().Add(-time.Hour)); e == nil {
		t.Fatal("expected error for past expiry")
	}
	plain, meta, err := s.CreateAPIKey(ctx, "soon", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	const q = `UPDATE api_keys SET expires_at = ? WHERE id = ?`
	if _, err := s.db.ExecContext(ctx, q, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), meta.ID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateAPIKey(ctx, plain); err == nil {
		t.Fatal("expected invalid when expired")
	}
}

func TestBootstrapAPIKeys(t *testing.T) {
	ctx := t.Context()
	db, err := Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	s := New(db, dialectSQLite)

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
	if err := BootstrapAPIKeys(ctx, s, string(b)); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "boot" {
		t.Fatalf("unexpected list: %+v", list)
	}
	if err := BootstrapAPIKeys(ctx, s, string(b)); err != nil {
		t.Fatal(err)
	}
	list2, err := s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list2) != 1 {
		t.Fatalf("want still 1 key after idempotent bootstrap, got %d", len(list2))
	}
}
