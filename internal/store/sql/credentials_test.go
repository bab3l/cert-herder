package sqlstore

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/apikey"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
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
