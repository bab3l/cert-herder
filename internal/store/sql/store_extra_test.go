package sqlstore

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func openTestDB(t *testing.T) *Store {
	t.Helper()
	ctx := t.Context()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := Open(dialectSQLite, "file:"+name+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	return New(db, dialectSQLite)
}

func TestStore_GetCertRequest_NotFound(t *testing.T) {
	s := openTestDB(t)
	got, err := s.GetCertRequest(t.Context(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
}

func TestStore_UpdateCertRequest(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)
	req := &domain.CertRequest{
		Name:         "x",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"x.com"},
		Status:       domain.StatusDraft,
	}
	if err := s.CreateCertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	req.Name = "renamed"
	req.Status = domain.StatusPending
	if err := s.UpdateCertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertRequest(ctx, req.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "renamed" || got.Status != domain.StatusPending {
		t.Fatalf("%+v", got)
	}
}

func TestStore_UpdateCertRequest_NotFound(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)
	req := &domain.CertRequest{
		ID:           uuid.New(),
		Name:         "ghost",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"nope"},
		Status:       domain.StatusDraft,
	}
	if err := s.UpdateCertRequest(ctx, req); err == nil {
		t.Fatal("expected error")
	}
}

func TestStore_CSRAndManualCert(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)
	id := uuid.New()
	csr := []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----")
	key := []byte("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
	if err := s.SaveCSR(ctx, id, csr, key); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCSR(ctx, id)
	if err != nil || string(got) != string(csr) {
		t.Fatalf("csr: %v %q", err, got)
	}
	csr2, key2, err := s.GetCSRKey(ctx, id)
	if err != nil || string(csr2) != string(csr) || string(key2) != string(key) {
		t.Fatalf("csrkey: %v", err)
	}
	art := domain.ManualCertArtifacts{
		CertificatePEM: []byte("-----BEGIN CERTIFICATE-----\nZ\n-----END CERTIFICATE-----"),
		ChainPEM:       []byte(""),
		PrivateKeyPEM:  key,
	}
	if err := s.SaveManualCert(ctx, id, art); err != nil {
		t.Fatal(err)
	}
	back, err := s.GetManualCert(ctx, id)
	if err != nil || back == nil || string(back.CertificatePEM) != string(art.CertificatePEM) {
		t.Fatalf("manual cert: %v %+v", err, back)
	}
}

func TestStore_ListRecent_Limit(t *testing.T) {
	ctx := t.Context()
	s := openTestDB(t)
	for i := 0; i < 5; i++ {
		ev := domain.AuditEvent{
			Actor:        "a",
			Action:       domain.AuditCertCreate,
			ResourceType: "t",
			ResourceID:   uuid.NewString(),
			CreatedAt:    time.Now().UTC().Add(time.Duration(i) * time.Millisecond),
		}
		if err := s.Append(ctx, &ev); err != nil {
			t.Fatal(err)
		}
	}
	recent, err := s.ListRecent(ctx, 3)
	if err != nil || len(recent) != 3 {
		t.Fatalf("want 3 got %v %d", err, len(recent))
	}
}

func Test_parseTime(t *testing.T) {
	if _, err := parseTime(""); err == nil {
		t.Fatal("empty")
	}
	ts := "2020-01-02T15:04:05Z"
	got, err := parseTime(ts)
	if err != nil {
		t.Fatal(err)
	}
	if got.Year() != 2020 {
		t.Fatal(got)
	}
}
