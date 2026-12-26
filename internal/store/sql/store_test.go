package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStoreCertificateRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTestDB(t)
	req := &domain.Certificate{
		Name:          "api",
		ProviderKind:  domain.ProviderKindACME,
		ACMEProvider:  domain.ACMELetsEncrypt,
		ChallengeType: domain.ChallengeDNS01,
		Domains:       []string{"a.example.com"},
		Status:        domain.StatusDraft,
	}
	if err := s.CreateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertificate(ctx, req.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %v %#v", err, got)
	}
	if got.Name != req.Name || len(got.Domains) != 1 {
		t.Fatalf("unexpected %+v", got)
	}
	list, err := s.ListCertificates(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
}

func TestStoreCertificateStats(t *testing.T) {
	ctx := context.Background()
	s := openTestDB(t)
	for _, req := range []*domain.Certificate{
		{Name: "a", ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMELetsEncrypt, ChallengeType: domain.ChallengeDNS01, Domains: []string{"x"}, Status: domain.StatusIssued},
		{Name: "b", ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMELetsEncrypt, ChallengeType: domain.ChallengeDNS01, Domains: []string{"y"}, Status: domain.StatusIssued},
		{Name: "c", ProviderKind: domain.ProviderKindManual, Domains: []string{"z"}, Status: domain.StatusDraft},
	} {
		if err := s.CreateCertificate(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := s.CertificateStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Total != 3 {
		t.Fatalf("total %d", snap.Total)
	}
	if len(snap.Breakdowns) != 2 {
		t.Fatalf("breakdowns %d", len(snap.Breakdowns))
	}
}

func TestAuditAppend(t *testing.T) {
	ctx := context.Background()
	s := openTestDB(t)
	ev := domain.AuditEvent{
		Actor:        "u1",
		Action:       domain.AuditCertCreate,
		ResourceType: "certificate",
		ResourceID:   uuid.NewString(),
		Details:      map[string]string{"k": "v"},
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.Append(ctx, domain.DefaultTenant, &ev); err != nil {
		t.Fatal(err)
	}
	recent, err := s.ListRecent(ctx, domain.DefaultTenant, 10)
	if err != nil || len(recent) != 1 {
		t.Fatalf("list audit: %v %d", err, len(recent))
	}
}

func TestOpen_UnsupportedDriver(t *testing.T) {
	_, err := Open("mysql", "dsn")
	if err == nil {
		t.Fatal("expected error")
	}
}
