package acme

import (
	"context"
	"errors"
	"testing"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestIssuer_Issue_WrongKind(t *testing.T) {
	i := NewIssuer()
	_, err := i.Issue(context.Background(), &domain.CertRequest{ProviderKind: domain.ProviderKindManual})
	if err == nil || errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected non-ErrNotConfigured error, got %v", err)
	}
}

func TestIssuer_Issue_NotConfigured(t *testing.T) {
	i := NewIssuer()
	_, err := i.Issue(context.Background(), &domain.CertRequest{
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"x.com"},
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured wrap, got %v", err)
	}
}

func TestIssuer_Renew(t *testing.T) {
	i := NewIssuer()
	_, err := i.Renew(context.Background(), &domain.CertRequest{
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"x.com"},
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("got %v", err)
	}
}
