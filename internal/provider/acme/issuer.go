package acme

import (
	"context"
	"errors"
	"fmt"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// ErrNotConfigured indicates ACME credentials, DNS solver, or account setup is missing.
var ErrNotConfigured = errors.New("acme issuer not fully configured")

// Issuer is a thin placeholder for golang.org/x/crypto/acme orchestration (orders, authorizations, EAB).
// Wire DNS-01 / http-01 solvers and account keys in a follow-up without changing port.Issuer.
type Issuer struct{}

var _ port.Issuer = (*Issuer)(nil)

func NewIssuer() *Issuer { return &Issuer{} }

func (i *Issuer) Issue(_ context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, fmt.Errorf("expected ACME provider kind")
	}
	return nil, fmt.Errorf("%w: order flow not yet implemented", ErrNotConfigured)
}

func (i *Issuer) Renew(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	return i.Issue(ctx, req)
}
