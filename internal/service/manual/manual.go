// Package manual makes CSRs for certificates that people request from a CA themselves. Package importer
// stores what the CA returns.
package manual

import (
	"context"
	"errors"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// ErrNotManual means the certificate is issued automatically.
var ErrNotManual = errors.New("not a manual certificate")

// Service generates CSRs for one tenant.
type Service struct {
	store port.CSRStore
}

func New(store port.CSRStore) *Service {
	return &Service{store: store}
}

func (s *Service) GenerateCSR(ctx context.Context, cert *domain.Certificate, keyType string) (*domain.CSRBundle, error) {
	if cert.ProviderKind != domain.ProviderKindManual {
		return nil, ErrNotManual
	}
	csrPEM, keyPEM, err := crypto.GenerateCSR(cert, keyType)
	if err != nil {
		return nil, err
	}
	if err := s.store.SaveCSR(ctx, cert.ID, csrPEM, keyPEM); err != nil {
		return nil, err
	}
	return &domain.CSRBundle{PEM: csrPEM}, nil
}
