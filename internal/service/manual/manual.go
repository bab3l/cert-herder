package manual

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// ErrNotManual means the certificate is issued automatically.
var ErrNotManual = errors.New("not a manual certificate")

// Service handles manual certificate uploads and CSR generation for one tenant.
type Service struct {
	store port.ManualStore
}

func New(store port.ManualStore) *Service {
	return &Service{store: store}
}

var _ port.ManualCertificateManager = (*Service)(nil)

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

func (s *Service) StoreUploaded(ctx context.Context, certificateID uuid.UUID, art domain.ManualCertArtifacts) error {
	return s.store.SaveManualCert(ctx, certificateID, art)
}

func (s *Service) GetArtifacts(ctx context.Context, certificateID uuid.UUID) (*domain.ManualCertArtifacts, error) {
	return s.store.GetManualCert(ctx, certificateID)
}
