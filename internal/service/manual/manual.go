package manual

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// SQLStore is implemented by the SQL persistence layer for manual artifacts.
type SQLStore interface {
	port.ManualCSRStore
	SaveManualCert(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error
	GetManualCert(ctx context.Context, requestID uuid.UUID) (*domain.ManualCertArtifacts, error)
}

// Service handles manual certificate uploads and CSR generation.
type Service struct {
	store SQLStore
}

func NewSQLBacked(store SQLStore) *Service {
	return &Service{store: store}
}

var _ port.ManualCertificateManager = (*Service)(nil)

func (s *Service) GenerateCSR(ctx context.Context, req *domain.CertRequest, keyType string) (*domain.CSRBundle, error) {
	if req.ProviderKind != domain.ProviderKindManual {
		return nil, fmt.Errorf("not a manual request")
	}
	csrPEM, keyPEM, err := crypto.GenerateCSR(req, keyType)
	if err != nil {
		return nil, err
	}
	if err := s.store.SaveCSR(ctx, req.ID, csrPEM, keyPEM); err != nil {
		return nil, err
	}
	return &domain.CSRBundle{PEM: csrPEM}, nil
}

func (s *Service) StoreUploaded(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error {
	return s.store.SaveManualCert(ctx, requestID, art)
}

func (s *Service) GetArtifacts(ctx context.Context, requestID uuid.UUID) (*domain.ManualCertArtifacts, error) {
	return s.store.GetManualCert(ctx, requestID)
}
