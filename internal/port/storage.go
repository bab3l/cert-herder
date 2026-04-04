package port

import (
	"context"

	"github.com/google/uuid"
)

// StoredCertificate is PEM material optionally packaged for downstream systems.
type StoredCertificate struct {
	CertificatePEM []byte
	ChainPEM       []byte
	PrivateKeyPEM  []byte
	PFXBase64      string
}

// CertificateSink writes issued or uploaded material to an external system.
type CertificateSink interface {
	Name() string
	Write(ctx context.Context, requestID uuid.UUID, cert StoredCertificate) error
}
