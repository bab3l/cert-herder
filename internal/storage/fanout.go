package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

// Fanout writes to every configured sink; errors are joined.
type Fanout struct {
	Sinks []port.CertificateSink
}

var _ port.CertificateSink = (*Fanout)(nil)

func (f *Fanout) Name() string { return "fanout" }

func (f *Fanout) Write(ctx context.Context, requestID uuid.UUID, cert port.StoredCertificate) error {
	var errs []error
	for _, s := range f.Sinks {
		if s == nil {
			continue
		}
		if err := s.Write(ctx, requestID, cert); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Name(), err))
		}
	}
	return errors.Join(errs...)
}
