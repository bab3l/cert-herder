package renewal

import (
	"context"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

// Trigger implements port.RenewalScheduler by running a full ACME renew for one request.
type Trigger struct {
	Runner port.ACMERenewRunner
}

var _ port.RenewalScheduler = (*Trigger)(nil)

// Schedule runs RenewACME for the given request ID.
func (t *Trigger) Schedule(ctx context.Context, requestID uuid.UUID) error {
	if t == nil || t.Runner == nil {
		return nil
	}
	return t.Runner.RenewACME(ctx, requestID)
}
