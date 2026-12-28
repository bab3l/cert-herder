package sqlstore

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func (t *tenantStore) RecordKeyRead(ctx context.Context, certificateID, versionID uuid.UUID, at time.Time) error {
	return updated(t.q.SetVersionKeyRead(ctx, sqlcgen.SetVersionKeyReadParams{
		KeyReadAt: nullMillis(&at), TenantID: t.tenant, CertificateID: certificateID.String(), ID: versionID.String(),
	}))
}

func (t *tenantStore) Collections(ctx context.Context, id *uuid.UUID) (map[uuid.UUID]domain.Collection, error) {
	rows, err := t.q.CertificateCollections(ctx, sqlcgen.CertificateCollectionsParams{TenantID: t.tenant, CertificateID: optionalID(id)})
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]domain.Collection, len(rows))
	for _, r := range rows {
		var p reader
		certificate := p.id(r.CertificateID)
		c := domain.Collection{CollectedAt: fromNullMillis(r.KeyReadAt)}
		if at := fromNullMillis(r.DeliveredAt); at != nil && (c.CollectedAt == nil || at.After(*c.CollectedAt)) {
			c.CollectedAt = at
		}
		if r.UncollectedSince != "" {
			since, expires := p.time(r.UncollectedSince), p.time(r.CollectedNotAfter)
			c.UncollectedSince, c.CollectedExpiresAt = &since, &expires
		}
		if r.RevocationPendingUntil != "" {
			until := p.time(r.RevocationPendingUntil)
			c.RevocationPendingUntil = &until
		}
		if p.err != nil {
			return nil, p.named("certificate", r.CertificateID)
		}
		out[certificate] = c
	}
	return out, nil
}

func (s *Store) CountUncollected(ctx context.Context) (domain.UncollectedCount, error) {
	r, err := s.q.CountUncollected(ctx)
	if err != nil || r.FirstNotAfter == "" {
		return domain.UncollectedCount{Total: r.Total}, err
	}
	var p reader
	return domain.UncollectedCount{Total: r.Total, FirstExpiry: p.time(r.FirstNotAfter)}, p.err
}
