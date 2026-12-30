package sqlstore

import (
	"context"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/store/sql/sqlcgen"
)

func overviewFromRow(r sqlcgen.CertificateOverviewsRow) (domain.CertificateOverview, error) {
	var p reader
	o := domain.CertificateOverview{
		RenewalCandidate: domain.RenewalCandidate{
			CertificateID: p.id(r.ID), Status: domain.CertificateStatus(r.Status), ProviderKind: domain.ProviderKind(r.ProviderKind), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
			CustomACMEURL: r.CustomAcmeUrl.String, IssuerID: p.nullID(r.IssuerID), SunsetAt: p.nullTime(r.SunsetAt),
			RenewalLeadSeconds: fromNullInt(r.RenewalLeadSeconds), ProfileLeadSeconds: fromNullInt(r.ProfileLeadSeconds),
			RenewalStartedAt: p.nullTime(r.RenewalStartedAt), NextAttemptAt: p.nullTime(r.RenewalNextAttemptAt),
		},
		Name: r.Name, KeyExposed: r.KeyExposed != 0, RenewalEnabled: r.RenewalEnabled != 0,
		Failures: int(r.RenewalFailures),
	}
	if o.Status == domain.StatusRenewing && o.RenewalStartedAt != nil && o.Failures > 0 {
		o.Failures-- // the attempt in progress has not failed yet
	}
	p.json(r.DomainsJson, &o.Domains)
	if r.VersionID.Valid {
		o.VersionID, o.NotBefore, o.NotAfter = p.id(r.VersionID.String), p.time(r.NotBefore.String), p.time(r.NotAfter.String)
		o.RenewAfter, o.VersionProvider = fromNullMillis(r.RenewAfter), domain.ACMEProviderName(r.VersionProvider.String)
		o.VersionKind, o.VersionKeyless = domain.ProviderKind(r.VersionKind.String), r.Keyless == 1
		o.VersionCreatedAt = p.time(r.VersionCreatedAt.String)
	}
	return o, p.named("certificate", r.ID)
}

func (t *tenantStore) CertificateOverviews(ctx context.Context, id *uuid.UUID) ([]domain.CertificateOverview, error) {
	only := optionalID(id)
	rows, err := t.q.CertificateOverviews(ctx, sqlcgen.CertificateOverviewsParams{TenantID: t.tenant, CertificateID: only})
	list, err := convert(rows, err, keepDamaged(overviewFromRow))
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*domain.CertificateOverview, len(list))
	for i := range list {
		list[i].TenantID = t.id
		byID[list[i].CertificateID.String()] = &list[i]
	}
	jobs, err := t.q.OverviewJobs(ctx, sqlcgen.OverviewJobsParams{TenantID: t.tenant, CertificateID: only})
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		o := byID[j.SubjectID]
		if o == nil {
			continue // deleted meanwhile
		}
		if state := domain.JobState(j.State); state != domain.JobFailed && state != domain.JobSucceeded {
			o.JobState = state
		}
		if j.LastError != "" {
			o.JobError = j.LastError
		}
	}
	deliveries, err := t.q.OverviewDeliveries(ctx, sqlcgen.OverviewDeliveriesParams{TenantID: t.tenant, CertificateID: only})
	if err != nil {
		return nil, err
	}
	collections, err := t.Collections(ctx, id)
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Collection = collections[list[i].CertificateID]
	}
	var p reader
	for _, d := range deliveries {
		if o := byID[d.CertificateID]; o != nil {
			o.Undelivered = append(o.Undelivered, domain.Undelivered{DestinationID: p.id(d.DestinationID), State: domain.DeliveryState(d.State), LastError: d.LastError})
		}
	}
	return list, p.err
}
