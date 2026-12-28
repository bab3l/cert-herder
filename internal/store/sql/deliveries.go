package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

var _ port.DueDeliveries = (*Store)(nil)

func (t *tenantStore) SaveDelivery(ctx context.Context, d *domain.Delivery) error {
	now := time.Now().UnixMilli()
	version, destination := d.VersionID.String(), d.DestinationID.String()
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		certificate, err := q.GetVersionCertificate(ctx, sqlcgen.GetVersionCertificateParams{TenantID: t.tenant, ID: version})
		if errors.Is(err, sql.ErrNoRows) {
			return port.ErrBadReference
		}
		if err != nil {
			return err
		}
		// Two versions saved at the same moment would not see each other.
		if _, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: certificate}); err != nil {
			return err
		}
		if err := q.UpsertDelivery(ctx, sqlcgen.UpsertDeliveryParams{
			TenantID: t.tenant, ID: uuid.NewString(), VersionID: version, DestinationID: destination,
			State: string(d.State), Revision: d.Revision, LastError: d.LastError, DeliveredAt: nullMillis(d.DeliveredAt),
			Path: d.Path, DestinationRevision: d.DestinationRevision, CheckedAt: nullMillis(d.CheckedAt),
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return writeError(err)
		}
		if d.DeliveredAt != nil {
			if err := q.SetVersionDelivered(ctx, sqlcgen.SetVersionDeliveredParams{DeliveredAt: nullMillis(d.DeliveredAt), TenantID: t.tenant, ID: version}); err != nil {
				return err
			}
		}
		if err := q.SupersedeDeliveries(ctx, sqlcgen.SupersedeDeliveriesParams{
			UpdatedAt: now, TenantID: t.tenant, DestinationID: destination, CertificateID: certificate,
		}); err != nil {
			return err
		}
		row, err := q.GetDelivery(ctx, sqlcgen.GetDeliveryParams{TenantID: t.tenant, VersionID: version, DestinationID: destination})
		if err != nil {
			return err
		}
		*d, err = deliveryFromRow(row)
		return err
	})
}

func (t *tenantStore) ListDeliveryTargets(ctx context.Context, certificateID uuid.UUID) ([]domain.DeliveryTarget, error) {
	rows, err := t.q.ListDeliveryTargets(ctx, sqlcgen.ListDeliveryTargetsParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	return convert(rows, err, func(r sqlcgen.ListDeliveryTargetsRow) (domain.DeliveryTarget, error) {
		var p reader
		d := domain.DeliveryTarget{
			DestinationID: p.id(r.DestinationID), Path: r.Path, DestinationRevision: r.DestinationRevision, JobError: r.JobError, LoginError: r.LoginError,
		}
		if r.JobRunAt > 0 {
			at := fromMillis(r.JobRunAt)
			d.NextAttemptAt = &at
		}
		if r.LoginRunAt > 0 {
			at := fromMillis(r.LoginRunAt)
			d.LoginRetryAt = &at
		}
		return d, p.err
	})
}

func (t *tenantStore) DeliverySummaries(ctx context.Context, certificateID *uuid.UUID) ([]domain.DeliverySummary, error) {
	rows, err := t.q.DeliverySummaries(ctx, sqlcgen.DeliverySummariesParams{TenantID: t.tenant, CertificateID: optionalID(certificateID)})
	return convert(rows, err, func(r sqlcgen.DeliverySummariesRow) (domain.DeliverySummary, error) {
		var p reader
		return domain.DeliverySummary{CertificateID: p.id(r.CertificateID), State: domain.DeliveryState(r.State)}, p.err
	})
}

func (t *tenantStore) DestinationPath(ctx context.Context, destinationID uuid.UUID) (string, error) {
	path, err := t.q.GetDestinationPath(ctx, sqlcgen.GetDestinationPathParams{TenantID: t.tenant, DestinationID: destinationID.String()})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return path, err
}

func (s *Store) CountDeliveries(ctx context.Context) ([]domain.DeliveryCount, error) {
	rows, err := s.q.CountDeliveries(ctx)
	return convert(rows, err, func(r sqlcgen.CountDeliveriesRow) (domain.DeliveryCount, error) {
		return domain.DeliveryCount{State: domain.DeliveryState(r.State), Retrying: r.Retrying != 0, Total: r.Total}, nil
	})
}

func (s *Store) ListDueDeliveries(ctx context.Context, checkedBefore, failedBefore, repairBefore time.Time, limit int) ([]domain.DueDelivery, error) {
	rows, err := s.q.ListDueDeliveries(ctx, sqlcgen.ListDueDeliveriesParams{
		CheckedBefore: nullMillis(&checkedBefore), FailedBefore: failedBefore.UnixMilli(), RepairBefore: nullMillis(&repairBefore), RowLimit: int64(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.DueDelivery, 0, len(rows))
	for _, r := range rows {
		var p reader
		d := domain.DueDelivery{
			TenantID: domain.TenantID(r.TenantID), CertificateID: p.id(r.CertificateID), DestinationID: p.id(r.DestinationID), Check: r.OnlyCheck != 0,
		}
		if p.err != nil {
			slog.Error("certificate left out of delivery", "tenant_id", r.TenantID, "certificate_id", r.CertificateID, "destination_id", r.DestinationID, "error", p.err)
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *Store) DeleteDeliveryChecks(ctx context.Context, before time.Time) error {
	return s.q.DeleteDeliveryChecks(ctx, before.UnixMilli())
}

// loginRetention is how long refused logins can be shown.
const loginRetention = 24 * time.Hour

// loginClocks is how far the clocks of replicas may differ without a refusal being forgotten too early.
const loginClocks = 10 * time.Second

func loginAttemptFromRow(r sqlcgen.Job) (domain.LoginAttempt, error) {
	var p reader
	return domain.LoginAttempt{
		ID: p.id(r.ID), Role: p.id(r.SubjectID), DestinationID: p.id(r.TargetID), Credential: r.Baseline, At: fromMillis(r.FinishedAt),
		Refusal: r.LastError, Forgiven: r.State == string(domain.JobSucceeded),
	}, p.err
}

func (t *tenantStore) ReserveLogin(ctx context.Context, a *domain.LoginAttempt, allow func([]domain.LoginAttempt) error) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if _, err := q.LockTenant(ctx, t.tenant); err != nil {
			return err
		}
		if err := q.DeleteOldLoginAttempts(ctx, sqlcgen.DeleteOldLoginAttemptsParams{
			TenantID: t.tenant, FinishedBefore: a.At.Add(-loginRetention).UnixMilli(),
		}); err != nil {
			return err
		}
		rows, err := q.ListLoginAttempts(ctx, t.tenant)
		earlier, err := convert(rows, err, loginAttemptFromRow)
		if err != nil {
			return err
		}
		earlier = slices.DeleteFunc(earlier, func(e domain.LoginAttempt) bool { return e.Role != a.Role })
		if err := allow(earlier); err != nil {
			return err
		}
		return q.InsertLoginAttempt(ctx, sqlcgen.InsertLoginAttemptParams{
			ID: newID(&a.ID), TenantID: t.tenant, RoleID: a.Role.String(), DestinationID: a.DestinationID.String(),
			At: a.At.UnixMilli(), RequestedBy: domain.ActorDelivery, Credential: a.Credential,
		})
	})
}

func (t *tenantStore) ListLoginAttempts(ctx context.Context) ([]domain.LoginAttempt, error) {
	rows, err := t.q.ListLoginAttempts(ctx, t.tenant)
	return convert(rows, err, loginAttemptFromRow)
}

func (t *tenantStore) ListLoginJobs(ctx context.Context) ([]domain.Job, error) {
	rows, err := t.q.ListLoginJobs(ctx, t.tenant)
	return convert(rows, err, jobFromRow)
}

func (t *tenantStore) LoginRefused(ctx context.Context, id uuid.UUID, reason string, at time.Time) error {
	return t.q.SetLoginRefusal(ctx, sqlcgen.SetLoginRefusalParams{
		LastError: reason, UpdatedAt: at.UnixMilli(), TenantID: t.tenant, ID: id.String(),
	})
}

func (t *tenantStore) LoginEnded(ctx context.Context, a *domain.LoginAttempt, accepted bool) error {
	role := a.Role.String()
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := q.DeleteLoginAttempt(ctx, sqlcgen.DeleteLoginAttemptParams{TenantID: t.tenant, ID: a.ID.String()}); err != nil || !accepted {
			return err
		}
		rows, err := q.ListLoginAttempts(ctx, t.tenant)
		if err != nil {
			return err
		}
		uses := strings.Split(a.Credential, ",")
		// The server forgot what it had refused before this login. When exactly it accepted that is not known.
		refused, unanswered := a.At.Add(-loginClocks).UnixMilli(), a.At.Add(-domain.LoginTimeLimit).UnixMilli()
		for _, u := range uses { // all of them have the login that works
			id, revision, _ := strings.Cut(u, ":")
			if err := q.WakeLoginJob(ctx, sqlcgen.WakeLoginJobParams{RunAt: a.At.UnixMilli(), TenantID: t.tenant, DestinationID: id, Revision: revision}); err != nil {
				return err
			}
		}
		for _, r := range rows {
			same := slices.ContainsFunc(strings.Split(r.Baseline, ","), func(u string) bool { return slices.Contains(uses, u) })
			if r.SubjectID != role || (r.LastError == "" && r.FinishedAt > unanswered) || !same {
				continue
			}
			if r.LastError != "" && r.UpdatedAt > refused {
				if err := q.DetachLoginAttempt(ctx, sqlcgen.DetachLoginAttemptParams{TenantID: t.tenant, ID: r.ID}); err != nil {
					return err
				}
				continue
			}
			if err := q.DeleteLoginAttempt(ctx, sqlcgen.DeleteLoginAttemptParams{TenantID: t.tenant, ID: r.ID}); err != nil {
				return err
			}
		}
		return q.ForgiveLogins(ctx, sqlcgen.ForgiveLoginsParams{TenantID: t.tenant, RoleID: role, RefusedBefore: refused, UnansweredBefore: unanswered})
	})
}
