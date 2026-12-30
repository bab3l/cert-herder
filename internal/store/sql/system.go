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

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/store/sql/sqlcgen"
)

func (s *Store) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	rows, err := s.q.ListTenants(ctx)
	return convert(rows, err, tenantFromRow)
}

func (s *Store) GetTenant(ctx context.Context, id domain.TenantID) (*domain.Tenant, error) {
	row, err := s.q.GetTenant(ctx, string(id))
	return one(row, err, tenantFromRow)
}

func tenantFromRow(r sqlcgen.Tenant) (domain.Tenant, error) {
	t := domain.Tenant{ID: domain.TenantID(r.ID), Name: r.Name}
	if r.CreatedAt > 0 {
		t.CreatedAt = fromMillis(r.CreatedAt)
	}
	return t, nil
}

// CreateTenant implements [port.TenantRepository]. The tenant's data key is created when first needed.
func (s *Store) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	if t.ID == "" {
		t.ID = domain.TenantID(uuid.NewString())
	}
	t.CreatedAt = fromMillis(time.Now().UnixMilli())
	return writeError(s.q.InsertTenant(ctx, sqlcgen.InsertTenantParams{ID: string(t.ID), Name: t.Name, CreatedAt: t.CreatedAt.UnixMilli()}))
}

func (s *Store) Append(ctx context.Context, tenant domain.TenantID, ev *domain.AuditEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	var details sql.NullString
	if len(ev.Details) > 0 {
		d, err := toJSON(ev.Details)
		if err != nil {
			return err
		}
		details = nullString(d)
	}
	return writeError(s.q.InsertAuditEvent(ctx, sqlcgen.InsertAuditEventParams{
		TenantID: string(tenant), ID: newID(&ev.ID), Actor: ev.Actor, Action: string(ev.Action),
		ResourceType: ev.ResourceType, ResourceID: ev.ResourceID, DetailsJson: details, CreatedAt: formatTime(ev.CreatedAt),
	}))
}

// ListRecent implements [port.AuditRepository]. Strangers can cause refusals, so these make up at most a quarter and
// cannot push out the rest.
func (s *Store) ListRecent(ctx context.Context, tenant domain.TenantID, limit int) ([]domain.AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.q.ListRecentAuditEvents(ctx, sqlcgen.ListRecentAuditEventsParams{TenantID: string(tenant), RowLimit: int64(limit)})
	if err != nil {
		return nil, err
	}
	refusals, err := s.q.ListRecentRefusals(ctx, sqlcgen.ListRecentRefusalsParams{TenantID: string(tenant), RowLimit: int64(max(limit/4, 1))})
	rows = append(rows, refusals...)
	slices.SortStableFunc(rows, func(a, b sqlcgen.AuditEvent) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	rows = rows[:min(len(rows), limit)]
	return convert(rows, err, func(r sqlcgen.AuditEvent) (domain.AuditEvent, error) {
		var p reader
		ev := domain.AuditEvent{
			ID: p.id(r.ID), Actor: r.Actor, Action: domain.AuditAction(r.Action),
			ResourceType: r.ResourceType, ResourceID: r.ResourceID, CreatedAt: p.time(r.CreatedAt),
		}
		p.json(r.DetailsJson.String, &ev.Details)
		return ev, p.err
	})
}

const (
	// http01TokenTTL bounds tokens left behind by a crash; validation takes minutes at most.
	http01TokenTTL = 24 * time.Hour
	// maxHTTP01Token is well above any CA's token length. The lookup is open to everyone.
	maxHTTP01Token = 256
)

// http01Tokens stores HTTP-01 answers in the database, so that any replica can give them. A tenant
// writes only its own.
type http01Tokens struct{ *tenantStore }

func (t *tenantStore) HTTP01Tokens() port.HTTP01TokenStore { return http01Tokens{t} }

func (h http01Tokens) Put(ctx context.Context, token, keyAuth string) error {
	now := time.Now()
	return errors.Join(
		h.q.DeleteOldHTTP01Tokens(ctx, now.Add(-http01TokenTTL).UnixMilli()),
		h.q.PutHTTP01Token(ctx, sqlcgen.PutHTTP01TokenParams{TenantID: h.tenant, Token: token, KeyAuth: keyAuth, CreatedAt: now.UnixMilli()}))
}

func (h http01Tokens) Get(ctx context.Context, token string) (string, bool) {
	return h.HTTP01Answer(ctx, token)
}

func (h http01Tokens) Delete(ctx context.Context, token string) error {
	return h.q.DeleteHTTP01Token(ctx, sqlcgen.DeleteHTTP01TokenParams{TenantID: h.tenant, Token: token})
}

// HTTP01Answer looks up a token in every tenant, because the CA asks without saying for whom.
func (s *Store) HTTP01Answer(ctx context.Context, token string) (string, bool) {
	if len(token) > maxHTTP01Token || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", false
	}
	v, err := s.q.GetHTTP01Token(ctx, token)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
			slog.ErrorContext(ctx, "read HTTP-01 token", "error", err)
		}
		return "", false
	}
	return v, true
}
