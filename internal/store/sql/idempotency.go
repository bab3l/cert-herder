package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

const errTooManyRequests = domain.InvalidError("too much is remembered for the Idempotency-Keys that this credential used within 24 hours; use fewer, or none")

// storedRequest is what the encrypted column request holds.
type storedRequest struct {
	Digest   []byte    `json:"digest"`
	ObjectID uuid.UUID `json:"object_id"`
	APIKey   string    `json:"api_key,omitempty"`
}

func (t *tenantStore) ClaimRequest(ctx context.Context, r domain.IdempotentRequest, now time.Time) (*domain.RequestClaim, error) {
	claim := &domain.RequestClaim{ID: uuid.New(), Holder: uuid.NewString(), Digest: r.Digest, ObjectID: uuid.New(), APIKey: r.APIKey}
	sealed, err := t.sealRequest(ctx, claim)
	if err != nil {
		return nil, err
	}
	until := now.Add(domain.RequestLease).UnixMilli()
	// The row can change between the statements, so go round again if it has.
	for range 5 {
		n, err := t.q.InsertIdempotentRequest(ctx, sqlcgen.InsertIdempotentRequestParams{
			TenantID: t.tenant, ID: claim.ID.String(), CredentialID: r.CredentialID.String(), IdempotencyKey: r.Key, Request: sealed,
			LockedBy: claim.Holder, LockedUntil: until, ExpiresAt: now.Add(domain.RequestKept).UnixMilli(),
		})
		if err != nil {
			return nil, writeError(err)
		}
		if n > 0 {
			size, err := t.q.SizeOfIdempotentRequests(ctx, sqlcgen.SizeOfIdempotentRequestsParams{TenantID: t.tenant, CredentialID: r.CredentialID.String(), Now: now.UnixMilli()})
			if err == nil && size > domain.RequestsKept {
				err = errTooManyRequests
			}
			if err != nil {
				return nil, errors.Join(err, t.ForgetRequest(ctx, claim))
			}
			return claim, nil
		}
		row, err := t.q.GetIdempotentRequest(ctx, sqlcgen.GetIdempotentRequestParams{TenantID: t.tenant, CredentialID: r.CredentialID.String(), IdempotencyKey: r.Key})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if row.ExpiresAt <= now.UnixMilli() && row.LockedUntil <= now.UnixMilli() {
			if _, err := t.q.DeleteExpiredIdempotentRequests(ctx, now.UnixMilli()); err != nil {
				return nil, err
			}
			continue
		}
		earlier, err := t.openRequest(ctx, row, r.Digest)
		if err != nil || earlier.Answer != nil {
			return earlier, err
		}
		if row.LockedUntil > now.UnixMilli() {
			return nil, port.ErrRequestRunning
		}
		n, err = t.q.TakeIdempotentRequest(ctx, sqlcgen.TakeIdempotentRequestParams{
			LockedBy: claim.Holder, LockedUntil: until, TenantID: t.tenant, ID: row.ID, FormerHolder: row.LockedBy, Now: now.UnixMilli(),
		})
		if err != nil {
			return nil, err
		}
		if n > 0 {
			earlier.Holder, earlier.Resumed = claim.Holder, true
			return earlier, nil
		}
	}
	return nil, port.ErrRequestRunning
}

func (t *tenantStore) sealRequest(ctx context.Context, c *domain.RequestClaim) (string, error) {
	content, err := json.Marshal(storedRequest{c.Digest, c.ObjectID, c.APIKey}) // #nosec G117 -- encrypted next
	if err != nil {
		return "", err
	}
	return t.sealKey(ctx, content, labelRequest, c.ID.String())
}

func (t *tenantStore) SetRequestObject(ctx context.Context, c *domain.RequestClaim) error {
	sealed, err := t.sealRequest(ctx, c)
	if err != nil {
		return err
	}
	return updated(t.q.SetIdempotentRequest(ctx, sqlcgen.SetIdempotentRequestParams{Request: sealed, TenantID: t.tenant, ID: c.ID.String(), LockedBy: c.Holder}))
}

// openRequest decrypts a row, and refuses it if it is about another request.
func (t *tenantStore) openRequest(ctx context.Context, row sqlcgen.IdempotentRequest, digest []byte) (*domain.RequestClaim, error) {
	id, err := uuid.Parse(row.ID)
	if err != nil {
		return nil, fmt.Errorf("idempotent request %s: %w", row.ID, err)
	}
	var stored storedRequest
	if err := t.openJSON(ctx, row.Request, labelRequest, row.ID, &stored); err != nil {
		return nil, err
	}
	if !bytes.Equal(stored.Digest, digest) {
		return nil, port.ErrOtherRequest
	}
	claim := &domain.RequestClaim{ID: id, Digest: stored.Digest, ObjectID: stored.ObjectID, APIKey: stored.APIKey}
	if row.Answer != "" {
		claim.Answer = &domain.StoredAnswer{}
		if err := t.openJSON(ctx, row.Answer, labelAnswer, row.ID, claim.Answer); err != nil {
			return nil, err
		}
	}
	return claim, nil
}

func (t *tenantStore) openJSON(ctx context.Context, sealed, label, id string, v any) error {
	content, err := t.openKey(ctx, sealed, label, id)
	if err == nil {
		err = json.Unmarshal(content, v)
	}
	if err != nil {
		return fmt.Errorf("read %s %s: %w", label, id, err)
	}
	return nil
}

func (t *tenantStore) AnswerRequest(ctx context.Context, c *domain.RequestClaim, a domain.StoredAnswer) error {
	content, err := json.Marshal(a)
	if err != nil {
		return err
	}
	sealed, err := t.sealKey(ctx, content, labelAnswer, c.ID.String())
	if err != nil {
		return err
	}
	return updated(t.q.AnswerIdempotentRequest(ctx, sqlcgen.AnswerIdempotentRequestParams{Answer: sealed, TenantID: t.tenant, ID: c.ID.String(), LockedBy: c.Holder}))
}

func (t *tenantStore) ReleaseRequest(ctx context.Context, c *domain.RequestClaim) error {
	return t.q.ReleaseIdempotentRequest(ctx, sqlcgen.ReleaseIdempotentRequestParams{TenantID: t.tenant, ID: c.ID.String(), LockedBy: c.Holder})
}

func (t *tenantStore) ForgetRequest(ctx context.Context, c *domain.RequestClaim) error {
	return t.q.DeleteIdempotentRequest(ctx, sqlcgen.DeleteIdempotentRequestParams{TenantID: t.tenant, ID: c.ID.String(), LockedBy: c.Holder})
}

func (s *Store) DeleteExpiredRequests(ctx context.Context, now time.Time) (int64, error) {
	return s.q.DeleteExpiredIdempotentRequests(ctx, now.UnixMilli())
}
