package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	// A CRL is replaced daily, so that relying parties have six days left if that stops working.
	crlValidity = 7 * day
	crlRenewal  = day
	// crlPoll is how often each replica looks for CRLs that are due, such as after a crash.
	crlPoll     = 15 * time.Second
	crlRetry    = 5 * time.Minute
	warnEvery   = day
	pollTimeout = time.Minute
)

// signCRL returns what signs CRLs for a. The last one is for a CA whose key is about to be deleted.
func (s *Service) signCRL(a *authority, key crypto.Signer, last bool) port.SignCRL {
	return func(previous int64, revoked []domain.IssuedCertificate) (*domain.SignedCRL, error) {
		now := s.now()
		// The time makes the number higher than those before an import, or after restoring an old backup.
		out := &domain.SignedCRL{Number: max(previous+1, now.Unix()), NextUpdate: now.Add(crlValidity), RenewAt: now.Add(crlRenewal)}
		if last {
			out.NextUpdate, out.RenewAt = a.cert.NotAfter, a.cert.NotAfter
		}
		template := &x509.RevocationList{Number: big.NewInt(out.Number), ThisUpdate: now.Add(-backdate), NextUpdate: out.NextUpdate}
		for _, r := range revoked {
			serial, ok := new(big.Int).SetString(r.Serial, 16)
			if !ok || r.RevokedAt == nil {
				return nil, fmt.Errorf("the record of serial number %q is damaged", r.Serial)
			}
			template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber: serial, RevocationTime: *r.RevokedAt, ReasonCode: r.RevocationReason.Code(),
			})
		}
		var err error
		out.DER, err = x509.CreateRevocationList(rand.Reader, template, a.cert, key)
		return out, err
	}
}

// publish signs a CA's CRL if it is due.
func (s *Service) publish(ctx context.Context, store port.TenantStore, id uuid.UUID) error {
	stored, err := store.GetAuthority(ctx, id)
	if err != nil || stored == nil || !stored.HasKey || stored.State == domain.AuthorityPending {
		return err
	}
	a, err := parse(stored)
	if err != nil {
		return err
	}
	key, err := s.key(ctx, store, stored)
	if err != nil {
		return err
	}
	_, err = store.PublishCRL(ctx, id, s.now(), s.signCRL(a, key, false))
	return err
}

// publishSoon is publish for a change that is already stored. If it fails, [Service.Run] tries again.
func (s *Service) publishSoon(ctx context.Context, store port.TenantStore, ids ...uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	for _, id := range ids {
		if err := s.publish(ctx, store, id); err != nil {
			slog.ErrorContext(ctx, "publish CRL; it will be tried again", "authority_id", id, "error", err)
		}
	}
}

// Run keeps the CRLs of all tenants current until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(crlPoll)
	defer t.Stop()
	for {
		s.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) poll(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	due, err := s.CRLs.ListDueCRLs(ctx, s.now())
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("look for CRLs to publish", "error", err)
		}
		return
	}
	for _, d := range due {
		if at, ok := s.failed[d.AuthorityID]; ok && s.now().Before(at.Add(crlRetry)) {
			continue
		}
		delete(s.failed, d.AuthorityID)
		if err := s.publish(ctx, s.Stores.Tenant(d.TenantID), d.AuthorityID); err != nil && ctx.Err() == nil {
			if s.failed == nil {
				s.failed = map[uuid.UUID]time.Time{}
			}
			s.failed[d.AuthorityID] = s.now()
			slog.Error("publish CRL", "tenant_id", d.TenantID, "authority_id", d.AuthorityID, "error", err)
		}
	}
	if s.now().Before(s.warned.Add(warnEvery)) {
		return
	}
	list, err := s.CRLs.CountAuthorities(ctx)
	if err != nil {
		slog.Error("look for CAs that expire", "error", err)
		return
	}
	s.warned = s.now()
	for _, a := range list {
		if a.State == domain.AuthorityActive && expiresSoon(a.NotBefore, a.NotAfter, s.now()) {
			slog.Warn("a CA expires soon; add another and activate it", "authority_id", a.ID, "expires", a.NotAfter)
		}
	}
}

func expiresSoon(from, to, now time.Time) bool { return to.Sub(now) < to.Sub(from)/3 }
