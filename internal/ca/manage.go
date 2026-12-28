package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Activate makes a ready authority the one that signs. The one before it is retired.
func (s *Service) Activate(ctx context.Context, store port.TenantStore, a *domain.Authority) error {
	if a.Root || a.State != domain.AuthorityReady {
		return invalidf("only a CA that is ready can be activated, and this one is %s", a.State)
	}
	p, err := parse(a)
	if err != nil {
		return err
	}
	if !s.now().Before(p.expiry()) {
		return invalidf("this CA, or one above it, expired on %s", p.expiry().Format(time.RFC3339))
	}
	return store.ActivateAuthority(ctx, a.IssuerID, a.ID, s.now())
}

// RevokeAuthority retires a CA for good and takes it out of the trust bundle. If its root is here, that
// root's CRL says so too.
func (s *Service) RevokeAuthority(ctx context.Context, store port.TenantStore, a *domain.Authority, reason domain.RevocationReason) error {
	if err := reason.Validate(); err != nil {
		return err
	}
	if a.Root || a.State == domain.AuthorityPending {
		return invalidf("this CA has no certificate that could be revoked")
	}
	if a.RevokedAt != nil {
		return invalidf("this CA is already revoked")
	}
	if err := store.RevokeAuthority(ctx, a, reason, s.now()); err != nil {
		return err
	}
	if a.RootID != nil {
		s.publishSoon(ctx, store, *a.RootID)
	}
	return nil
}

// RevokeCertificate revokes a certificate that any CA of the tenant has signed, and returns its record. It
// returns [port.ErrNotSupported] for one that was not signed here.
func (s *Service) RevokeCertificate(ctx context.Context, store port.TenantStore, leafPEM []byte, reason domain.RevocationReason) (*domain.IssuedCertificate, error) {
	fingerprint, serial := domain.LeafIdentity(leafPEM)
	list, err := store.FindIssued(ctx, serial)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Fingerprint == fingerprint {
			return &list[i], s.RevokeIssued(ctx, store, &list[i], reason)
		}
	}
	return nil, port.ErrNotSupported
}

// FindSerial returns a certificate of the issuer's CAs that can be revoked, which may have been deleted here. The
// serial number is in the form of [domain.CertificateVersion].
func (s *Service) FindSerial(ctx context.Context, store port.TenantStore, issuer uuid.UUID, serial string) (*domain.IssuedCertificate, error) {
	list, err := store.FindIssued(ctx, serial)
	if err != nil {
		return nil, err
	}
	for i := range list {
		a, err := store.GetAuthority(ctx, list[i].AuthorityID)
		if err != nil {
			return nil, err
		}
		if a == nil || a.IssuerID != issuer {
			continue
		}
		if list[i].CertificateID == nil {
			return nil, invalidf("this is the certificate of a CA, which is revoked as such")
		}
		if !s.now().Before(list[i].NotAfter) {
			return nil, errExpired
		}
		return &list[i], nil
	}
	return nil, port.ErrNotFound
}

const errExpired = domain.InvalidError("the certificate has expired already")

// RevokeIssued revokes one certificate, whatever others have the same key: see [port.CertificateRepository] about
// StartRevocation. It can be repeated.
func (s *Service) RevokeIssued(ctx context.Context, store port.TenantStore, i *domain.IssuedCertificate, reason domain.RevocationReason) error {
	if err := reason.Validate(); err != nil {
		return err
	}
	now := s.now()
	if !now.Before(i.NotAfter) {
		return errExpired
	}
	// Also if it was revoked before: only now may others have the key, or a new certificate be unwanted.
	if _, err := store.RevokeIssued(ctx, i.AuthorityID, i.Serial, reason, now); err != nil {
		return err
	}
	if i.RevokedAt == nil {
		i.RevokedAt, i.RevocationReason = &now, reason
	}
	s.publishSoon(ctx, store, i.AuthorityID)
	return nil
}

const (
	minExportPassword = 12
	// exportIterations is what OWASP recommends for PBKDF2 with SHA-256. The file is opened rarely, and by people.
	exportIterations = 600_000
)

// ExportRootKey returns the root that signed a, with its key, as a PKCS#12 file. That works only once. record
// is called before.
func (s *Service) ExportRootKey(ctx context.Context, store port.TenantStore, a *domain.Authority, password string, record func() error) ([]byte, error) {
	if n := utf8.RuneCountInString(password); n < minExportPassword || n > 128 || !domain.PFXPassword(password) {
		return nil, invalidf("password must have %d to 128 ASCII characters", minExportPassword)
	}
	root, err := s.rootOf(ctx, store, a)
	if err != nil {
		return nil, err
	}
	if root.KeyExportedAt != nil {
		return nil, invalidf("the key of this root was exported on %s, and that is possible only once", root.KeyExportedAt.Format(time.RFC3339))
	}
	key, err := s.key(ctx, store, root)
	if err != nil {
		return nil, err
	}
	p, err := parse(root)
	if err != nil {
		return nil, err
	}
	file, err := pkcs12.Modern2023.WithIterations(exportIterations).Encode(key, p.cert, nil, password)
	if err != nil {
		return nil, invalidf("the password contains characters that PKCS#12 does not allow")
	}
	if err := record(); err != nil {
		return nil, err
	}
	if err := store.MarkKeyExported(ctx, root.ID, s.now()); err != nil {
		return nil, err
	}
	return file, nil
}

// DeleteRootKey deletes the key of the root that signed a, after signing a CRL that lasts as long as the root.
func (s *Service) DeleteRootKey(ctx context.Context, store port.TenantStore, a *domain.Authority, force bool) error {
	root, err := s.rootOf(ctx, store, a)
	if err != nil {
		return err
	}
	if root.KeyExportedAt == nil && !force {
		return fmt.Errorf("%w: the root's key was never exported, and would be lost", port.ErrInUse)
	}
	key, err := s.key(ctx, store, root)
	if err != nil {
		return err
	}
	p, err := parse(root)
	if err != nil {
		return err
	}
	return store.DeleteRootKey(ctx, root.ID, s.now(), s.signCRL(p, key, true))
}

// Status is an authority with what follows from its certificate and the issuer's settings.
type Status struct {
	domain.Authority
	Subject, Issuer   string
	PermittedDNSNames []string
	ClientOnly        bool
	CRLURL            string // empty without a public address
	// Root is the one that signed it, if that was made here.
	Root *domain.Authority
	// Warning says what somebody should do about it, or is empty.
	Warning string
}

// List returns the issuing CAs of an issuer, oldest first.
func (s *Service) List(ctx context.Context, store port.TenantStore, i *domain.Issuer) ([]Status, error) {
	config, err := i.BuiltinConfig()
	if err != nil {
		return nil, err
	}
	list, err := store.ListAuthorities(ctx, i.ID, s.now())
	if err != nil {
		return nil, err
	}
	longest, err := longestLifetime(ctx, store, i.ID)
	if err != nil {
		return nil, err
	}
	roots, trusted := map[uuid.UUID]*domain.Authority{}, map[string]bool{}
	for n := range list {
		if list[n].Root {
			roots[list[n].ID] = &list[n]
		} else if inBundle(&list[n], s.now()) {
			p, err := parse(&list[n])
			if err != nil {
				return nil, err
			}
			trusted[string(p.root().Raw)] = true
		}
	}
	out := []Status{}
	for _, a := range list {
		if a.Root {
			continue
		}
		st := Status{Authority: a}
		if a.RootID != nil {
			st.Root = roots[*a.RootID]
		}
		if a.State != domain.AuthorityPending {
			p, err := parse(&a)
			if err != nil {
				return nil, err
			}
			st.Subject, st.Issuer, st.PermittedDNSNames, st.ClientOnly = p.limits()
			if urls := crlURLs(s.crlBase(config), a.CRLID); urls != nil {
				st.CRLURL = urls[0]
			}
			if a.RevokedAt == nil {
				st.Warning = s.warning(p, st.Root, longest)
			} else if st.Warning, err = s.revokedWarning(ctx, p, st.Root, trusted[string(p.root().Raw)]); err != nil {
				return nil, err
			}
		}
		out = append(out, st)
	}
	return out, nil
}

func (s *Service) warning(a *authority, root *domain.Authority, longest time.Duration) string {
	now, until := s.now(), a.expiry()
	switch {
	case a.State == domain.AuthorityActive && !now.Before(until):
		return "This CA has expired. Add another and activate it."
	case a.State == domain.AuthorityActive && until.Sub(now) < longest:
		return "This CA expires before a new certificate would, so certificates are shortened or refused. Add another and activate it."
	case a.State == domain.AuthorityActive && expiresSoon(a.NotBefore, until, now):
		return "Less than a third of this CA's lifetime is left. Add another, and activate it once relying parties have the new trust bundle."
	case a.State == domain.AuthorityRetired && a.Imported && now.Before(until):
		return "This CA was imported, so there may be certificates from it that are not recorded here. It stays in the trust bundle until it expires on " +
			until.Format(time.DateOnly) + ". Delete it when nobody needs it any more."
	case a.State != domain.AuthorityRetired && root != nil && root.HasKey && root.KeyExportedAt != nil:
		return "The root's key was exported but is still here. Check that you can open the file, and then delete the key here."
	}
	return ""
}

// revokedWarning says who still accepts certificates from a revoked CA. trusted is whether its root is still in the
// trust bundle, which is so if another CA has the same one.
func (s *Service) revokedWarning(ctx context.Context, a *authority, root *domain.Authority, trusted bool) (string, error) {
	if !s.now().Before(a.expiry()) {
		return "", nil
	}
	known := root != nil && root.HasKey
	if root != nil && !known { // the last CRL is from when the key was deleted
		der, err := s.CRLs.GetCRL(ctx, root.CRLID)
		if err != nil {
			return "", err
		}
		if crl, err := x509.ParseRevocationList(der); err == nil {
			known = slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(a.cert.SerialNumber) == 0 })
		}
	}
	const shared = "Its root is still in the trust bundle, because another CA of this issuer has the same one. "
	switch {
	case trusted && known:
		return shared + "Programs that do not check the root's CRL still accept certificates from this CA. To end that, replace the other CA by one with a new root.", nil
	case trusted:
		return shared + "The root does not know that this CA is revoked, because the root's key is not here, so certificates from this CA are still accepted. " +
			"Replace the other CA by one with a new root, or revoke this one with the offline root and give its CRL to all relying parties.", nil
	case !known:
		return "Its root does not know that this CA is revoked, because the root's key is not here. Relying parties must stop trusting the root.", nil
	}
	return "", nil
}

// longestLifetime returns that of the certificates that the issuer has to make.
func longestLifetime(ctx context.Context, store port.TenantStore, issuer uuid.UUID) (time.Duration, error) {
	certs, err := store.ListCertificates(ctx)
	if err != nil {
		return 0, err
	}
	profiles, err := store.ListProfiles(ctx)
	if err != nil {
		return 0, err
	}
	byProfile := map[uuid.UUID]time.Duration{}
	for _, p := range profiles {
		byProfile[p.ID] = DefaultLifetime
		if p.LifetimeSeconds != nil {
			byProfile[p.ID] = time.Duration(*p.LifetimeSeconds) * time.Second
		}
	}
	longest := time.Duration(0)
	for _, c := range certs {
		if c.IssuerID == nil || *c.IssuerID != issuer {
			continue
		}
		d := DefaultLifetime
		if c.ProfileID != nil {
			d = byProfile[*c.ProfileID]
		}
		longest = max(longest, d)
	}
	if longest == 0 {
		longest = DefaultLifetime
	}
	return longest, nil
}

// Outdated returns the certificates whose newest version was not signed by the active CA. Those in manual
// are not renewed automatically.
func (s *Service) Outdated(ctx context.Context, store port.TenantStore, issuer uuid.UUID) (due, manual []uuid.UUID, err error) {
	now := s.now()
	list, err := store.ListAuthorities(ctx, issuer, now)
	if err != nil {
		return nil, nil, err
	}
	var active uuid.UUID
	for _, a := range list {
		if a.State == domain.AuthorityActive {
			active = a.ID
		}
	}
	if active == uuid.Nil {
		return nil, nil, invalidf("the issuer has no active CA")
	}
	issued, err := store.ListIssued(ctx, issuer, now)
	if err != nil {
		return nil, nil, err
	}
	current := map[string]bool{}
	for _, i := range issued {
		if i.AuthorityID == active {
			current[i.Fingerprint] = true
		}
	}
	certs, err := store.ListCertificates(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range certs {
		if c.IssuerID == nil || *c.IssuerID != issuer || c.Status == domain.StatusRevoked {
			continue
		}
		v, verr := store.GetLatestVersion(ctx, c.ID)
		if err = errors.Join(err, verr); verr != nil || v == nil || current[v.Fingerprint] {
			continue
		}
		if v.NeedsCSR() || !c.RenewalEnabled || c.SunsetAt != nil && !now.Before(*c.SunsetAt) {
			manual = append(manual, c.ID)
		} else {
			due = append(due, c.ID)
		}
	}
	return due, manual, err
}
