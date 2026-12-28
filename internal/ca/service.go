// Package ca is a certificate authority: it makes and imports CA certificates, signs certificates with them,
// and publishes their CRLs. The standard library does all signing.
package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/clock"
	chcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	// DefaultLifetime is that of certificates whose profile does not say.
	DefaultLifetime = 90 * 24 * time.Hour
	// backdate allows for clocks of relying parties that are behind.
	backdate = 5 * time.Minute
)

// Service manages the CAs of all built-in issuers. Callers authorize and audit.
type Service struct {
	Stores port.Stores
	CRLs   port.CRLSource
	// PublicURL is the address of this service. An issuer can have its own for CRLs.
	PublicURL string
	Clock     clock.Clock

	// Only Run uses these.
	failed map[uuid.UUID]time.Time // when signing a CRL last failed
	warned time.Time
}

func (s *Service) now() time.Time { return s.Clock.Now().UTC() }

func invalidf(format string, args ...any) error {
	return domain.InvalidError(fmt.Sprintf(format, args...))
}

// authority is an issuing CA or a root with its parsed certificates.
type authority struct {
	*domain.Authority
	cert  *x509.Certificate
	chain []*x509.Certificate // up to and including the root
}

func parse(a *domain.Authority) (*authority, error) {
	certs, err := parseCertificates(append(append([]byte{}, a.CertificatePEM...), a.ChainPEM...))
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("the stored certificate of CA %s cannot be read: %w", a.ID, err)
	}
	return &authority{a, certs[0], certs[1:]}, nil
}

// root returns the end of the chain.
func (a *authority) root() *x509.Certificate {
	if len(a.chain) == 0 {
		return a.cert
	}
	return a.chain[len(a.chain)-1]
}

// intermediates returns what comes between a certificate that a signed and the root.
func (a *authority) intermediates() []*x509.Certificate {
	if len(a.chain) == 0 {
		return nil
	}
	return append([]*x509.Certificate{a.cert}, a.chain[:len(a.chain)-1]...)
}

// expiry is when the first certificate from the authority up to the root expires.
func (a *authority) expiry() time.Time {
	at := a.cert.NotAfter
	for _, c := range a.chain {
		if c.NotAfter.Before(at) {
			at = c.NotAfter
		}
	}
	return at
}

func (s *Service) key(ctx context.Context, store port.TenantStore, a *domain.Authority) (crypto.Signer, error) {
	keyPEM, err := store.GetAuthorityKey(ctx, a.ID)
	if err != nil {
		return nil, fmt.Errorf("read the key of CA %s: %w", a.ID, err)
	}
	if keyPEM == nil {
		return nil, invalidf("the key of this CA is not here")
	}
	return chcrypto.ParsePrivateKey(keyPEM)
}

// Signer returns the CA of a built-in issuer.
func (s *Service) Signer(_ context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error) {
	c, err := i.BuiltinConfig()
	if err != nil {
		return nil, err
	}
	return &signer{s, store, i, s.crlBase(c)}, nil
}

type signer struct {
	*Service
	store   port.TenantStore
	issuer  *domain.Issuer
	crlBase string
}

// crlBase returns the start of CRL addresses, or "" if there is none that others could reach.
func (s *Service) crlBase(c domain.BuiltinIssuerConfig) string {
	if c.CRLBaseURL != "" {
		return strings.TrimRight(c.CRLBaseURL, "/")
	}
	u, err := url.Parse(s.PublicURL)
	if err != nil || u.Hostname() == "" || u.Hostname() == "localhost" {
		return ""
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return ""
	}
	return strings.TrimRight(s.PublicURL, "/")
}

// CRLPath is where the service gives out CRLs, before the name.
const CRLPath = "/crl/"

func crlURLs(base, id string) []string {
	if base == "" {
		return nil
	}
	return []string{base + CRLPath + id + ".crl"}
}

// Sign signs with the active authority, and records the certificate before returning it.
func (s *signer) Sign(ctx context.Context, r port.SignRequest) (*port.SignedCertificate, error) {
	csr, err := chcrypto.ParseCSR(r.CSR)
	if err != nil {
		return nil, err
	}
	for range 3 {
		var out *port.SignedCertificate
		// The active authority can be replaced meanwhile.
		if out, err = s.sign(ctx, csr.PublicKey, r); !errors.Is(err, port.ErrChanged) {
			return out, err
		}
	}
	return nil, err
}

func (s *signer) sign(ctx context.Context, pub crypto.PublicKey, r port.SignRequest) (*port.SignedCertificate, error) {
	now := s.now()
	keyHash, err := chcrypto.PublicKeyHash(pub)
	if err != nil {
		return nil, err
	}
	if compromised, err := s.store.KeyCompromised(ctx, keyHash); err != nil {
		return nil, err
	} else if compromised {
		return nil, domain.InvalidError(port.ErrCompromisedKey.Error())
	}
	list, err := s.store.ListAuthorities(ctx, s.issuer.ID, now)
	if err != nil {
		return nil, err
	}
	var active *domain.Authority
	for i := range list {
		if list[i].State == domain.AuthorityActive {
			active = &list[i]
		}
	}
	if active == nil {
		return nil, invalidf("issuer %s has no active CA", s.issuer.Name)
	}
	a, err := parse(active)
	if err != nil {
		return nil, err
	}
	notAfter, err := leafExpiry(a, r.Lifetime, now)
	if err != nil {
		return nil, err
	}
	if len(r.Names) == 0 {
		return nil, invalidf("the certificate has no names")
	}
	key, err := s.key(ctx, s.store, active)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: chcrypto.CommonName(r.Names)}, NotBefore: now.Add(-backdate), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages(r.Usage), BasicConstraintsValid: true,
		CRLDistributionPoints: crlURLs(s.crlBase, active.CRLID),
	}
	if _, ok := pub.(*rsa.PublicKey); ok {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	for _, n := range r.Names {
		if ip := net.ParseIP(n); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, n)
		}
	}
	// Without a serial number in the template, the library makes a random one.
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, pub, key)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("read the new certificate: %w", err)
	}
	if err := a.accepts(leaf, now); err != nil {
		return nil, err
	}
	leafPEM := encode(leaf)
	fingerprint, serial := domain.LeafIdentity(leafPEM)
	id := &r.CertificateID
	if r.CertificateID == uuid.Nil {
		id = nil
	}
	// From here on it may be used. A crash before this loses it together with its record, which harms nobody.
	if err := s.store.RecordIssued(ctx, &domain.IssuedCertificate{
		AuthorityID: active.ID, Serial: serial, Fingerprint: fingerprint, PublicKeyHash: keyHash, CertificateID: id, Names: r.Names,
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, CreatedAt: now,
	}); errors.Is(err, port.ErrCompromisedKey) {
		return nil, domain.InvalidError(err.Error())
	} else if err != nil {
		return nil, fmt.Errorf("record the new certificate: %w", err)
	}
	return &port.SignedCertificate{CertificatePEM: leafPEM, ChainPEM: encode(a.intermediates()...)}, nil
}

func usages(u domain.Usage) []x509.ExtKeyUsage {
	switch u {
	case domain.UsageClient:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case domain.UsageBoth:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
}

// leafExpiry shortens a lifetime that would go beyond the CA's. It refuses if less than a third is left:
// another certificate would hardly last longer than the one it replaces, and the CA needs replacing first.
func leafExpiry(a *authority, lifetime time.Duration, now time.Time) (time.Time, error) {
	if lifetime <= 0 {
		lifetime = DefaultLifetime
	}
	until, want := a.expiry(), now.Add(lifetime)
	if until.Sub(now) < lifetime/3 {
		return time.Time{}, invalidf("the CA expires on %s, too soon for a certificate that lasts %s; activate a new CA first",
			until.Format(time.RFC3339), days(lifetime))
	}
	if want.After(until) {
		slog.Warn("certificate shortened, because its CA expires soon", "authority_id", a.ID, "ca_expires", until, "wanted", want)
		return until, nil
	}
	return want, nil
}

func days(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return d.String()
}

// accepts verifies a certificate as a relying party would, so that a CA's own limits on names and usages are
// noticed here and not there.
func (a *authority) accepts(leaf *x509.Certificate, now time.Time) error {
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(a.root())
	for _, c := range a.intermediates() {
		between.AddCert(c)
	}
	for _, u := range leaf.ExtKeyUsage { // one at a time, as any one of a list would do
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{u}})
		if err == nil {
			continue
		}
		var bad x509.CertificateInvalidError
		switch {
		case errors.As(err, &bad) && bad.Reason == x509.IncompatibleUsage:
			return invalidf("the CA cannot issue certificates for this usage; is it limited to clients? Choose a profile that fits")
		case errors.As(err, &bad) && bad.Reason == x509.CANotAuthorizedForThisName:
			return invalidf("the CA is limited to other names: %s", bad.Detail)
		}
		return invalidf("the CA cannot issue this certificate: %s", err)
	}
	return nil
}

// TrustBundle returns the roots of the authorities that are or will be in use. A revoked one does not count.
func (s *signer) TrustBundle(ctx context.Context) ([]byte, error) {
	now := s.now()
	list, err := s.store.ListAuthorities(ctx, s.issuer.ID, now)
	if err != nil {
		return nil, err
	}
	var roots []*x509.Certificate
	seen := map[string]bool{}
	for i := range list {
		if !inBundle(&list[i], now) {
			continue
		}
		a, err := parse(&list[i])
		if err != nil {
			return nil, err
		}
		if r := a.root(); !seen[string(r.Raw)] {
			seen[string(r.Raw)] = true
			roots = append(roots, r)
		}
	}
	if len(roots) == 0 {
		return nil, port.ErrNoTrustedCA
	}
	return encode(roots...), nil
}

func inBundle(a *domain.Authority, now time.Time) bool {
	if a.Root || a.RevokedAt != nil || !now.Before(a.NotAfter) {
		return false
	}
	switch a.State {
	case domain.AuthorityReady, domain.AuthorityActive:
		return true
	case domain.AuthorityRetired:
		return a.Unexpired > 0 || a.Imported
	}
	return false
}

// Revoke revokes a certificate that any CA of the tenant signed here, as the issuer may have changed since.
func (s *signer) Revoke(ctx context.Context, leafPEM []byte, reason port.RevocationReason) error {
	_, err := s.RevokeCertificate(ctx, s.store, leafPEM, reason)
	return err
}
