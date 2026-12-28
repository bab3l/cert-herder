package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	chcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	day                 = 24 * time.Hour
	defaultRootLifetime = 20 * 365 * day
	defaultCALifetime   = 5 * 365 * day
	minCALifetime       = day
	maxCALifetime       = 30 * 365 * day
)

// Subject is the name of a CA.
type Subject struct {
	CommonName   string
	Organization string // optional, like the next
	Country      string
}

var country = regexp.MustCompile(`^[A-Z]{2}$`)

func (n Subject) name() (pkix.Name, error) {
	for field, v := range map[string]string{"common_name": n.CommonName, "organization": n.Organization} {
		if len(v) > 64 || strings.TrimSpace(v) != v || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f || r == 0xfffd }) {
			return pkix.Name{}, invalidf("%s must have at most 64 printable characters", field)
		}
	}
	if n.CommonName == "" {
		return pkix.Name{}, invalidf("common_name is required")
	}
	out := pkix.Name{CommonName: n.CommonName}
	if n.Organization != "" {
		out.Organization = []string{n.Organization}
	}
	if n.Country != "" {
		if !country.MatchString(n.Country) {
			return out, invalidf("country must be a code of two capital letters")
		}
		out.Country = []string{n.Country}
	}
	return out, nil
}

// Generated says how to make an issuing CA, and a root to sign it unless one is given.
type Generated struct {
	Subject Subject
	KeyType string // ec256 or ec384, which is the default
	// Lifetime and RootLifetime are zero for the defaults.
	Lifetime, RootLifetime time.Duration
	// SameRootAs is an authority whose root signs this one too.
	SameRootAs *uuid.UUID
	// PermittedDNSNames, if set, limits the CA to these domains and those below them, and to no IP addresses.
	PermittedDNSNames []string
	ClientOnly        bool
}

func caKey(keyType string) (crypto.Signer, []byte, error) {
	if keyType == "" {
		keyType = "ec384"
	}
	if keyType != "ec256" && keyType != "ec384" {
		return nil, nil, invalidf("key_type must be ec256 or ec384")
	}
	return chcrypto.GenerateKey(keyType)
}

func lifetime(field string, d, standard time.Duration) (time.Duration, error) {
	if d == 0 {
		return standard, nil
	}
	if d < minCALifetime || d > maxCALifetime {
		return 0, invalidf("%s must be between %d and %d", field, int(minCALifetime.Seconds()), int(maxCALifetime.Seconds()))
	}
	return d, nil
}

func permittedNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out, err := domain.NormalizeNames(names)
	if err != nil {
		return nil, invalidf("permitted_dns_names must be domain names")
	}
	for _, n := range out {
		if net.ParseIP(n) != nil || strings.HasPrefix(n, "*") {
			return nil, invalidf("permitted_dns_names must be domain names without *; names below them are always included")
		}
	}
	return out, nil
}

// newName refuses the name of another CA, because a CRL and a chain are found by name.
func (s *Service) newName(ctx context.Context, store port.TenantStore, name pkix.Name, rootToo bool) error {
	issuers, err := store.ListIssuers(ctx)
	if err != nil {
		return err
	}
	for _, i := range issuers {
		if i.Type != domain.IssuerBuiltin {
			continue
		}
		list, err := store.ListAuthorities(ctx, i.ID, s.now())
		if err != nil {
			return err
		}
		for n := range list {
			if list[n].State == domain.AuthorityPending {
				if csr, err := chcrypto.ParseCSR(list[n].CSRPEM); err == nil && csr.Subject.String() == name.String() {
					return invalidf("another CA has the same subject; add a year or a number to common_name")
				}
				continue
			}
			a, err := parse(&list[n])
			if err != nil {
				return err
			}
			if got := a.cert.Subject.String(); got == name.String() || rootToo && got == rootName(name).String() {
				return invalidf("another CA has the same subject; add a year or a number to common_name")
			}
		}
	}
	return nil
}

func rootName(name pkix.Name) pkix.Name {
	const suffix = " Root"
	cn := name.CommonName
	for len(cn)+len(suffix) > 64 { // by characters, not bytes
		r := []rune(cn)
		cn = string(r[:len(r)-1])
	}
	name.CommonName = strings.TrimSpace(cn) + suffix
	return name
}

// Generate makes an issuing CA, which is ready but not active.
func (s *Service) Generate(ctx context.Context, store port.TenantStore, i *domain.Issuer, g Generated) (*domain.Authority, error) {
	name, err := g.Subject.name()
	if err != nil {
		return nil, err
	}
	names, err := permittedNames(g.PermittedDNSNames)
	if err != nil {
		return nil, err
	}
	validity, err := lifetime("lifetime_seconds", g.Lifetime, defaultCALifetime)
	if err != nil {
		return nil, err
	}
	rootValidity, err := lifetime("root_lifetime_seconds", g.RootLifetime, max(defaultRootLifetime, validity))
	if err != nil {
		return nil, err
	}
	if g.SameRootAs != nil && g.RootLifetime != 0 {
		return nil, invalidf("root_lifetime_seconds is only for a new root")
	}
	if err := s.newName(ctx, store, name, g.SameRootAs == nil); err != nil {
		return nil, err
	}
	config, err := i.BuiltinConfig()
	if err != nil {
		return nil, err
	}
	now := s.now()
	key, keyPEM, err := caKey(g.KeyType)
	if err != nil {
		return nil, err
	}

	var created []*domain.Authority
	var root *domain.Authority
	var rootCert *x509.Certificate
	var rootKey crypto.Signer
	if g.SameRootAs == nil {
		if validity > rootValidity {
			return nil, invalidf("lifetime_seconds must not be longer than that of the root")
		}
		if root, rootCert, rootKey, err = newRoot(i.ID, rootName(name), g.KeyType, now, rootValidity); err != nil {
			return nil, err
		}
		created = append(created, root)
	} else {
		if root, rootCert, rootKey, err = s.heldRoot(ctx, store, i.ID, *g.SameRootAs); err != nil {
			return nil, err
		}
		if left := rootCert.NotAfter.Sub(now); validity > left {
			if g.Lifetime != 0 || left < minCALifetime {
				return nil, invalidf("the root expires on %s, before the new CA would", rootCert.NotAfter.UTC().Format(time.RFC3339))
			}
			validity = left
		}
	}

	template := &x509.Certificate{
		Subject: name, NotBefore: now.Add(-backdate), NotAfter: now.Add(validity),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		CRLDistributionPoints: crlURLs(s.crlBase(config), root.CRLID),
	}
	if names != nil {
		template.PermittedDNSDomainsCritical, template.PermittedDNSDomains = true, names
		// Without this, the CA could still sign for every address.
		template.ExcludedIPRanges = []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	}
	if g.ClientOnly {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	cert, err := createCA(template, rootCert, key.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	// The rules for CAs from elsewhere hold for our own too.
	if _, _, err := checkCA(append(encode(cert), encode(rootCert)...), key.Public(), now); err != nil {
		return nil, fmt.Errorf("check the new CA: %w", err)
	}
	a, err := newAuthority(i.ID, key.Public(), keyPEM, now)
	if err != nil {
		return nil, err
	}
	a.RootID, a.State = &root.ID, domain.AuthorityReady
	setCertificate(a, cert, rootCert)
	fingerprint, serial := domain.LeafIdentity(a.CertificatePEM)
	signed := domain.IssuedCertificate{
		AuthorityID: root.ID, Serial: serial, Fingerprint: fingerprint, Names: []string{name.CommonName}, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, CreatedAt: now,
	}
	if err := store.CreateAuthorities(ctx, append(created, a), []domain.IssuedCertificate{signed}); err != nil {
		return nil, err
	}
	s.publishSoon(ctx, store, root.ID, a.ID)
	return a, nil
}

func newRoot(issuer uuid.UUID, name pkix.Name, keyType string, now time.Time, validity time.Duration) (*domain.Authority, *x509.Certificate, crypto.Signer, error) {
	key, keyPEM, err := caKey(keyType)
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		Subject: name, NotBefore: now.Add(-backdate), NotAfter: now.Add(validity),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, err := createCA(template, template, key.Public(), key)
	if err != nil {
		return nil, nil, nil, err
	}
	root, err := newAuthority(issuer, key.Public(), keyPEM, now)
	if err != nil {
		return nil, nil, nil, err
	}
	root.Root, root.State = true, domain.AuthorityReady
	setCertificate(root, cert)
	return root, cert, key, nil
}

// heldRoot returns the root of an authority, with its key.
func (s *Service) heldRoot(ctx context.Context, store port.TenantStore, issuer, authority uuid.UUID) (*domain.Authority, *x509.Certificate, crypto.Signer, error) {
	a, err := store.GetAuthority(ctx, authority)
	if err != nil {
		return nil, nil, nil, err
	}
	if a == nil || a.IssuerID != issuer {
		return nil, nil, nil, port.ErrBadReference
	}
	root, err := s.rootOf(ctx, store, a)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := s.key(ctx, store, root)
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := parse(root)
	if err != nil {
		return nil, nil, nil, err
	}
	return root, p.cert, key, nil
}

func (s *Service) rootOf(ctx context.Context, store port.TenantStore, a *domain.Authority) (*domain.Authority, error) {
	if a.RootID == nil {
		return nil, invalidf("the root of this CA was not made here")
	}
	root, err := store.GetAuthority(ctx, *a.RootID)
	if err == nil && root == nil {
		err = port.ErrNotFound
	}
	return root, err
}

// createCA signs a CA certificate with a random serial number.
func createCA(template, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, key)
	if err != nil {
		return nil, fmt.Errorf("sign the CA's certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

func newAuthority(issuer uuid.UUID, pub crypto.PublicKey, keyPEM []byte, now time.Time) (*domain.Authority, error) {
	hash, err := chcrypto.PublicKeyHash(pub)
	return &domain.Authority{
		ID: uuid.New(), IssuerID: issuer, PublicKeyHash: hash, PrivateKeyPEM: keyPEM, HasKey: true, CRLID: uuid.NewString(), CreatedAt: now,
	}, err
}

func setCertificate(a *domain.Authority, cert *x509.Certificate, chain ...*x509.Certificate) {
	a.CertificatePEM, a.ChainPEM = encode(cert), encode(chain...)
	a.NotBefore, a.NotAfter = cert.NotBefore.UTC(), cert.NotAfter.UTC()
}

// Request makes a key and a CSR for an offline root to sign. The authority is pending.
func (s *Service) Request(ctx context.Context, store port.TenantStore, i *domain.Issuer, subject Subject, keyType string) (*domain.Authority, error) {
	name, err := subject.name()
	if err != nil {
		return nil, err
	}
	if err := s.newName(ctx, store, name, false); err != nil {
		return nil, err
	}
	key, keyPEM, err := caKey(keyType)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: name}, key)
	if err != nil {
		return nil, fmt.Errorf("make a CSR: %w", err)
	}
	a, err := newAuthority(i.ID, key.Public(), keyPEM, s.now())
	if err != nil {
		return nil, err
	}
	a.State, a.CSRPEM = domain.AuthorityPending, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	a.NotBefore, a.NotAfter = time.UnixMilli(0).UTC(), time.UnixMilli(0).UTC()
	return a, store.CreateAuthorities(ctx, []*domain.Authority{a}, nil)
}

// Complete gives a pending authority the certificate that the offline root signed. text has it first, and
// then the chain up to the root.
func (s *Service) Complete(ctx context.Context, store port.TenantStore, a *domain.Authority, text []byte) error {
	if a.State != domain.AuthorityPending {
		return invalidf("this CA already has a certificate; add another CA to replace it")
	}
	csr, err := chcrypto.ParseCSR(a.CSRPEM)
	if err != nil {
		return fmt.Errorf("the stored CSR of CA %s: %w", a.ID, err)
	}
	cert, chain, err := checkCA(text, csr.PublicKey, s.now())
	if err != nil {
		return err
	}
	setCertificate(a, cert, chain...)
	if err := store.CompleteAuthority(ctx, a); err != nil {
		return err
	}
	a.State = domain.AuthorityReady
	s.publishSoon(ctx, store, a.ID)
	return nil
}

// Import stores an issuing CA that exists already. text has its certificate first, and then the chain up to
// the root.
func (s *Service) Import(ctx context.Context, store port.TenantStore, i *domain.Issuer, text, keyPEM []byte) (*domain.Authority, error) {
	key, err := chcrypto.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, domain.InvalidError(err.Error())
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("the CA's key cannot be encoded")
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}) // without anything else that was in the text
	now := s.now()
	cert, chain, err := checkCA(text, key.Public(), now)
	if err != nil {
		return nil, err
	}
	a, err := newAuthority(i.ID, key.Public(), keyPEM, now)
	if err != nil {
		return nil, err
	}
	a.State = domain.AuthorityReady
	setCertificate(a, cert, chain...)
	if err := store.CreateAuthorities(ctx, []*domain.Authority{a}, nil); err != nil {
		return nil, err
	}
	s.publishSoon(ctx, store, a.ID)
	return a, nil
}

// limits returns who the CA is, and what its own certificate limits it to.
func (a *authority) limits() (subject, issuer string, dns []string, clientOnly bool) {
	u := a.cert.ExtKeyUsage
	clientOnly = len(u) > 0 && !slices.Contains(u, x509.ExtKeyUsageServerAuth) && !slices.Contains(u, x509.ExtKeyUsageAny)
	return a.cert.Subject.String(), a.cert.Issuer.String(), a.cert.PermittedDNSDomains, clientOnly
}
