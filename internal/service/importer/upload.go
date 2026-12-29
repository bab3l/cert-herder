package importer

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// Upload is a new version of a certificate, in PEM or as files of any kind that [certimport] reads.
type Upload struct {
	Files       []certimport.Input
	Passwords   certimport.Passwords
	Certificate []byte // may include the chain and the key
	Chain       []byte
	PrivateKey  []byte // may be empty; see [Service.Upload]
	KeyExposed  *bool  // nil if unknown; see [exposed]
	// Force accepts a certificate that is older than the current version, is not valid now, or lacks a
	// private key although one was expected.
	Force bool
}

// Uploaded is the outcome of an upload.
type Uploaded struct {
	Version domain.CertificateVersion
	// Existing means that this was the current version already, so nothing was stored.
	Existing bool
	Findings []certimport.Finding
}

// Upload stores a new version of a manual certificate.
//
// The certificate must be valid for each of cert's domains, by the name itself or a wildcard. CAs often add
// names, such as www; these are accepted if the consumer and profile permit them.
//
// Without a private key, the one made with the last CSR is used if it fits, or else that of the current
// version, as some CAs renew certificates for the same key.
func (s *Service) Upload(ctx context.Context, caller Caller, cert *domain.Certificate, up Upload) (*Uploaded, error) {
	if cert.ProviderKind != domain.ProviderKindManual {
		return nil, manual.ErrNotManual
	}
	latest, err := caller.Store.GetLatestVersion(ctx, cert.ID)
	if err != nil {
		return nil, err
	}
	c, err := s.parseUpload(ctx, caller, up, nil)
	if err != nil {
		return nil, err
	}
	if err := checkNames(ctx, caller, cert, c.Names); err != nil {
		return nil, err
	}
	keySource, keyExpected := "upload", false
	if !c.HasKey {
		if c, keySource, keyExpected, err = s.findKey(ctx, caller, cert, latest, up, c); err != nil {
			return nil, err
		}
	}
	keyExposed, err := exposed(ctx, caller.Store, c, up.KeyExposed, cert)
	if err != nil {
		return nil, err
	}
	if latest != nil && latest.Fingerprint == c.Fingerprint && (latest.HasPrivateKey || !c.HasKey) && keyExposed == cert.KeyExposed {
		if caller.Resumed {
			s.logStored(ctx, caller, domain.AuditManualUpload, cert, latest, map[string]string{})
		}
		return &Uploaded{Version: *latest, Existing: true, Findings: c.Findings}, nil
	}
	if !up.Force {
		if err := checkUsable(c, latest, keyExpected, time.Now()); err != nil {
			return nil, err
		}
	}
	v, err := newVersion(c)
	if err != nil {
		return nil, err
	}
	sequence := int64(0)
	if latest != nil {
		sequence = latest.Sequence
	}
	changed := *cert
	changed.Status, changed.KeyExposed = domain.StatusIssued, keyExposed
	if err := caller.Store.AddVersion(ctx, &changed, v, sequence); err != nil {
		return nil, err
	}
	details := map[string]string{"private_key_from": keySource}
	if up.Force {
		details["forced"] = "true"
	}
	telemetry.Imported(ctx, "uploaded")
	s.stored(ctx, caller, domain.AuditManualUpload, &changed, v, details)
	return &Uploaded{Version: *v, Findings: c.Findings}, nil
}

// parseUpload returns the one certificate in the upload. A key given separately replaces the uploaded one.
func (s *Service) parseUpload(ctx context.Context, caller Caller, up Upload, key []byte) (*certimport.Certificate, error) {
	if key == nil {
		key = up.PrivateKey
	}
	inputs := slices.Clone(up.Files)
	if len(up.Files) == 0 {
		inputs = append(inputs, certimport.NewInput("certificate_pem", up.Certificate))
	} else if len(up.Certificate) > 0 {
		return nil, domain.InvalidError("send either certificate_pem or files")
	}
	for name, data := range map[string][]byte{"chain_pem": up.Chain, "private_key_pem": key} {
		if len(data) > 0 {
			inputs = append(inputs, certimport.NewInput(name, data))
		}
	}
	report, err := s.parse(ctx, caller, up.Passwords, inputs...)
	if err != nil {
		return nil, err
	}
	for _, f := range report.Files {
		for _, finding := range f.Findings {
			if finding.Severity == certimport.Error {
				return nil, domain.InvalidError(f.Path + ": " + finding.Message)
			}
		}
		if f.Path == "private_key_pem" && f.Keys == 0 {
			return nil, domain.InvalidError("private_key_pem contains no private key")
		}
		if f.Path == "chain_pem" && f.Certificates == 0 {
			return nil, domain.InvalidError("chain_pem contains no certificate")
		}
	}
	switch {
	case report.Truncated:
		return nil, domain.InvalidError("the upload contains too much")
	case report.IgnoredFiles > 0 && len(up.Files) > 0:
		return nil, domain.InvalidError("one of the files contains neither a certificate nor a private key")
	case report.IgnoredFiles > 0:
		return nil, domain.InvalidError("certificate_pem, chain_pem and private_key_pem must contain PEM text")
	case len(report.Certificates) != 1:
		return nil, domain.InvalidError("the upload must contain exactly one server or client certificate, besides those of its chain")
	case len(report.Keys) > 0:
		return nil, domain.InvalidError("the private key does not belong to the certificate")
	}
	c := &report.Certificates[0]
	if len(report.CAs) > 0 && c.ChainStatus == certimport.ChainMissing {
		return nil, domain.InvalidError("the chain does not belong to the certificate: its issuer is " + c.Issuer)
	}
	return c, nil
}

// findKey looks for a stored key that fits. Expected means that there should have been one.
func (s *Service) findKey(ctx context.Context, caller Caller, cert *domain.Certificate, latest *domain.CertificateVersion, up Upload, c *certimport.Certificate) (found *certimport.Certificate, source string, expected bool, err error) {
	csr, key, err := caller.Store.GetCSRKey(ctx, cert.ID)
	if err != nil {
		return nil, "", false, err
	}
	if csr != nil && sameRequestKey(csr, c.CertificatePEM()) {
		found, err = s.parseUpload(ctx, caller, up, key)
		return found, "csr", true, err
	}
	if latest == nil || !latest.HasPrivateKey {
		return c, "none", csr != nil, nil
	}
	if !sameKey(c.CertificatePEM(), latest.LeafPEM) {
		return c, "none", true, nil
	}
	if key, err = caller.Store.GetVersionKey(ctx, cert.ID, latest.ID); err != nil {
		return nil, "", false, err
	}
	found, err = s.parseUpload(ctx, caller, up, key)
	return found, "previous version", true, err
}

func sameRequestKey(csr, leaf []byte) bool {
	b, _ := pem.Decode(csr)
	x := parseLeaf(leaf)
	if b == nil || x == nil {
		return false
	}
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return false
	}
	pub, ok := req.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(x.PublicKey)
}

func checkNames(ctx context.Context, caller Caller, cert *domain.Certificate, names []string) error {
	var missing []string
	for _, d := range cert.Domains {
		if !covered(d, names) {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		return domain.InvalidError("the certificate is not valid for " + strings.Join(missing, ", "))
	}
	actual := *cert
	actual.Domains = names
	return acmesvc.CheckPolicy(ctx, caller.Store, &actual)
}

// covered reports whether one of the names is the domain, or a wildcard that includes it.
func covered(d string, names []string) bool {
	d = canonical(d)
	_, parent, _ := strings.Cut(d, ".")
	for _, n := range names {
		n = canonical(n)
		if n == d || (n == "*."+parent && !strings.HasPrefix(d, "*.")) {
			return true
		}
	}
	return false
}

func checkUsable(c *certimport.Certificate, latest *domain.CertificateVersion, keyExpected bool, now time.Time) error {
	refuse := func(why string) error { return domain.InvalidError(why + "; set force to store it anyway") }
	switch {
	case now.After(c.NotAfter):
		return refuse("the certificate has expired")
	case now.Before(c.NotBefore):
		return refuse("the certificate is not valid yet")
	case latest != nil && (c.NotBefore.Before(latest.NotBefore) || c.NotBefore.Equal(latest.NotBefore) && c.NotAfter.Before(latest.NotAfter)):
		return refuse("the certificate is older than the current version")
	case keyExpected && !c.HasKey:
		return refuse("no private key was sent, and neither that of the last CSR nor that of the current version belongs to the certificate")
	}
	return nil
}
