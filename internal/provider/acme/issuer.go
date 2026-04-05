package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"github.com/cert-herder/cert-herder/internal/config"
	cryptox "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// ErrNotConfigured indicates ACME credentials, DNS solver, HTTP store, or account setup is missing.
var ErrNotConfigured = errors.New("acme issuer not fully configured")

// Issuer implements port.Issuer using github.com/go-acme/lego/v4.
type Issuer struct {
	Latest     port.LatestIssuanceReader
	DNS        port.DNS01Solver
	HTTPStore  port.HTTP01TokenStore
	Accounts   port.ACMEAccountRepository
	Passphrase string
	Email      string
	EABByDir   map[string]config.EABCredentials
	UserAgent  string
}

var _ port.Issuer = (*Issuer)(nil)

// NewIssuer builds an ACME issuer. Latest supplies stored keys for renewals; DNS and/or HTTPStore may be nil if unused by any request.
func NewIssuer(latest port.LatestIssuanceReader, dns port.DNS01Solver, http port.HTTP01TokenStore, acct port.ACMEAccountRepository, cfg config.ACMEConfig) *Issuer {
	return &Issuer{
		Latest:     latest,
		DNS:        dns,
		HTTPStore:  http,
		Accounts:   acct,
		Passphrase: cfg.AccountKeyPassphrase,
		Email:      cfg.ContactEmail,
		EABByDir:   cfg.EABByDirectory,
		UserAgent:  cfg.UserAgent,
	}
}

func (i *Issuer) Issue(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	return i.obtain(ctx, req, false)
}

func (i *Issuer) Renew(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	return i.obtain(ctx, req, true)
}

func (i *Issuer) obtain(ctx context.Context, req *domain.CertRequest, renew bool) (*port.IssuedCertificate, error) {
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, fmt.Errorf("expected ACME provider kind")
	}
	if i == nil || i.Accounts == nil {
		return nil, fmt.Errorf("%w: missing account store", ErrNotConfigured)
	}
	if renew && i.Latest == nil {
		return nil, fmt.Errorf("%w: latest issuance reader required for renew", ErrNotConfigured)
	}
	directoryURL, err := DirectoryURL(req.ACMEProvider, req.CustomACMEURL)
	if err != nil {
		return nil, err
	}
	ch := req.ChallengeType
	if ch == "" {
		ch = domain.ChallengeDNS01
	}
	switch ch {
	case domain.ChallengeDNS01:
		if i.DNS == nil {
			return nil, fmt.Errorf("%w: DNS solver required for dns-01", ErrNotConfigured)
		}
	case domain.ChallengeHTTP01:
		if i.HTTPStore == nil {
			return nil, fmt.Errorf("%w: HTTP-01 token store required for http-01", ErrNotConfigured)
		}
	default:
		return nil, fmt.Errorf("unsupported challenge %q", ch)
	}

	eab := i.eabForDirectory(directoryURL)
	eabRowKid := ""
	if eab != nil {
		eabRowKid = eab.Kid
	}

	user, err := i.loadOrCreateUser(ctx, directoryURL, eabRowKid)
	if err != nil {
		return nil, err
	}

	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = directoryURL
	legoCfg.UserAgent = i.UserAgent
	legoCfg.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, err
	}

	if err := i.ensureRegistered(ctx, client, user, directoryURL, eabRowKid, eab); err != nil {
		return nil, err
	}

	switch ch {
	case domain.ChallengeDNS01:
		if err := client.Challenge.SetDNS01Provider(newDNS01Adapter(ctx, i.DNS)); err != nil {
			return nil, err
		}
	case domain.ChallengeHTTP01:
		if err := client.Challenge.SetHTTP01Provider(newHTTP01Adapter(ctx, i.HTTPStore)); err != nil {
			return nil, err
		}
	}

	var certPriv crypto.PrivateKey
	if renew {
		latest, err := i.Latest.GetLatestIssuance(ctx, req.ID)
		if err != nil {
			return nil, err
		}
		if latest == nil || len(latest.PrivateKeyPEM) == 0 {
			return nil, fmt.Errorf("renew: no stored private key for request %s", req.ID)
		}
		certPriv, err = certcrypto.ParsePEMPrivateKey(latest.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("renew: parse private key: %w", err)
		}
	}

	certRes, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains:    req.Domains,
		Bundle:     true,
		PrivateKey: certPriv,
	})
	if err != nil {
		return nil, err
	}

	leafPEM, chainPEM, err := splitLeafChainPEM(certRes.Certificate)
	if err != nil {
		return nil, err
	}
	return &port.IssuedCertificate{
		CertificatePEM: leafPEM,
		ChainPEM:       chainPEM,
		PrivateKeyPEM:  certRes.PrivateKey,
	}, nil
}

func splitLeafChainPEM(bundle []byte) (leaf, chain []byte, err error) {
	certs, err := certcrypto.ParsePEMBundle(bundle)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("empty certificate bundle")
	}
	leaf = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	var cb bytes.Buffer
	for i := 1; i < len(certs); i++ {
		cb.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[i].Raw}))
	}
	return leaf, cb.Bytes(), nil
}

func (i *Issuer) eabForDirectory(dir string) *config.EABCredentials {
	if i.EABByDir == nil {
		return nil
	}
	if e, ok := i.EABByDir[dir]; ok {
		return &e
	}
	tr := strings.TrimRight(dir, "/")
	if e, ok := i.EABByDir[tr]; ok {
		return &e
	}
	return nil
}

func (i *Issuer) loadOrCreateUser(ctx context.Context, directoryURL, eabRowKid string) (*legoUser, error) {
	_, enc, err := i.Accounts.GetACMEAccountKeyEnc(ctx, directoryURL, eabRowKid)
	if err != nil {
		return nil, err
	}
	if len(enc) == 0 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &legoUser{email: i.Email, key: k, registration: nil}, nil
	}
	raw, err := cryptox.DecryptPassphrase(i.Passphrase, enc)
	if err != nil {
		return nil, fmt.Errorf("decrypt acme account: %w", err)
	}
	blob, err := cryptox.UnmarshalACMEAccountBlob(raw)
	if err != nil {
		return nil, err
	}
	key, err := certcrypto.ParsePEMPrivateKey([]byte(blob.PrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse stored account key: %w", err)
	}
	u := &legoUser{email: i.Email, key: key}
	if blob.RegistrationURI != "" {
		u.registration = &registration.Resource{URI: blob.RegistrationURI}
	}
	return u, nil
}

func (i *Issuer) persistUser(ctx context.Context, directoryURL, eabRowKid string, u *legoUser) error {
	pemBytes := certcrypto.PEMEncode(u.key)
	regURI := ""
	if u.registration != nil {
		regURI = u.registration.URI
	}
	raw, err := cryptox.MarshalACMEAccountBlob(string(pemBytes), regURI)
	if err != nil {
		return err
	}
	enc, err := cryptox.EncryptPassphrase(i.Passphrase, raw)
	if err != nil {
		return err
	}
	return i.Accounts.SaveACMEAccountKeyEnc(ctx, directoryURL, eabRowKid, enc)
}

func (i *Issuer) ensureRegistered(ctx context.Context, client *lego.Client, user *legoUser, directoryURL, eabRowKid string, eab *config.EABCredentials) error {
	if user.registration != nil && user.registration.URI != "" {
		return nil
	}
	needEAB := client.GetExternalAccountRequired() || eab != nil
	if needEAB {
		if eab == nil {
			return fmt.Errorf("%w: CA requires EAB; configure CERT_HERDER_ACME_EAB_JSON for %s", ErrNotConfigured, directoryURL)
		}
		reg, err := client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  eab.Kid,
			HmacEncoded:          eab.HMACKeyBase64,
		})
		if err != nil {
			return fmt.Errorf("acme register (eab): %w", err)
		}
		user.registration = reg
		return i.persistUser(ctx, directoryURL, eabRowKid, user)
	}
	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return fmt.Errorf("acme register: %w", err)
	}
	user.registration = reg
	return i.persistUser(ctx, directoryURL, eabRowKid, user)
}
