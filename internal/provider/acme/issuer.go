package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/registration"

	"github.com/cert-herder/cert-herder/internal/config"
	cryptox "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	// finishTimeout limits finalizing the order and downloading the certificate.
	finishTimeout = 2 * time.Minute
	saveTimeout   = 30 * time.Second
)

// ErrNotConfigured indicates ACME credentials, DNS solver, HTTP store, or account setup is missing.
var ErrNotConfigured = errors.New("acme issuer not fully configured")

// Issuer implements port.Issuer using github.com/go-acme/lego/v4.
type Issuer struct {
	DNS        port.DNS01Solver
	HTTPStore  port.HTTP01TokenStore
	Accounts   port.ACMEAccountRepository
	Passphrase string
	Email      string
	EABByDir   map[string]config.EABCredentials
	UserAgent  string
}

var _ port.Issuer = (*Issuer)(nil)

// NewIssuer builds an ACME issuer. DNS and/or HTTPStore may be nil if unused by any request.
func NewIssuer(dns port.DNS01Solver, http port.HTTP01TokenStore, acct port.ACMEAccountRepository, cfg config.ACMEConfig) *Issuer {
	return &Issuer{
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
	return i.obtain(ctx, req, "")
}

// Renew obtains a replacement with a new private key, so an exposed key does not outlive its certificate.
func (i *Issuer) Renew(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	return i.obtain(ctx, req, "")
}

// RenewReplacing is Renew, and also tells the CA which certificate the new one replaces. CAs may
// exempt such orders from rate limits.
func (i *Issuer) RenewReplacing(ctx context.Context, req *domain.CertRequest, leafPEM []byte) (*port.IssuedCertificate, error) {
	id, err := certID(leafPEM)
	if err != nil {
		slog.Warn("renewing without naming the certificate being replaced", "error", err)
	}
	return i.obtain(ctx, req, id)
}

// obtain stops soon after ctx ends, unless the names are already validated. From then on the CA
// may issue at any moment, so the order gets finishTimeout to complete, whatever happens to ctx.
func (i *Issuer) obtain(ctx context.Context, req *domain.CertRequest, replaces string) (*port.IssuedCertificate, error) {
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, fmt.Errorf("expected ACME provider kind")
	}
	if i == nil || i.Accounts == nil {
		return nil, fmt.Errorf("%w: missing account store", ErrNotConfigured)
	}
	directoryURL, err := DirectoryURL(req.ACMEProvider, req.CustomACMEURL)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	ch := req.ChallengeType
	if ch == "" {
		ch = domain.ChallengeDNS01
	}
	var answer responder
	switch ch {
	case domain.ChallengeDNS01:
		if i.DNS == nil {
			return nil, fmt.Errorf("%w: DNS solver required for dns-01", ErrNotConfigured)
		}
		answer = dnsResponder{i.DNS}
	case domain.ChallengeHTTP01:
		if i.HTTPStore == nil {
			return nil, fmt.Errorf("%w: HTTP-01 token store required for http-01", ErrNotConfigured)
		}
		answer = httpResponder{i.HTTPStore}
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

	certRes, err := i.order(ctx, req.Domains, replaces, directoryURL, user, eab, challenge.Type(ch), answer)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("issuance stopped: %w (%w)", context.Cause(ctx), err)
		}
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

func (i *Issuer) order(ctx context.Context, domains []string, replaces, directoryURL string, user *legoUser,
	eab *config.EABCredentials, kind challenge.Type, answer responder,
) (*certificate.Resource, error) {
	httpCtx, stopHTTP := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopHTTP(nil)
	detach := context.AfterFunc(ctx, func() { stopHTTP(context.Cause(ctx)) })
	defer detach()

	kid := ""
	if user.registration != nil {
		kid = user.registration.URI
	}
	core, err := api.New(newHTTPClient(httpCtx), i.UserAgent, directoryURL, kid, user.key)
	if err != nil {
		return nil, err
	}
	if err := i.ensureRegistered(ctx, core, user, directoryURL, eab); err != nil {
		return nil, err
	}

	s := &solver{ctx: ctx, core: core, kind: kind, responder: answer, validated: func() error {
		if !detach() {
			return context.Cause(ctx)
		}
		t := time.AfterFunc(finishTimeout, func() { stopHTTP(errors.New("the CA took too long to issue the certificate")) })
		context.AfterFunc(httpCtx, func() { t.Stop() })
		return nil
	}}
	certifier := certificate.NewCertifier(core, s, certificate.CertifierOptions{
		KeyType: certcrypto.EC256,
		Timeout: finishTimeout * 3 / 4,
	})
	r := certificate.ObtainRequest{Domains: domains, Bundle: true, ReplacesCertID: replaces}
	res, err := certifier.Obtain(r)
	// The CA can refuse to link the certificates, for example if another account ordered the old
	// one. That must not prevent renewal. lego handles only "already replaced".
	var problem *legoacme.ProblemDetails
	var limited *legoacme.RateLimitedError
	if err != nil && replaces != "" && !s.started && errors.As(err, &problem) && !errors.As(err, &limited) {
		slog.Warn("the CA refused an order naming the certificate it replaces; ordering without", "error", err)
		r.ReplacesCertID = ""
		res, err = certifier.Obtain(r)
	}
	return res, err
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

func (i *Issuer) ensureRegistered(ctx context.Context, core *api.Core, user *legoUser, directoryURL string, eab *config.EABCredentials) error {
	if user.registration != nil && user.registration.URI != "" {
		return nil
	}
	registrar := registration.NewRegistrar(core, user)
	var reg *registration.Resource
	var err error
	eabRowKid := ""
	switch {
	case eab != nil:
		eabRowKid = eab.Kid
		reg, err = registrar.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  eab.Kid,
			HmacEncoded:          eab.HMACKeyBase64,
		})
	case core.GetDirectory().Meta.ExternalAccountRequired:
		return fmt.Errorf("%w: CA requires EAB; configure CERT_HERDER_ACME_EAB_JSON for %s", ErrNotConfigured, directoryURL)
	default:
		reg, err = registrar.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return fmt.Errorf("acme register: %w", err)
	}
	user.registration = reg
	// The CA has the account now, so keep its key even if ctx has just ended.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	return i.persistUser(sctx, directoryURL, eabRowKid, user)
}
