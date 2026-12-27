package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	DNS       port.DNS01Solver
	HTTPStore port.HTTP01TokenStore
	Accounts  port.ACMEAccountRepository
	Email     string
	EABByDir  map[string]config.EABCredentials
	UserAgent string
	// Directory, if set, is used instead of the one that the certificate names.
	Directory string
	// KeyType is that of new private keys, as in [domain.Profile]. Empty means ec256.
	KeyType string
	// Key is a PEM private key to use instead of a new one.
	Key []byte
}

var _ port.Issuer = (*Issuer)(nil)

// NewIssuer builds an ACME issuer. DNS and/or HTTPStore may be nil if unused by any request.
func NewIssuer(dns port.DNS01Solver, http port.HTTP01TokenStore, acct port.ACMEAccountRepository, cfg config.ACMEConfig) *Issuer {
	return &Issuer{
		DNS:       dns,
		HTTPStore: http,
		Accounts:  acct,
		Email:     cfg.ContactEmail,
		EABByDir:  cfg.EABByDirectory,
		UserAgent: cfg.UserAgent,
	}
}

// Issue obtains a certificate with a new private key, unless i.Key is set.
func (i *Issuer) Issue(ctx context.Context, req *domain.Certificate) (*port.IssuedCertificate, error) {
	return i.obtain(ctx, req, "")
}

// RenewReplacing is Issue, and also tells the CA which certificate the new one replaces. CAs may
// exempt such orders from rate limits.
func (i *Issuer) RenewReplacing(ctx context.Context, req *domain.Certificate, leafPEM []byte) (*port.IssuedCertificate, error) {
	id, err := certID(leafPEM)
	if err != nil {
		slog.Warn("renewing without naming the certificate being replaced", "error", err)
	}
	return i.obtain(ctx, req, id)
}

// obtain stops soon after ctx ends, unless the names are already validated. From then on the CA
// may issue at any moment, so the order gets finishTimeout to complete, whatever happens to ctx.
func (i *Issuer) obtain(ctx context.Context, req *domain.Certificate, replaces string) (*port.IssuedCertificate, error) {
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, fmt.Errorf("expected ACME provider kind")
	}
	if i == nil || i.Accounts == nil {
		return nil, fmt.Errorf("%w: missing account store", ErrNotConfigured)
	}
	directoryURL := i.Directory
	if directoryURL == "" {
		var err error
		if directoryURL, err = DirectoryURL(req.ACMEProvider, req.CustomACMEURL); err != nil {
			return nil, jobs.Permanent(err)
		}
	}
	key, keyType, err := i.certificateKey()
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

	certRes, err := i.order(ctx, certificate.ObtainRequest{Domains: req.Domains, PrivateKey: key, Bundle: true, ReplacesCertID: replaces},
		keyType, directoryURL, user, eab, challenge.Type(ch), answer)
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
		DirectoryURL:   directoryURL,
	}, nil
}

// certificateKey returns the private key to use again, or nil and the type of the new key to make.
func (i *Issuer) certificateKey() (crypto.PrivateKey, certcrypto.KeyType, error) {
	if i.Key != nil {
		key, err := certcrypto.ParsePEMPrivateKey(i.Key)
		if err != nil {
			return nil, "", errors.New("the private key to use again cannot be read")
		}
		switch key.(type) {
		case *ecdsa.PrivateKey, *rsa.PrivateKey:
			return key, "", nil
		}
		return nil, "", errors.New("the private key to use again is neither RSA nor ECDSA, which ACME CAs require")
	}
	switch i.KeyType {
	case "", "ec256":
		return nil, certcrypto.EC256, nil
	case "ec384":
		return nil, certcrypto.EC384, nil
	case "rsa2048":
		return nil, certcrypto.RSA2048, nil
	}
	return nil, "", fmt.Errorf("unsupported key type %q", i.KeyType)
}

func (i *Issuer) order(ctx context.Context, r certificate.ObtainRequest, keyType certcrypto.KeyType, directoryURL string, user *legoUser,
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
		KeyType: keyType,
		Timeout: finishTimeout * 3 / 4,
	})
	res, err := certifier.Obtain(r)
	// The CA can refuse to link the certificates, for example if another account ordered the old
	// one. That must not prevent renewal. lego handles only "already replaced".
	var problem *legoacme.ProblemDetails
	var limited *legoacme.RateLimitedError
	if err != nil && r.ReplacesCertID != "" && !s.started && errors.As(err, &problem) && !errors.As(err, &limited) {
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
		return i.newUser()
	}
	blob, err := cryptox.UnmarshalACMEAccountBlob(enc)
	if err != nil {
		return nil, err
	}
	key, err := certcrypto.ParsePEMPrivateKey([]byte(blob.PrivateKeyPEM))
	if err != nil {
		// Older versions could encrypt the key with a passphrase, which is no longer supported.
		slog.WarnContext(ctx, "stored ACME account key is unreadable; registering a new account", "directory", directoryURL)
		return i.newUser()
	}
	u := &legoUser{email: i.Email, key: key}
	if blob.RegistrationURI != "" {
		u.registration = &registration.Resource{URI: blob.RegistrationURI}
	}
	return u, nil
}

func (i *Issuer) newUser() (*legoUser, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &legoUser{email: i.Email, key: k}, nil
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
	return i.Accounts.SaveACMEAccountKeyEnc(ctx, directoryURL, eabRowKid, raw)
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
		return jobs.Permanent(fmt.Errorf("%w: %s requires external account binding; set eab_key_id and the secret eab_hmac of a configured issuer",
			ErrNotConfigured, directoryURL))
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
	if err := i.persistUser(sctx, directoryURL, eabRowKid, user); err != nil && !errors.Is(err, port.ErrExists) {
		return err
	}
	// If another order has just stored an account of its own, this one still works for this order.
	return nil
}
