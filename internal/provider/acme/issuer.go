package acme

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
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

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/telemetry"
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
	// Directory, if set, is used instead of the one that the certificate names, and was chosen by an administrator.
	Directory string
	// Outgoing limits the addresses of CAs.
	Outgoing outgoing.Policy

	finish time.Duration // instead of finishTimeout, for tests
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
		slog.WarnContext(ctx, "renewing without naming the certificate being replaced", "error", err)
	}
	return i.obtain(ctx, req, id)
}

// obtain stops soon after ctx ends, unless the names are already validated. From then on the CA
// may issue at any moment, so the order gets finishTimeout to complete, even if ctx ends. Only the loss of the
// certificate's lock still stops it, because another worker may order now.
func (i *Issuer) obtain(ctx context.Context, req *domain.Certificate, replaces string) (*port.IssuedCertificate, error) {
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, fmt.Errorf("expected ACME provider kind")
	}
	if i == nil || i.Accounts == nil {
		return nil, fmt.Errorf("%w: missing account store", ErrNotConfigured)
	}
	directoryURL, custom := i.Directory, false
	if directoryURL == "" {
		var err error
		custom = req.ACMEProvider == domain.ACMECustom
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

	certRes, err := i.order(ctx, certificate.ObtainRequest{Domains: req.Domains, PrivateKey: key, Bundle: true, ReplacesCertID: replaces},
		keyType, accountID{req.TenantID, directoryURL, i.eabKeyID(directoryURL)}, challenge.Type(ch), answer, custom)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("issuance stopped: %w (%w)", context.Cause(ctx), err)
		}
		return nil, err
	}

	leafPEM, chainPEM, err := splitLeafChainPEM(certRes.Certificate)
	if err != nil {
		return nil, explain(err, custom)
	}
	return &port.IssuedCertificate{
		CertificatePEM: leafPEM,
		ChainPEM:       chainPEM,
		PrivateKeyPEM:  certRes.PrivateKey,
		DirectoryURL:   directoryURL,
	}, nil
}

// check says which addresses a CA may have. custom is for one that a certificate names itself.
func (i *Issuer) check(custom bool) outgoing.Check {
	if custom {
		return i.Outgoing.CustomCA
	}
	return i.Outgoing.Configured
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

func (i *Issuer) order(ctx context.Context, r certificate.ObtainRequest, keyType certcrypto.KeyType, account accountID,
	kind challenge.Type, answer responder, custom bool,
) (res *certificate.Resource, err error) {
	finish := cmp.Or(i.finish, finishTimeout)
	httpCtx, stopHTTP := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopHTTP(nil)
	detach := context.AfterFunc(ctx, func() { stopHTTP(context.Cause(ctx)) })
	defer detach()

	client := newHTTPClient(httpCtx, i.check(custom), len(r.Domains))
	defer func() { err = explain(err, custom) }()
	connect := func(unknown string) (*api.Core, string, error) {
		cctx, end := telemetry.Start(ctx, "acme.account")
		core, uri, err := i.connect(cctx, client, account, unknown)
		end(err)
		return core, uri, err
	}
	// obtain reports whether it got as far as answering challenges.
	obtain := func(core *api.Core) (*certificate.Resource, bool, error) {
		s := &solver{ctx: ctx, core: core, names: r.Domains, kind: kind, responder: answer, validated: func() error {
			if !detach() {
				return context.Cause(ctx)
			}
			t := time.AfterFunc(finish, func() { stopHTTP(errors.New("the CA took too long to issue the certificate")) })
			context.AfterFunc(httpCtx, func() { t.Stop() })
			lock := port.LockContext(ctx)
			context.AfterFunc(lock, func() {
				if cause := context.Cause(lock); errors.Is(cause, port.ErrLockLost) {
					stopHTTP(cause)
				}
			})
			return nil
		}}
		certifier := certificate.NewCertifier(core, s, certificate.CertifierOptions{
			KeyType: keyType,
			Timeout: finish * 3 / 4,
		})
		order := func() (*certificate.Resource, error) {
			// The solver ends this span, and starts one for what comes after it.
			_, s.end = telemetry.Start(ctx, "acme.order")
			res, err := certifier.Obtain(r)
			s.end(err)
			return res, s.redact(err)
		}
		res, err := order()
		// The CA can refuse to link the certificates, for example if another account ordered the old
		// one. That must not prevent renewal. lego handles only "already replaced".
		var problem *legoacme.ProblemDetails
		var limited *legoacme.RateLimitedError
		if err != nil && r.ReplacesCertID != "" && !s.started && errors.As(err, &problem) && !errors.As(err, &limited) &&
			problem.Type != accountDoesNotExist {
			slog.WarnContext(ctx, "the CA refused an order naming the certificate it replaces; ordering without", "error", err)
			r.ReplacesCertID = ""
			res, err = order()
		}
		return res, s.started, err
	}

	core, uri, err := connect("")
	if err != nil {
		return nil, err
	}
	var started bool
	res, started, err = obtain(core)
	var problem *legoacme.ProblemDetails
	if !started && errors.As(err, &problem) && problem.Type == accountDoesNotExist {
		slog.WarnContext(ctx, "the CA no longer knows the account; registering again", "tenant_id", account.tenant, "directory", account.directory)
		if core, _, err = connect(uri); err != nil {
			return nil, err
		}
		res, _, err = obtain(core)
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

func (i *Issuer) eabKeyID(dir string) string {
	if eab := i.eabForDirectory(dir); eab != nil {
		return eab.Kid
	}
	return ""
}
