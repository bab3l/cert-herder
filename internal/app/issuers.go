package app

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/dns"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/instrument"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
	"github.com/bab3l/cert-herder/internal/provider/signing"
	"github.com/bab3l/cert-herder/internal/service/acmesvc"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

// issuers makes the issuer for each order.
type issuers struct {
	cfg    config.ACMEConfig
	stores port.Stores
	// outgoing limits the addresses of ACME CAs.
	outgoing outgoing.Policy
	aws      func(context.Context) (aws.Config, error)
	// signers makes the CA of an internal issuer, by its type. store is that of the issuer's tenant.
	signers map[domain.IssuerType]newSigner
}

type newSigner func(ctx context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error)

func newIssuers(cfg config.ACMEConfig, stores port.Stores) *issuers {
	return &issuers{cfg: cfg, stores: stores, aws: awsOnce(), signers: map[domain.IssuerType]newSigner{}}
}

// awsOnce loads the AWS configuration when it is first needed, so that the service runs without one.
func awsOnce() func(context.Context) (aws.Config, error) {
	var mu sync.Mutex
	var loaded *aws.Config
	return func(ctx context.Context) (aws.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		if loaded == nil {
			cfg, err := awsconfig.LoadDefaultConfig(ctx)
			if err != nil {
				return aws.Config{}, fmt.Errorf("load the AWS configuration: %w", err)
			}
			loaded = &cfg
		}
		return *loaded, nil
	}
}

func (b *issuers) build(ctx context.Context, o acmesvc.Order) (port.Issuer, error) {
	cert := o.Certificate
	store := b.stores.Tenant(cert.TenantID)
	if cert.ProviderKind == domain.ProviderKindInternal {
		signer, err := b.signer(ctx, store, o.Issuer)
		if err != nil {
			return nil, err
		}
		return &signing.Issuer{Signer: signer, KeyType: o.KeyType, Key: o.Key, Usage: o.Usage, Lifetime: o.Lifetime}, nil
	}
	iss := acme.NewIssuer(nil, store.HTTP01Tokens(), store, b.cfg)
	iss.KeyType, iss.Key, iss.Outgoing = o.KeyType, o.Key, b.outgoing
	if cert.TenantID != domain.DefaultTenant {
		// The settings in the environment belong to whoever runs this installation. Other tenants do not get to
		// order at that account's expense, or to give that address to a CA of their choice.
		iss.Email, iss.EABByDir = "", nil
	}
	if o.Issuer != nil {
		c, err := o.Issuer.ACMEConfig()
		if err != nil {
			return nil, err
		}
		iss.Directory, iss.Email, iss.EABByDir = c.DirectoryURL, c.ContactEmail, nil
		if c.EABKeyID != "" {
			iss.EABByDir = map[string]config.EABCredentials{
				c.DirectoryURL: {Kid: c.EABKeyID, HMACKeyBase64: o.Issuer.Secrets[domain.SecretEABHMAC]},
			}
		}
	}
	if o.Issuer == nil && cert.ACMEProvider == domain.ACMECustom {
		chosen, err := acme.Configured(ctx, store)
		if err != nil {
			return nil, err
		}
		if chosen[cert.CustomACMEURL] {
			iss.Directory = cert.CustomACMEURL
		}
	}
	if cert.ChallengeType == domain.ChallengeHTTP01 {
		return iss, nil
	}
	solver, err := b.solver(ctx, store)
	if err != nil {
		return nil, err
	}
	iss.DNS = instrument.DNS01(solver)
	return iss, nil
}

func (b *issuers) signer(ctx context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error) {
	if i == nil || b.signers[i.Type] == nil {
		return nil, errors.New("the issuer is not a CA that signs directly")
	}
	return b.signers[i.Type](ctx, store, i)
}

// solver writes dns-01 records in the tenant's zones as they are now.
func (b *issuers) solver(ctx context.Context, store port.InventoryRepository) (port.DNS01Solver, error) {
	list, err := store.ListDNSZones(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("dns-01 needs a DNS zone that contains the certificate's names, and none is configured")
	}
	zones := make([]dns.Route53Zone, len(list))
	for i, z := range list {
		zones[i] = dns.Route53Zone{Domain: z.Domain, HostedZoneID: z.HostedZoneID, Region: z.Region, RoleARN: z.RoleARN}
	}
	cfg, err := b.aws(ctx)
	if err != nil {
		return nil, err
	}
	return dns.NewRoute53Solver(telemetry.AWS(cfg), zones)
}
