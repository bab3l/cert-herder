// Package signing obtains certificates from CAs that sign at once.
package signing

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/net/idna"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Issuer implements [port.Issuer] with a [port.Signer], for which it makes the private key and CSR.
type Issuer struct {
	Signer port.Signer
	// KeyType is that of new private keys, as in [domain.Profile]. Empty means ec256.
	KeyType string
	// Key is a PEM private key to use instead of a new one.
	Key      []byte
	Usage    domain.Usage
	Lifetime time.Duration
}

var _ port.Issuer = (*Issuer)(nil)

// Issue obtains a certificate with a new private key, unless i.Key is set.
func (i *Issuer) Issue(ctx context.Context, cert *domain.Certificate) (*port.IssuedCertificate, error) {
	names, err := Names(cert)
	if err != nil {
		return nil, err
	}
	var csr []byte
	key := i.Key
	if key == nil {
		csr, key, err = crypto.GenerateCSR(&domain.Certificate{Domains: names}, i.KeyType)
	} else {
		csr, err = crypto.CSRForKey(names, key)
	}
	if err != nil {
		return nil, fmt.Errorf("make a CSR: %w", err)
	}
	signed, err := i.Signer.Sign(ctx, port.SignRequest{CSR: csr, CertificateID: cert.ID, Names: names, Usage: i.Usage, Lifetime: i.Lifetime})
	if err != nil {
		return nil, err
	}
	return &port.IssuedCertificate{CertificatePEM: signed.CertificatePEM, ChainPEM: signed.ChainPEM, PrivateKeyPEM: key}, nil
}

// RenewReplacing is Issue, as these CAs do not need to know what is replaced.
func (i *Issuer) RenewReplacing(ctx context.Context, cert *domain.Certificate, _ []byte) (*port.IssuedCertificate, error) {
	return i.Issue(ctx, cert)
}

// Names returns the certificate's names as they are written in certificates.
func Names(cert *domain.Certificate) ([]string, error) {
	// Older versions accepted names in Unicode, which certificates cannot contain.
	names := make([]string, len(cert.Domains))
	for i, n := range cert.Domains {
		ascii, err := idna.ToASCII(n)
		if err != nil {
			return nil, domain.InvalidError(fmt.Sprintf("%q is not a host name", n))
		}
		names[i] = ascii
	}
	return names, nil
}
