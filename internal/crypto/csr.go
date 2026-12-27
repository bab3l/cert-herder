package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// GenerateCSR builds a PEM CSR for the given domains and key algorithm.
func GenerateCSR(cert *domain.Certificate, keyType string) (csrPEM, keyPEM []byte, err error) {
	if len(cert.Domains) == 0 {
		return nil, nil, fmt.Errorf("at least one domain is required")
	}
	keyType = strings.ToLower(strings.TrimSpace(keyType))
	if keyType == "" {
		keyType = "ec256"
	}

	var priv any
	switch keyType {
	case "ec256":
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, nil, e
		}
		priv = k
		keyPEM, err = marshalECPrivateKey(k)
	case "ec384":
		k, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if e != nil {
			return nil, nil, e
		}
		priv = k
		keyPEM, err = marshalECPrivateKey(k)
	case "rsa2048":
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			return nil, nil, e
		}
		priv = k
		keyPEM = marshalRSAPrivateKey(k)
	default:
		return nil, nil, fmt.Errorf("unsupported key type %q", keyType)
	}
	if err != nil {
		return nil, nil, err
	}

	tpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: cert.Domains[0],
		},
		DNSNames:    slices.DeleteFunc(slices.Clone(cert.Domains), func(d string) bool { return net.ParseIP(d) != nil }),
		IPAddresses: parseIPs(cert.Domains),
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tpl, priv)
	if err != nil {
		return nil, nil, err
	}
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return csrPEM, keyPEM, nil
}

func parseIPs(domains []string) []net.IP {
	var ips []net.IP
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}
