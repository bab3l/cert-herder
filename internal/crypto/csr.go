package crypto

import (
	"crypto"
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

	var priv crypto.Signer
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

	csrPEM, err = createCSR(cert.Domains, priv)
	return csrPEM, keyPEM, err
}

// CSRForKey builds a PEM CSR for the given names with an existing PEM private key.
func CSRForKey(names []string, keyPEM []byte) ([]byte, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("at least one name is required")
	}
	key, err := ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	return createCSR(names, key)
}

// maxCommonName is the most characters that X.520 permits.
const maxCommonName = 64

// CommonName returns the first name if it can be a certificate's common name, or "".
func CommonName(names []string) string {
	if len(names[0]) > maxCommonName {
		return ""
	}
	return names[0]
}

func createCSR(names []string, key crypto.Signer) ([]byte, error) {
	tpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: CommonName(names)},
		DNSNames:    slices.DeleteFunc(slices.Clone(names), func(d string) bool { return net.ParseIP(d) != nil }),
		IPAddresses: parseIPs(names),
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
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
