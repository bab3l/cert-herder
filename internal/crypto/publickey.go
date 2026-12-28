package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// ParseCSR reads one PEM CSR, and checks its signature and the strength of its key.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	b, rest := pem.Decode(csrPEM)
	if b == nil || (b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST") || strings.TrimSpace(string(rest)) != "" {
		return nil, domain.InvalidError("the CSR must be one PEM block of the type CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, domain.InvalidError("the CSR cannot be read")
	}
	if err := CheckPublicKey(csr.PublicKey); err != nil {
		return nil, domain.InvalidError("the CSR's key " + err.Error())
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, domain.InvalidError("the CSR's signature is wrong")
	}
	return csr, nil
}

type weakKey string

func (w weakKey) Error() string { return string(w) }

// CheckPublicKey refuses keys that are weak, or that much software does not support. The error completes a
// sentence that begins with the key.
func CheckPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 || n > 8192 {
			return weakKey("must have 2048 to 8192 bits if it is RSA")
		}
		return nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		}
		return weakKey("must use the curve P-256, P-384 or P-521 if it is ECDSA")
	case ed25519.PublicKey:
		return nil
	}
	return weakKey("must be RSA, ECDSA or Ed25519")
}

// CheckKeyStrength refuses a key that is weaker than those that [GenerateKey] makes for the type. The error
// completes a sentence like that of [CheckPublicKey], which must have accepted the key.
func CheckKeyStrength(pub crypto.PublicKey, keyType string) error {
	want, known := map[string]int{"ec256": 128, "ec384": 192, "rsa2048": 112}[keyType]
	if known && strength(pub) >= want {
		return nil
	}
	return weakKey(fmt.Sprintf("is weaker than %s, which the profile asks for", keyType))
}

// strength is the security strength in bits, as in NIST SP 800-57 part 1, table 2.
func strength(pub crypto.PublicKey) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		switch n := k.N.BitLen(); {
		case n >= 7680:
			return 192
		case n >= 3072:
			return 128
		case n >= 2048:
			return 112
		}
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize / 2
	case ed25519.PublicKey:
		return 128
	}
	return 0
}

// SameKey reports whether two public keys are equal.
func SameKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// PublicKeyHash returns the lower-case hex SHA-256 of the key in its usual encoding.
func PublicKeyHash(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// CertificateKeyHash is [PublicKeyHash] for the key of a PEM certificate, or "" if that cannot be read.
func CertificateKeyHash(certPEM []byte) string {
	k := certificateKey(certPEM)
	if k == nil {
		return ""
	}
	hash, err := PublicKeyHash(k)
	if err != nil {
		return ""
	}
	return hash
}

// SameCertificateKey reports whether two PEM certificates are for the same key.
func SameCertificateKey(a, b []byte) bool {
	k := certificateKey(a)
	return k != nil && CertificateHasKey(b, k)
}

// CertificateHasKey reports whether the PEM certificate is for the public key.
func CertificateHasKey(certPEM []byte, pub crypto.PublicKey) bool {
	k := certificateKey(certPEM)
	return k != nil && SameKey(k, pub)
}

func certificateKey(certPEM []byte) crypto.PublicKey {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c.PublicKey
}
