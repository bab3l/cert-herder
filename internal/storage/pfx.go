package storage

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

// pfxIterations is far more than the 2048 of the library, but .NET refuses files with more than 300,000 for one key
// or 600,000 in total, and each file has three.
const pfxIterations = 100_000

// EncodePFX builds a password-protected PKCS#12 file of the key, the certificate and its chain. The legacy
// encoding is for old Windows and Java versions and protects the content only weakly.
func EncodePFX(certPEM, chainPEM, keyPEM []byte, password string, legacy bool) ([]byte, error) {
	encoder := pkcs12.Modern
	if legacy {
		encoder = pkcs12.LegacyDES
	}
	return encodePFX(encoder.WithIterations(pfxIterations), certPEM, chainPEM, keyPEM, password)
}

// PEMToPFXBase64 builds a password-protected PKCS#12 bundle as base64 text.
func PEMToPFXBase64(certPEM, chainPEM, keyPEM []byte, password string) (string, error) {
	pfxBytes, err := encodePFX(pkcs12.Legacy, certPEM, chainPEM, keyPEM, password)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pfxBytes), nil
}

func encodePFX(encoder *pkcs12.Encoder, certPEM, chainPEM, keyPEM []byte, password string) ([]byte, error) {
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	if len(chainPEM) > 0 {
		chain, err = parseCertsPEM(chainPEM)
		if err != nil {
			return nil, err
		}
	}
	key, err := parseAnyPrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	return encoder.Encode(key, cert, chain, password)
}

func parseCertPEM(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseCertsPEM(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func parseAnyPrivateKey(b []byte) (any, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no private key PEM")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		switch kk := k.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
			return kk, nil
		default:
			return nil, fmt.Errorf("unsupported private key type %T", k)
		}
	default:
		return nil, fmt.Errorf("unexpected PEM type %s", block.Type)
	}
}
