package storage

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

// PEMToPFXBase64 builds a password-protected PKCS#12 bundle as base64 text.
func PEMToPFXBase64(certPEM, chainPEM, keyPEM []byte, password string) (string, error) {
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return "", err
	}
	var chain []*x509.Certificate
	if len(chainPEM) > 0 {
		chain, err = parseCertsPEM(chainPEM)
		if err != nil {
			return "", err
		}
	}
	key, err := parseAnyPrivateKey(keyPEM)
	if err != nil {
		return "", err
	}
	pfxBytes, err := pkcs12.Legacy.Encode(key, cert, chain, password)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pfxBytes), nil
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
		case *rsa.PrivateKey, *ecdsa.PrivateKey:
			return kk, nil
		default:
			return nil, fmt.Errorf("unsupported private key type %T", k)
		}
	default:
		return nil, fmt.Errorf("unexpected PEM type %s", block.Type)
	}
}
