package ca

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"time"

	chcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
)

func encode(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.Bytes()
}

const maxChain = 10

// parseCertificates reads PEM text that has only certificates.
func parseCertificates(text []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		b, rest := pem.Decode(text)
		if b == nil {
			if strings.TrimSpace(string(rest)) != "" {
				return nil, domain.InvalidError("expected PEM certificates and nothing else")
			}
			return out, nil
		}
		if b.Type != "CERTIFICATE" {
			return nil, domain.InvalidError("expected certificates only, without a private key or anything else")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, domain.InvalidError("a certificate cannot be read: " + err.Error())
		}
		if out = append(out, c); len(out) > maxChain {
			return nil, invalidf("at most %d certificates are allowed", maxChain)
		}
		text = rest
	}
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// checkCA checks the certificate of an issuing CA with the key pub, and returns it with its chain up to the
// root. text has the CA first, and the others in any order.
func checkCA(text []byte, pub crypto.PublicKey, now time.Time) (ca *x509.Certificate, chain []*x509.Certificate, err error) {
	certs, err := parseCertificates(text)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, invalidf("the CA's certificate is missing")
	}
	ca = certs[0]
	if !chcrypto.SameKey(ca.PublicKey, pub) {
		return nil, nil, invalidf("the key does not belong to the first certificate, which must be that of the CA")
	}
	if err := chcrypto.CheckPublicKey(ca.PublicKey); err != nil {
		return nil, nil, invalidf("the CA's key %s", err)
	}
	switch {
	case !ca.BasicConstraintsValid || !ca.IsCA:
		return nil, nil, invalidf("the certificate is not for a CA: it lacks the basic constraint CA:TRUE")
	case selfSigned(ca):
		return nil, nil, invalidf("this is a root. Keep it offline: let cert-herder make a CSR, and sign that with the root")
	case ca.MaxPathLen != 0 || !ca.MaxPathLenZero:
		return nil, nil, invalidf("the CA must be limited to signing certificates that are not CAs, with the basic constraint pathlen:0")
	case ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.KeyUsage&x509.KeyUsageCRLSign == 0:
		return nil, nil, invalidf("the CA must have the key usages keyCertSign and cRLSign")
	case len(ca.SubjectKeyId) == 0:
		return nil, nil, invalidf("the CA's certificate lacks a subject key identifier")
	}
	for c := ca; ; {
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return nil, nil, invalidf("the certificate of %q is valid from %s to %s", c.Subject, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
		}
		if selfSigned(c) {
			break
		}
		var parent *x509.Certificate
		for _, p := range certs[1:] {
			// This also checks that p is a CA that may sign certificates.
			if bytes.Equal(p.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(p) == nil {
				parent = p
			}
		}
		if parent == nil || len(chain) == len(certs) {
			return nil, nil, invalidf("the chain must go up to the self-signed root, but a CA certificate that signed %q is missing", c.Subject)
		}
		// Below parent there are the certificates in the chain so far, the CA, and those that it signs.
		if below := len(chain) + 1; parent.MaxPathLen >= 0 && (parent.MaxPathLen > 0 || parent.MaxPathLenZero) && parent.MaxPathLen < below {
			return nil, nil, invalidf("%q allows only %d CAs below it, but there are %d", parent.Subject, parent.MaxPathLen, below)
		}
		chain = append(chain, parent)
		c = parent
	}
	// Verified as a whole too, for what the checks above do not cover, such as critical extensions.
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	for _, c := range chain[:len(chain)-1] {
		between.AddCert(c)
	}
	if _, err := ca.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, nil, invalidf("the CA's certificate cannot be verified: %s", err)
	}
	return ca, chain, nil
}
