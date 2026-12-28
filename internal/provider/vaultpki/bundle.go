package vaultpki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// maxIssuers bounds the requests for one trust bundle.
const maxIssuers = 50

// caResponse is the answer of cert/ca_chain, cert/ca and issuer/:id/json. Their ca_chain differs in type.
type caResponse struct {
	Certificate string `json:"certificate"`
	CAChain     any    `json:"ca_chain"`
}

func (r caResponse) pems() []string {
	out := []string{r.Certificate}
	switch c := r.CAChain.(type) {
	case string:
		out = append(out, c)
	case []any:
		for _, v := range c {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// TrustBundle returns the CA certificates of every issuer in the mount that has not expired, roots first. A root
// that was never put in the mount is missing.
func (s *signer) TrustBundle(ctx context.Context) ([]byte, error) {
	var res caResponse
	if err := s.do(ctx, http.MethodGet, s.mount+"/cert/ca_chain", nil, &res); err != nil {
		return nil, s.explain(err, "cert/ca_chain")
	}
	pems := res.pems()

	// These need no policy, but something in between may still refuse them.
	var list struct{ Keys []string }
	err := s.do(ctx, "LIST", s.mount+"/issuers", nil, &list)
	if err != nil && !errors.Is(err, port.ErrRejected) {
		return nil, s.explain(err, "issuers")
	}
	for _, id := range list.Keys[:min(len(list.Keys), maxIssuers)] {
		var one caResponse
		if err := s.do(ctx, http.MethodGet, s.mount+"/issuer/"+id+"/json", nil, &one); err != nil {
			return nil, s.explain(err, "issuer/"+id+"/json")
		}
		pems = append(pems, one.pems()...)
	}

	certs, err := parseAll(pems...)
	if err == nil && !slices.ContainsFunc(certs, selfSigned) {
		var ca caResponse
		if err := s.do(ctx, http.MethodGet, s.mount+"/cert/ca", nil, &ca); err != nil {
			return nil, s.explain(err, "cert/ca")
		}
		certs, err = parseAll(append(pems, ca.pems()...)...)
	}
	if err != nil {
		return nil, fmt.Errorf("CA certificates of the PKI mount %q: %w", s.mount, err)
	}

	now := s.provider.gate.Now()
	certs = slices.DeleteFunc(certs, func(c *x509.Certificate) bool { return now.After(c.NotAfter) })
	slices.SortStableFunc(certs, func(a, b *x509.Certificate) int { return rank(a) - rank(b) })
	var out []byte
	for _, c := range certs {
		out = append(out, encode(c)...)
	}
	if len(out) == 0 {
		return nil, domain.InvalidError(fmt.Sprintf("the PKI mount %q has no CA certificate that is still valid", s.mount))
	}
	return out, nil
}

func rank(c *x509.Certificate) int {
	if selfSigned(c) {
		return 0
	}
	return 1
}

func selfSigned(c *x509.Certificate) bool {
	return string(c.RawIssuer) == string(c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// parseAll reads the certificates in PEM texts, without repeating one.
func parseAll(texts ...string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	seen := map[string]bool{}
	for _, text := range texts {
		for rest := []byte(text); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			if b.Type != "CERTIFICATE" || seen[string(b.Bytes)] {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, errors.New("not a certificate")
			}
			seen[string(b.Bytes)] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func parseOne(text string) (*x509.Certificate, error) {
	certs, err := parseAll(text)
	if err == nil && len(certs) != 1 {
		err = fmt.Errorf("want one certificate, got %d", len(certs))
	}
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

func encode(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
