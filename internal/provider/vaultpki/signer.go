package vaultpki

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

const (
	// maxCommonName is the longest common name that X.509 allows.
	maxCommonName = 64
	// lifetimeSlack allows for clocks that differ before a short lifetime is logged.
	lifetimeSlack = 5 * time.Minute
)

type signer struct {
	provider    *Provider
	client      *vaultclient.Client
	server      serverKey
	changed     time.Time
	mount, role string
}

var _ port.Signer = (*signer)(nil)

type signRequest struct {
	CSR        string `json:"csr"`
	CommonName string `json:"common_name,omitempty"`
	AltNames   string `json:"alt_names,omitempty"`
	IPSANs     string `json:"ip_sans,omitempty"`
	TTL        string `json:"ttl,omitempty"`
	Format     string `json:"format"`
}

type signResponse struct {
	Certificate string   `json:"certificate"`
	IssuingCA   string   `json:"issuing_ca"`
	CAChain     []string `json:"ca_chain"`
}

// Sign has Vault sign the public key of the request through the role. It never uses "sign-verbatim", which would
// leave the role out. The role must not take names from the CSR (use_csr_common_name and use_csr_sans false).
func (s *signer) Sign(ctx context.Context, r port.SignRequest) (*port.SignedCertificate, error) {
	body, err := newSignRequest(r)
	if err != nil {
		return nil, domain.InvalidError(err.Error())
	}
	var res signResponse
	if err := s.do(ctx, http.MethodPost, s.mount+"/sign/"+s.role, body, &res); err != nil {
		return nil, s.explain(err, "sign/"+s.role)
	}
	leaf, err := parseOne(res.Certificate)
	if err != nil {
		return nil, fmt.Errorf("the certificate that Vault returned: %w", err)
	}
	if err := s.checkLeaf(leaf, r); err != nil {
		return nil, domain.InvalidError(err.Error())
	}
	if r.Lifetime > 0 && leaf.NotAfter.Before(s.provider.gate.Now().Add(r.Lifetime-lifetimeSlack)) {
		slog.WarnContext(ctx, "vault shortened the lifetime; the role's max_ttl is lower than the profile's",
			"certificate_id", r.CertificateID, "role", s.role, "not_after", leaf.NotAfter)
	}

	cas := res.CAChain
	if len(cas) == 0 {
		cas = []string{res.IssuingCA}
	}
	certs, err := parseAll(cas...)
	if err != nil {
		return nil, fmt.Errorf("the chain that Vault returned: %w", err)
	}
	chain, err := chainOf(leaf, certs)
	if err != nil {
		return nil, domain.InvalidError(err.Error())
	}
	return &port.SignedCertificate{CertificatePEM: encode(leaf), ChainPEM: chain}, nil
}

// chainOf returns the CA certificates without the roots, each after one that it has signed. Vault's administrator
// may have set another order. A CA that another one has signed as well is there twice.
func chainOf(leaf *x509.Certificate, certs []*x509.Certificate) ([]byte, error) {
	signed := []*x509.Certificate{leaf}
	rest := slices.DeleteFunc(slices.Clone(certs), leaf.Equal)
	var chain []byte
	for len(rest) > 0 {
		i := slices.IndexFunc(rest, func(ca *x509.Certificate) bool {
			return slices.ContainsFunc(signed, func(child *x509.Certificate) bool { return child.CheckSignatureFrom(ca) == nil })
		})
		if i < 0 {
			return nil, fmt.Errorf("the chain that Vault returned has a certificate, %q, that signed neither the new one nor a CA of the chain; "+
				"check the issuers of the PKI mount", rest[0].Subject.CommonName)
		}
		ca := rest[i]
		signed, rest = append(signed, ca), slices.Delete(rest, i, i+1)
		if !selfSigned(ca) {
			chain = append(chain, encode(ca)...)
		}
	}
	return chain, nil
}

// onlyHostNames reports whether the subject alternative names are all DNS names or IP addresses. Go leaves out
// names of other kinds, such as a Windows user principal name, so their tags are looked at here.
func onlyHostNames(leaf *x509.Certificate) bool {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(rest) > 0 {
			return false
		}
		for _, n := range names {
			const dnsName, ipAddress = 2, 7 // RFC 5280, GeneralName
			if n.Class != asn1.ClassContextSpecific || (n.Tag != dnsName && n.Tag != ipAddress) {
				return false
			}
		}
	}
	return true
}

func newSignRequest(r port.SignRequest) (*signRequest, error) {
	block, _ := pem.Decode(r.CSR)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("the certificate request is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("the certificate request is invalid or its signature is wrong")
	}
	if len(r.Names) == 0 {
		return nil, errors.New("the certificate has no names")
	}
	req := &signRequest{CSR: string(pem.EncodeToMemory(block)), Format: "pem"}
	var dns, ips []string
	for _, n := range r.Names {
		if n == "" || strings.ContainsAny(n, ", ") { // Vault splits the lists at commas
			return nil, fmt.Errorf("%q is not a name", n)
		}
		if _, err := netip.ParseAddr(n); err == nil {
			ips = append(ips, n)
			continue
		}
		dns = append(dns, n)
		if req.CommonName == "" && len(n) <= maxCommonName {
			req.CommonName = n
		}
	}
	req.AltNames, req.IPSANs = strings.Join(dns, ","), strings.Join(ips, ",")
	if r.Lifetime > 0 {
		req.TTL = fmt.Sprintf("%ds", int64((r.Lifetime+time.Second-1)/time.Second))
	}
	return req, nil
}

// checkLeaf finds the usual mistakes in a role, to say what to change. The caller checks the certificate further.
func (s *signer) checkLeaf(leaf *x509.Certificate, r port.SignRequest) error {
	got := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		got = append(got, ip.String())
	}
	want := make([]string, len(r.Names))
	for i, n := range r.Names {
		want[i] = canonical(n)
	}
	for i, n := range got {
		got[i] = canonical(n)
	}
	slices.Sort(got)
	slices.Sort(want)
	cn := canonical(leaf.Subject.CommonName)
	if !slices.Equal(slices.Compact(got), slices.Compact(want)) || !onlyHostNames(leaf) ||
		(cn != "" && !slices.Contains(want, cn)) {
		return fmt.Errorf("vault signed other names than those of the certificate; set use_csr_common_name=false and "+
			"use_csr_sans=false on the role %q, and remove fixed names from it", s.role)
	}
	// A certificate without any extended key usage is good for everything.
	restricted := len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0
	missing := func(u x509.ExtKeyUsage) bool {
		return restricted && !slices.Contains(leaf.ExtKeyUsage, u) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)
	}
	if r.Usage != domain.UsageClient && missing(x509.ExtKeyUsageServerAuth) {
		return fmt.Errorf("the certificate is not for servers; set server_flag=true on the role %q", s.role)
	}
	if r.Usage != domain.UsageServer && missing(x509.ExtKeyUsageClientAuth) {
		return fmt.Errorf("the certificate is not for clients; set client_flag=true on the role %q", s.role)
	}
	return nil
}

func canonical(name string) string {
	if a, err := netip.ParseAddr(name); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(name)
}

// Revoke puts the certificate on the mount's revocation list. Vault records no reason, so it is not sent.
func (s *signer) Revoke(ctx context.Context, leafPEM []byte, _ port.RevocationReason) error {
	leaf, err := parseOne(string(leafPEM))
	if err != nil {
		return domain.InvalidError(err.Error())
	}
	serial := make([]string, 0, 20)
	for _, b := range leaf.SerialNumber.Bytes() {
		serial = append(serial, fmt.Sprintf("%02x", b))
	}
	body := map[string]string{"serial_number": strings.Join(serial, ":")}
	if err := s.do(ctx, http.MethodPost, s.mount+"/revoke", body, nil); err != nil {
		return s.explain(err, "revoke")
	}
	return nil
}

// refusal is an answer that waiting cannot change. It is a [domain.InvalidError], which ends a job.
type refusal struct {
	text  string
	cause error
}

func (r refusal) Error() string { return r.text }

func (r refusal) Unwrap() []error { return []error{domain.InvalidError(r.text), r.cause} }

// explain says what to do about the usual mistakes, and marks those that only a change by someone can mend.
func (s *signer) explain(err error, path string) error {
	var e *vaultclient.Error
	if !errors.As(err, &e) {
		return fault(err)
	}
	// Something in front of Vault, such as a proxy or a firewall, can answer for it, and that may pass.
	if !e.FromVault {
		if e.Status < http.StatusInternalServerError {
			err = fmt.Errorf("the answer is not from Vault; check what is in front of it: %w", err)
		}
		return fault(err)
	}
	var hint string
	switch {
	case e.Status == http.StatusForbidden:
		hint = fmt.Sprintf("the Vault policy does not allow update on %s/%s", s.mount, path)
	case e.Has("unknown role"):
		hint = fmt.Sprintf("there is no role %q in the PKI mount %q", s.role, s.mount)
	case e.Has("not allowed by this role"):
		hint = fmt.Sprintf("the Vault role %q does not allow a name of the certificate", s.role)
	case e.Has("requires keys of type"):
		hint = fmt.Sprintf("the Vault role %q does not allow this kind of key; set key_type=any on it", s.role)
	case e.Has("common_name field is required"):
		hint = fmt.Sprintf("the certificate has no name short enough for a common name; set require_cn=false on the role %q", s.role)
	case e.Has("beyond the expiration of the CA certificate"):
		hint = "the lifetime ends after the CA certificate does; shorten it, or renew the CA"
	case e.Has("Either ttl or not_after"):
		hint = fmt.Sprintf("the role %q has a fixed not_after, which does not go with a lifetime in the profile; remove one of them", s.role)
	case e.Has("no default issuer"):
		hint = fmt.Sprintf("the PKI mount %q has no CA certificate", s.mount)
	case e.Has("no handler for route"):
		hint = fmt.Sprintf("there is no PKI secrets engine at %q", s.mount)
	case path == "revoke" && e.Has("not found"):
		hint = "Vault does not know the certificate; its role may have no_store=true, or it was removed by tidying"
	}
	if hint != "" {
		err = fmt.Errorf("%s: %w", hint, err)
	}
	if errors.Is(err, port.ErrRejected) {
		return refusal{err.Error(), err}
	}
	return fault(err)
}
