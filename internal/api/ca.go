package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
)

const resourceAuthority = "ca"

func (h *Handlers) caRoutes() []route {
	const (
		issuer = "/issuers/{id}"
		one    = issuer + "/authorities/{authority_id}"
		cert   = "/certificates/{id}"
	)
	return []route{
		{"GET", issuer + "/authorities", apiauth.InventoryRead, h.listAuthorities},
		{"POST", issuer + "/authorities", apiauth.CAManage, h.createAuthority},
		{"GET", one, apiauth.InventoryRead, h.getAuthority},
		{"DELETE", one, apiauth.CAManage, h.deleteAuthority},
		{"POST", one + "/certificate", apiauth.CAManage, h.completeAuthority},
		{"POST", one + "/activate", apiauth.CAManage, h.activateAuthority},
		{"POST", one + "/revoke", apiauth.CAManage, h.revokeAuthority},
		{"POST", one + "/root-key", apiauth.CAManage, h.exportRootKey},
		{"DELETE", one + "/root-key", apiauth.CAManage, h.deleteRootKey},

		{"GET", issuer + "/trust-bundle", apiauth.CertificatesRead, h.getTrustBundle},
		{"GET", issuer + "/issued", apiauth.InventoryRead, h.listIssued},
		{"POST", issuer + "/revoke", apiauth.CertificatesWrite, h.revokeSerial},
		{"POST", issuer + "/renew-certificates", apiauth.CertificatesWrite, h.renewCertificates},

		{"POST", cert + "/versions/{version_id}/revoke", apiauth.CertificatesWrite, h.revokeVersion},
		{"POST", cert + "/sign-csr", apiauth.CSRSign, h.signCSR},
	}
}

type rootDTO struct {
	ID            string  `json:"id"`
	NotAfter      string  `json:"not_after"`
	HasKey        bool    `json:"has_key"`
	KeyExportedAt *string `json:"key_exported_at,omitempty"`
}

type authorityDTO struct {
	ID                    string   `json:"id"`
	State                 string   `json:"state"`
	Subject               string   `json:"subject,omitempty"`
	Issuer                string   `json:"issuer,omitempty"`
	NotBefore             *string  `json:"not_before,omitempty"`
	NotAfter              *string  `json:"not_after,omitempty"`
	PermittedDNSNames     []string `json:"permitted_dns_names,omitempty"`
	ClientOnly            bool     `json:"client_only"`
	CSRPEM                string   `json:"csr_pem,omitempty"`
	CertificatePEM        string   `json:"certificate_pem,omitempty"`
	ChainPEM              string   `json:"chain_pem,omitempty"`
	CRLURL                string   `json:"crl_url,omitempty"`
	CRLNumber             int64    `json:"crl_number,omitempty"`
	CRLNextUpdate         *string  `json:"crl_next_update,omitempty"`
	CertificatesIssued    int64    `json:"certificates_issued"`
	CertificatesUnexpired int64    `json:"certificates_unexpired"`
	Warning               string   `json:"warning,omitempty"`
	Root                  *rootDTO `json:"root,omitempty"`
	CreatedAt             string   `json:"created_at"`
	ActivatedAt           *string  `json:"activated_at,omitempty"`
	RetiredAt             *string  `json:"retired_at,omitempty"`
	RevokedAt             *string  `json:"revoked_at,omitempty"`
	RevocationReason      string   `json:"revocation_reason,omitempty"`
}

func toAuthorityDTO(s ca.Status) authorityDTO {
	d := authorityDTO{
		ID: s.ID.String(), State: string(s.State), Subject: s.Subject, Issuer: s.Issuer, PermittedDNSNames: s.PermittedDNSNames, ClientOnly: s.ClientOnly,
		CertificatePEM: string(s.CertificatePEM), ChainPEM: string(s.ChainPEM), CRLURL: s.CRLURL, CRLNumber: s.CRLNumber, CRLNextUpdate: formatTimePtr(s.CRLNextUpdate),
		CertificatesIssued: s.Issued, CertificatesUnexpired: s.Unexpired, Warning: s.Warning, CreatedAt: formatTime(s.CreatedAt),
		ActivatedAt: formatTimePtr(s.ActivatedAt), RetiredAt: formatTimePtr(s.RetiredAt), RevokedAt: formatTimePtr(s.RevokedAt), RevocationReason: string(s.RevocationReason),
	}
	if s.State == domain.AuthorityPending {
		d.CSRPEM = string(s.CSRPEM)
	} else {
		d.NotBefore, d.NotAfter = formatTimePtr(&s.NotBefore), formatTimePtr(&s.NotAfter)
	}
	if r := s.Root; r != nil {
		d.Root = &rootDTO{ID: r.ID.String(), NotAfter: formatTime(r.NotAfter), HasKey: r.HasKey, KeyExportedAt: formatTimePtr(r.KeyExportedAt)}
	}
	return d
}

// pathIssuer returns the issuer named in the path.
func (c *call) pathIssuer() (*domain.Issuer, error) {
	id, err := c.id("id")
	if err != nil {
		return nil, err
	}
	i, err := c.store.GetIssuer(c.Context(), id)
	if err == nil && i == nil {
		err = apierr.ErrNotFound
	}
	return i, err
}

func (c *call) builtinIssuer() (*domain.Issuer, error) {
	i, err := c.pathIssuer()
	if err == nil && i.Type != domain.IssuerBuiltin {
		err = domain.InvalidError("only an issuer of the type builtin has this")
	}
	return i, err
}

// authority returns the issuer and the CA named in the path. Roots are reached only through what they signed.
func (c *call) authority() (*domain.Issuer, *domain.Authority, error) {
	i, err := c.builtinIssuer()
	if err != nil {
		return nil, nil, err
	}
	id, err := c.id("authority_id")
	if err != nil {
		return nil, nil, err
	}
	a, err := c.store.GetAuthority(c.Context(), id)
	if err == nil && (a == nil || a.IssuerID != i.ID || a.Root) {
		err = apierr.ErrNotFound
	}
	return i, a, err
}

func (h *Handlers) listAuthorities(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	list, err := h.CA.List(c.Context(), c.store, i)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toAuthorityDTO))
}

func (h *Handlers) sendAuthority(c *call, status int, i *domain.Issuer, id uuid.UUID) error {
	list, err := h.CA.List(c.Context(), c.store, i)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.ID == id {
			return c.json(status, toAuthorityDTO(s))
		}
	}
	return apierr.ErrNotFound
}

func (h *Handlers) getAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	return h.sendAuthority(c, http.StatusOK, i, a.ID)
}

func (h *Handlers) auditCA(c *call, action domain.AuditAction, a *domain.Authority, details map[string]string) error {
	if details == nil {
		details = map[string]string{}
	}
	details["issuer_id"] = a.IssuerID.String()
	return h.audit(c, action, resourceAuthority, a.ID.String(), details)
}

type authorityInput struct {
	Method  string `json:"method"`
	Subject *struct {
		CommonName   string `json:"common_name"`
		Organization string `json:"organization"`
		Country      string `json:"country"`
	} `json:"subject"`
	KeyType             string     `json:"key_type"`
	LifetimeSeconds     int64      `json:"lifetime_seconds"`
	RootLifetimeSeconds int64      `json:"root_lifetime_seconds"`
	SameRootAs          *uuid.UUID `json:"same_root_as"`
	PermittedDNSNames   []string   `json:"permitted_dns_names"`
	ClientOnly          bool       `json:"client_only"`
	CertificatePEM      string     `json:"certificate_pem"`
	PrivateKeyPEM       string     `json:"private_key_pem"`
	Activate            bool       `json:"activate"`
}

// check refuses fields that would have no effect, because that could go unnoticed.
func (in *authorityInput) check() error {
	allowed := map[string][]string{
		"generate": {"subject", "key_type", "lifetime_seconds", "root_lifetime_seconds", "same_root_as", "permitted_dns_names", "client_only", "activate"},
		"csr":      {"subject", "key_type"},
		"import":   {"certificate_pem", "private_key_pem", "activate"},
	}[in.Method]
	if allowed == nil {
		return domain.InvalidError("method must be generate, csr or import")
	}
	for _, f := range []struct {
		name  string
		given bool
	}{
		{"subject", in.Subject != nil},
		{"key_type", in.KeyType != ""},
		{"lifetime_seconds", in.LifetimeSeconds != 0},
		{"root_lifetime_seconds", in.RootLifetimeSeconds != 0},
		{"same_root_as", in.SameRootAs != nil},
		{"permitted_dns_names", in.PermittedDNSNames != nil},
		{"client_only", in.ClientOnly},
		{"certificate_pem", in.CertificatePEM != ""},
		{"private_key_pem", in.PrivateKeyPEM != ""},
		{"activate", in.Activate},
	} {
		if f.given && !slices.Contains(allowed, f.name) {
			return domain.InvalidError(f.name + " cannot be given with the method " + in.Method)
		}
	}
	if in.PermittedDNSNames != nil && len(in.PermittedDNSNames) == 0 {
		return domain.InvalidError("permitted_dns_names is empty; leave it out to permit all names")
	}
	const longest = 100 * 365 * 24 * 60 * 60 // so that it fits a time.Duration
	for _, s := range []int64{in.LifetimeSeconds, in.RootLifetimeSeconds} {
		if s < 0 || s > longest {
			return domain.InvalidError("a lifetime is out of range")
		}
	}
	return nil
}

func (h *Handlers) createAuthority(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	var in authorityInput
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	var subject ca.Subject
	if in.Subject != nil {
		subject = ca.Subject(*in.Subject)
	}
	var a *domain.Authority
	switch in.Method {
	case "generate":
		a, err = h.CA.Generate(c.Context(), c.store, i, ca.Generated{
			Subject: subject, KeyType: in.KeyType, Lifetime: time.Duration(in.LifetimeSeconds) * time.Second,
			RootLifetime: time.Duration(in.RootLifetimeSeconds) * time.Second, SameRootAs: in.SameRootAs,
			PermittedDNSNames: in.PermittedDNSNames, ClientOnly: in.ClientOnly,
		})
	case "csr":
		a, err = h.CA.Request(c.Context(), c.store, i, subject, in.KeyType)
	default:
		a, err = h.CA.Import(c.Context(), c.store, i, []byte(in.CertificatePEM), []byte(in.PrivateKeyPEM))
	}
	if err != nil {
		return err
	}
	_ = h.auditCA(c, domain.AuditCACreate, a, map[string]string{"method": in.Method})
	if in.Activate {
		if err := h.activate(c, a); err != nil {
			return err
		}
	}
	return h.sendAuthority(c, http.StatusCreated, i, a.ID)
}

func (h *Handlers) completeAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	var in struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := h.CA.Complete(c.Context(), c.store, a, []byte(in.CertificatePEM)); err != nil {
		return err
	}
	_ = h.auditCA(c, domain.AuditCACertificate, a, nil)
	return h.sendAuthority(c, http.StatusOK, i, a.ID)
}

func (h *Handlers) activate(c *call, a *domain.Authority) error {
	if err := h.CA.Activate(c.Context(), c.store, a); err != nil {
		return err
	}
	_ = h.auditCA(c, domain.AuditCAActivate, a, nil)
	return nil
}

func (h *Handlers) activateAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	if err := h.activate(c, a); err != nil {
		return err
	}
	return h.sendAuthority(c, http.StatusOK, i, a.ID)
}

type revocationInput struct {
	Reason domain.RevocationReason `json:"reason"`
}

func (h *Handlers) revokeAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	var in revocationInput
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := h.CA.RevokeAuthority(c.Context(), c.store, a, in.Reason); err != nil {
		return err
	}
	_ = h.auditCA(c, domain.AuditCARevoke, a, map[string]string{"reason": string(in.Reason)})
	return h.sendAuthority(c, http.StatusOK, i, a.ID)
}

// force reads the query parameter for destroying what cannot be restored.
func (c *call) force() (bool, error) {
	s := c.URL.Query().Get("force")
	if s == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return false, domain.InvalidError("force must be true or false")
	}
	return v, nil
}

func forceHint(err error) error {
	if errors.Is(err, port.ErrInUse) {
		return apierr.New(http.StatusConflict, "in_use", err.Error()+". Repeat with ?force=true if you are sure")
	}
	return err
}

func (h *Handlers) deleteAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	force, err := c.force()
	if err != nil {
		return err
	}
	if err := c.store.DeleteAuthority(c.Context(), i.ID, a.ID, force, time.Now()); err != nil {
		return forceHint(err)
	}
	_ = h.auditCA(c, domain.AuditCADelete, a, map[string]string{"force": strconv.FormatBool(force)})
	return c.noContent()
}

func (h *Handlers) exportRootKey(c *call) error {
	_, a, err := c.authority()
	if err != nil {
		return err
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	file, err := h.CA.ExportRootKey(c.Context(), c.store, a, in.Password, func() error {
		return h.auditCA(c, domain.AuditCARootKeyExport, a, nil)
	})
	if err != nil {
		return err
	}
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.Header().Set("Content-Type", "application/x-pkcs12")
	_, _ = c.w.Write(file) // #nosec G705 -- not shown by browsers
	return nil
}

func (h *Handlers) deleteRootKey(c *call) error {
	_, a, err := c.authority()
	if err != nil {
		return err
	}
	force, err := c.force()
	if err != nil {
		return err
	}
	if err := h.CA.DeleteRootKey(c.Context(), c.store, a, force); err != nil {
		return forceHint(err)
	}
	_ = h.auditCA(c, domain.AuditCARootKeyDelete, a, map[string]string{"force": strconv.FormatBool(force)})
	return c.noContent()
}

// getTrustBundle works for every internal issuer, and also for consumers that may use it.
func (h *Handlers) getTrustBundle(c *call) error {
	i, err := c.pathIssuer()
	if err != nil {
		return err
	}
	if c.caller.Role == domain.RoleConsumer {
		var own *domain.Consumer
		if c.caller.ConsumerID != nil {
			if own, err = c.store.GetConsumer(c.Context(), *c.caller.ConsumerID); err != nil {
				return err
			}
		}
		if own == nil || !slices.Contains(own.IssuerIDs, i.ID) {
			return apierr.ErrNotFound
		}
	}
	signer, err := h.signer(c, i)
	if err != nil {
		return err
	}
	bundle, err := signer.TrustBundle(c.Context())
	if err != nil {
		return err
	}
	return c.pem(bundle)
}

func (h *Handlers) signer(c *call, i *domain.Issuer) (port.Signer, error) {
	if i.Type.ProviderKind() != domain.ProviderKindInternal {
		return nil, domain.InvalidError("only an internal CA has this")
	}
	return h.ACME.Signer(c.Context(), c.store, i)
}

type issuedDTO struct {
	AuthorityID      string   `json:"authority_id"`
	Serial           string   `json:"serial"`
	Fingerprint      string   `json:"fingerprint"`
	CertificateID    string   `json:"certificate_id,omitempty"`
	Names            []string `json:"names"`
	NotBefore        string   `json:"not_before"`
	NotAfter         string   `json:"not_after"`
	RevokedAt        *string  `json:"revoked_at,omitempty"`
	RevocationReason string   `json:"revocation_reason,omitempty"`
}

func toIssuedDTO(i domain.IssuedCertificate) issuedDTO {
	d := issuedDTO{
		AuthorityID: i.AuthorityID.String(), Serial: i.Serial, Fingerprint: i.Fingerprint, Names: noNil(i.Names), NotBefore: formatTime(i.NotBefore),
		NotAfter: formatTime(i.NotAfter), RevokedAt: formatTimePtr(i.RevokedAt), RevocationReason: string(i.RevocationReason),
	}
	if i.CertificateID != nil {
		d.CertificateID = i.CertificateID.String()
	}
	return d
}

func (h *Handlers) listIssued(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	list, err := c.store.ListIssued(c.Context(), i.ID, time.Now())
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toIssuedDTO))
}

// revokeSerial is for certificates that may have been deleted here.
func (h *Handlers) revokeSerial(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	var in struct {
		revocationInput
		Serial string `json:"serial"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	// Other programs write serial numbers with colons, in capitals or with leading zeros.
	serial := strings.TrimLeft(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(in.Serial), ":", "")), "0")
	if serial == "" {
		return domain.InvalidError("serial is required")
	}
	issued, err := h.CA.RevokeSerial(c.Context(), c.store, i.ID, serial, in.Reason)
	if err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCertRevoke, "issuer", i.ID.String(), map[string]string{"serial": issued.Serial, "reason": string(in.Reason)})
	return c.json(http.StatusOK, toIssuedDTO(*issued))
}

type revokedDTO struct {
	Revoked []uuid.UUID `json:"revoked"`
	// StillValid are other versions that programs still accept.
	StillValid []uuid.UUID `json:"still_valid"`
	Job        *jobDTO     `json:"job,omitempty"`
}

// revokeVersion can be repeated after a failure in the middle. After key_compromise it revokes all versions with
// the same key.
func (h *Handlers) revokeVersion(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	var in struct {
		revocationInput
		Replace bool `json:"replace"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := in.Reason.Validate(); err != nil {
		return err
	}
	versions, err := c.store.ListVersions(c.Context(), cert.ID)
	if err != nil {
		return err
	}
	sameKey := func(o *domain.CertificateVersion) bool {
		return in.Reason == domain.RevokedKeyCompromise && o.PublicKeyHash != "" && o.PublicKeyHash == v.PublicKeyHash
	}
	if in.Replace {
		if newest := &versions[0]; newest.ID != v.ID && !sameKey(newest) {
			return domain.InvalidError("only the newest version can be replaced")
		} else if newest.NeedsCSR() {
			return domain.InvalidError("this version was signed for a CSR; revoke it without replace, and send a new CSR")
		}
	}
	revoke := func(v *domain.CertificateVersion) error {
		if err := h.revoke(c, cert, v, in.Reason); err != nil {
			return err
		}
		return h.audit(c, domain.AuditCertRevoke, resourceCertificate, cert.ID.String(), map[string]string{
			"version_id": v.ID.String(), "serial": v.Serial, "reason": string(in.Reason),
		})
	}
	if err := revoke(v); err != nil {
		return err
	}
	out := revokedDTO{Revoked: []uuid.UUID{v.ID}, StillValid: []uuid.UUID{}}
	for i := range versions {
		o := &versions[i]
		if o.ID == v.ID || o.RevokedAt != nil || !time.Now().Before(o.NotAfter) {
			continue
		}
		if sameKey(o) {
			err := revoke(o)
			var invalid domain.InvalidError
			if err == nil {
				out.Revoked = append(out.Revoked, o.ID)
				continue
			}
			if !errors.As(err, &invalid) { // which is about a version from a CA that cannot be asked
				return err
			}
		}
		out.StillValid = append(out.StillValid, o.ID)
	}
	if !in.Replace {
		return c.json(http.StatusOK, out)
	}
	j, err := h.ACME.Replace(c.Context(), c.caller.TenantID, cert.ID)
	if errors.Is(err, acmesvc.ErrInProgress) {
		return apierr.New(http.StatusConflict, "in_progress", "the certificate is revoked, but a renewal from before is still running, so no replacement was ordered; repeat the request in a moment")
	}
	if err != nil {
		return err
	}
	dto := toJobDTO(*j)
	out.Job = &dto
	c.w.Header().Set("Location", "/api/v1/jobs/"+j.ID.String())
	return c.json(http.StatusAccepted, out)
}

func (h *Handlers) revoke(c *call, cert *domain.Certificate, v *domain.CertificateVersion, reason domain.RevocationReason) error {
	// First here, as the certificate may have another issuer by now.
	_, err := h.CA.RevokeCertificate(c.Context(), c.store, v.LeafPEM, reason)
	if !errors.Is(err, port.ErrNotSupported) {
		return err
	}
	if v.ProviderKind != domain.ProviderKindInternal || cert.IssuerID == nil {
		return domain.InvalidError("this version is not from an internal CA; revoke it where it was issued")
	}
	i, err := c.store.GetIssuer(c.Context(), *cert.IssuerID)
	if err != nil {
		return err
	}
	if i == nil {
		return port.ErrBadReference
	}
	signer, err := h.signer(c, i)
	if err != nil {
		return err
	}
	if err := signer.Revoke(c.Context(), v.LeafPEM, reason); err != nil {
		return err
	}
	return c.store.MarkVersionRevoked(c.Context(), v.Fingerprint, reason, time.Now())
}

const maxSpread = 30 * 24 * 60 * 60

func (h *Handlers) renewCertificates(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	in := struct {
		OverSeconds int64 `json:"over_seconds"`
	}{OverSeconds: 60 * 60}
	if c.ContentLength != 0 {
		if err := c.decode(&in); err != nil {
			return err
		}
	}
	if in.OverSeconds < 0 || in.OverSeconds > maxSpread {
		return domain.InvalidError("over_seconds must be between 0 and " + strconv.Itoa(maxSpread))
	}
	due, manual, err := h.CA.Outdated(c.Context(), c.store, i.ID)
	if err != nil {
		return err
	}
	now := time.Now()
	for n, id := range due {
		at := now.Add(time.Duration(in.OverSeconds) * time.Second / time.Duration(len(due)) * time.Duration(n))
		if err := h.ACME.RenewLater(c.Context(), c.caller.TenantID, id, at); err != nil {
			return err
		}
	}
	_ = h.audit(c, domain.AuditJobRequest, "issuer", i.ID.String(), map[string]string{"kind": string(domain.JobCertRenew), "certificates": strconv.Itoa(len(due))})
	return c.json(http.StatusAccepted, struct {
		Renewing int         `json:"renewing"`
		Manual   []uuid.UUID `json:"manual"`
	}{len(due), noNil(manual)})
}

func (h *Handlers) signCSR(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	var in struct {
		CSR string `json:"csr"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	v, err := h.ACME.SignCSR(c.Context(), c.caller.TenantID, cert.ID, []byte(in.CSR), c.caller.Role != domain.RoleConsumer)
	if err != nil {
		return err
	}
	dto := toVersionDTO(*v)
	dto.CertificatePEM, dto.ChainPEM = string(v.LeafPEM), string(v.ChainPEM)
	return c.json(http.StatusCreated, dto)
}
