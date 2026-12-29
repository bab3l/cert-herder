package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/revocation"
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
		{"POST", issuer + "/authorities", apiauth.CAManage, h.once(h.createAuthority)},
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
		{"POST", cert + "/sign-csr", apiauth.CSRSign, h.once(h.signCSR, seesCertificate)},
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
	IssuerID              string   `json:"issuer_id"`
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
		ID: s.ID.String(), IssuerID: s.IssuerID.String(), State: string(s.State), Subject: s.Subject, Issuer: s.Issuer, PermittedDNSNames: s.PermittedDNSNames, ClientOnly: s.ClientOnly,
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
	if list, err = paged(c, list, func(s *ca.Status) string { return oldestFirst(s.CreatedAt, s.ID.String()) }); err != nil {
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

// authorityMethods has the ways to get a CA, with the fields that each uses.
var authorityMethods = map[string][]string{
	"generate": {"subject", "key_type", "lifetime_seconds", "root_lifetime_seconds", "same_root_as", "permitted_dns_names", "client_only", "activate"},
	"csr":      {"subject", "key_type"},
	"import":   {"certificate_pem", "private_key_pem", "activate"},
}

// check refuses fields that would have no effect, because that could go unnoticed.
func (in *authorityInput) check() error {
	allowed := authorityMethods[in.Method]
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
	a, err := before(c, func(id uuid.UUID) (*domain.Authority, error) { return c.store.GetAuthority(c.Context(), id) })
	if err != nil {
		return err
	}
	if a == nil {
		if a, err = h.newAuthority(c, i, in); err != nil {
			return err
		}
	}
	_ = h.auditCA(c, domain.AuditCACreate, a, map[string]string{"method": in.Method})
	switch {
	case in.Activate && a.State == domain.AuthorityReady:
		if err := h.activate(c, a); err != nil {
			return err
		}
	case in.Activate && a.State == domain.AuthorityActive: // by an earlier attempt
		_ = h.auditCA(c, domain.AuditCAActivate, a, nil)
	}
	return h.sendAuthority(c, http.StatusCreated, i, a.ID)
}

func (h *Handlers) newAuthority(c *call, i *domain.Issuer, in authorityInput) (a *domain.Authority, err error) {
	var subject ca.Subject
	if in.Subject != nil {
		subject = ca.Subject(*in.Subject)
	}
	switch in.Method {
	case "generate":
		a, err = h.CA.Generate(c.Context(), c.store, i, ca.Generated{
			Subject: subject, KeyType: in.KeyType, Lifetime: time.Duration(in.LifetimeSeconds) * time.Second,
			RootLifetime: time.Duration(in.RootLifetimeSeconds) * time.Second, SameRootAs: in.SameRootAs,
			PermittedDNSNames: in.PermittedDNSNames, ClientOnly: in.ClientOnly, ID: c.newID(),
		})
	case "csr":
		a, err = h.CA.Request(c.Context(), c.store, i, c.newID(), subject, in.KeyType)
	default:
		a, err = h.CA.Import(c.Context(), c.store, i, c.newID(), []byte(in.CertificatePEM), []byte(in.PrivateKeyPEM))
	}
	if err != nil {
		return nil, err
	}
	c.created()
	return a, nil
}

type authorityCertificateInput struct {
	CertificatePEM string `json:"certificate_pem"`
}

func (h *Handlers) completeAuthority(c *call) error {
	i, a, err := c.authority()
	if err != nil {
		return err
	}
	var in authorityCertificateInput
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

type rootKeyInput struct {
	Password string `json:"password"`
}

func (h *Handlers) exportRootKey(c *call) error {
	_, a, err := c.authority()
	if err != nil {
		return err
	}
	var in rootKeyInput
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
	if list, err = paged(c, list, func(i *domain.IssuedCertificate) string {
		return newestFirst(i.CreatedAt, i.Serial+" "+i.AuthorityID.String())
	}); err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toIssuedDTO))
}

type serialRevocationInput struct {
	revocationInput
	Serial string `json:"serial"`
}

// revokeSerial is for certificates that may have been deleted here.
func (h *Handlers) revokeSerial(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	var in serialRevocationInput
	if err := c.decode(&in); err != nil {
		return err
	}
	// Other programs write serial numbers with colons, in capitals or with leading zeros.
	serial := strings.TrimLeft(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(in.Serial), ":", "")), "0")
	if serial == "" {
		return domain.InvalidError("serial is required")
	}
	if err := in.Reason.Validate(); err != nil {
		return err
	}
	issued, err := h.CA.FindSerial(c.Context(), c.store, i.ID, serial)
	if err != nil {
		return err
	}
	r, err := c.store.StartRevocation(c.Context(), port.RevocationRequest{Issued: issued, Reason: in.Reason, At: time.Now(), RequestedBy: auth.Actor(c.Context())})
	if err != nil {
		return err
	}
	list, serials, err := h.revokeAll(c, r, in.Reason)
	if err == nil && issued.RevokedAt == nil {
		now := time.Now()
		issued.RevokedAt, issued.RevocationReason = &now, in.Reason
	}
	out := struct {
		Error *apierr.Error `json:"error,omitempty"`
		issuedDTO
		Certificates []affectedDTO `json:"certificates"`
		OtherSerials []string      `json:"other_serials"`
	}{nil, toIssuedDTO(*issued), list, slices.DeleteFunc(serials, func(s string) bool { return s == issued.Serial })}
	if err != nil {
		out.Error = notRevoked(c, err)
		return c.json(out.Error.Status, out)
	}
	return c.json(http.StatusOK, out)
}

// affectedDTO has the versions of a certificate that were revoked, and those that programs still accept.
type affectedDTO struct {
	CertificateID uuid.UUID   `json:"certificate_id"`
	Name          string      `json:"name"`
	Revoked       []uuid.UUID `json:"revoked"`
	StillValid    []uuid.UUID `json:"still_valid"`
}

type revokedDTO struct {
	Error        *apierr.Error `json:"error,omitempty"`
	Revoked      []uuid.UUID   `json:"revoked"`
	StillValid   []uuid.UUID   `json:"still_valid"`
	Others       []affectedDTO `json:"other_certificates"`
	OtherSerials []string      `json:"other_serials"`
	Job          *jobDTO       `json:"job,omitempty"`
}

type versionRevocationInput struct {
	revocationInput
	Replace bool `json:"replace"`
}

// revokeVersion decides first, in one step, and then tells the CAs. So a renewal that ends meanwhile is either part of
// the answer or discarded, and the request can be repeated if a CA fails.
func (h *Handlers) revokeVersion(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	var version *uuid.UUID
	if name := chi.URLParam(c.Request, "version_id"); name != "current" && name != "latest" {
		id, err := c.id("version_id")
		if err != nil {
			return err
		}
		version = &id
	}
	var in versionRevocationInput
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := in.Reason.Validate(); err != nil {
		return err
	}
	now := time.Now()
	r, err := c.store.StartRevocation(c.Context(), port.RevocationRequest{
		CertificateID: cert.ID, VersionID: version, Reason: in.Reason, At: now, RequestedBy: auth.Actor(c.Context()),
		Check: func(v, newest *domain.CertificateVersion, sameKey bool) error {
			switch {
			case !now.Before(v.NotAfter):
				return domain.InvalidError("the certificate has expired already")
			case in.Replace && newest.ID != v.ID && !sameKey:
				return domain.InvalidError("only the newest version can be replaced")
			case in.Replace && newest.NeedsCSR():
				return domain.InvalidError("this version was signed for a CSR; revoke it without replace, and send a new CSR")
			}
			return nil
		},
	})
	if errors.Is(err, port.ErrNotSupported) {
		return domain.InvalidError("this version is not from an internal CA whose issuer is here; revoke it where it was issued")
	}
	if err != nil {
		return err
	}
	list, serials, err := h.revokeAll(c, r, in.Reason)
	out := revokedDTO{Revoked: list[0].Revoked, StillValid: list[0].StillValid, Others: list[1:], OtherSerials: serials}
	if r.Version.RevokedAt != nil {
		out.Revoked = append([]uuid.UUID{r.Version.ID}, out.Revoked...)
	} else if i := slices.Index(out.Revoked, r.Version.ID); i > 0 {
		out.Revoked = slices.Insert(slices.Delete(out.Revoked, i, i+1), 0, r.Version.ID)
	}
	if err != nil {
		out.Error = notRevoked(c, err)
		return c.json(out.Error.Status, out)
	}
	if !in.Replace {
		return c.json(http.StatusOK, out)
	}
	j, err := h.ACME.Replace(c.Context(), c.caller.TenantID, cert.ID)
	if errors.Is(err, acmesvc.ErrInProgress) {
		out.Error = apierr.New(http.StatusConflict, "in_progress", "the certificate is revoked, but a renewal from before is still running, so no replacement was ordered; repeat the request in a moment")
		return c.json(out.Error.Status, out)
	}
	if err != nil {
		return err
	}
	dto := toJobDTO(*j)
	out.Job = &dto
	c.w.Header().Set("Location", "/api/v1/jobs/"+j.ID.String())
	return c.json(http.StatusAccepted, out)
}

// notRevoked is the error for a revocation that is stored here, but that a CA did not confirm.
func notRevoked(c *call, err error) *apierr.Error {
	e := toAPIError(c.Request, err)
	return apierr.New(e.Status, e.Code, e.Message+". The revocation is recorded here, but its CA still has to revoke what still_valid lists, "+
		"and nothing was ordered to replace it. That is retried in the background; to do it now, or to have a replacement, repeat the request for the same version")
}

// revokeAll tells the CAs. It goes on after an error, and returns the first. The lists have the certificates in the
// order of r, and the serial numbers of those without a version here.
func (h *Handlers) revokeAll(c *call, r *domain.Revocation, reason domain.RevocationReason) (list []affectedDTO, serials []string, first error) {
	audit := func(certificate uuid.UUID, serial string, details map[string]string, err error) {
		details["serial"], details["reason"] = serial, string(reason)
		if err != nil {
			details["error"] = "the CA has not confirmed it"
		}
		err = errors.Join(err, h.audit(c, domain.AuditCertRevoke, resourceCertificate, certificate.String(), details))
		if first == nil {
			first = err
		}
	}
	cas := revocation.Service{CA: h.CA, Signer: h.ACME.Signer}
	down := map[uuid.UUID]error{}
	for _, a := range r.Certificates {
		d := affectedDTO{CertificateID: a.ID, Name: a.Name, Revoked: []uuid.UUID{}, StillValid: []uuid.UUID{}}
		for i := range a.Revoke {
			v := &a.Revoke[i]
			err := cas.Revoke(c.Context(), c.store, v, reason, down)
			audit(a.ID, v.Serial, map[string]string{"version_id": v.ID.String()}, err)
			if err != nil {
				d.StillValid = append(d.StillValid, v.ID)
			} else {
				d.Revoked = append(d.Revoked, v.ID)
			}
		}
		for _, v := range a.StillValid {
			d.StillValid = append(d.StillValid, v.ID)
		}
		if len(list) == 0 || len(d.Revoked)+len(d.StillValid) > 0 {
			list = append(list, d)
		}
	}
	serials = []string{}
	for i := range r.Issued {
		issued := &r.Issued[i]
		err := h.CA.RevokeIssued(c.Context(), c.store, issued, reason)
		audit(*issued.CertificateID, issued.Serial, map[string]string{}, err)
		if err == nil {
			serials = append(serials, issued.Serial)
		}
	}
	return noNil(list), serials, first
}

const maxSpread = 30 * 24 * 60 * 60

type renewCertificatesInput struct {
	OverSeconds int64 `json:"over_seconds"`
}

func (h *Handlers) renewCertificates(c *call) error {
	i, err := c.builtinIssuer()
	if err != nil {
		return err
	}
	in := renewCertificatesInput{OverSeconds: 60 * 60}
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

type signCSRInput struct {
	CSR string `json:"csr"`
}

func (h *Handlers) signCSR(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	var in signCSRInput
	if err := c.decode(&in); err != nil {
		return err
	}
	v, err := before(c, func(id uuid.UUID) (*domain.CertificateVersion, error) {
		return c.store.GetVersion(c.Context(), cert.ID, id)
	})
	if err != nil {
		return err
	}
	if v == nil {
		if v, err = h.ACME.SignCSR(c.Context(), c.caller.TenantID, cert.ID, c.newID(), []byte(in.CSR), c.caller.Role != domain.RoleConsumer); err != nil {
			return err
		}
		c.created()
	} else {
		h.ACME.LogSigned(c.Context(), c.caller.TenantID, v)
	}
	dto := toVersionDTO(*v)
	dto.CertificatePEM, dto.ChainPEM = string(v.LeafPEM), string(v.ChainPEM)
	return c.json(http.StatusCreated, dto)
}
