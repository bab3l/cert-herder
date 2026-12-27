package api

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	"github.com/cert-herder/cert-herder/internal/storage"
)

const resourceCertificate = "certificate"

// certificateInput holds the settings that callers may change.
type certificateInput struct {
	Name               string            `json:"name"`
	ProviderKind       string            `json:"provider_kind"`
	ACMEProvider       string            `json:"acme_provider,omitempty"`
	CustomACMEURL      string            `json:"custom_acme_url,omitempty"`
	ChallengeType      string            `json:"challenge_type,omitempty"`
	Domains            []string          `json:"domains"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	ConsumerID         *uuid.UUID        `json:"consumer_id,omitempty"`
	ProfileID          *uuid.UUID        `json:"profile_id,omitempty"`
	IssuerID           *uuid.UUID        `json:"issuer_id,omitempty"`
	DestinationIDs     []uuid.UUID       `json:"destination_ids"`
	RenewalEnabled     bool              `json:"renewal_enabled"`
	SunsetAt           *string           `json:"sunset_at,omitempty"`
	RenewalLeadSeconds *int              `json:"renewal_lead_seconds,omitempty"`
}

type certificateDTO struct {
	ID string `json:"id"`
	certificateInput
	Status     string `json:"status"`
	Source     string `json:"source"`
	KeyExposed bool   `json:"key_exposed"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
	// DeliveryPaths says where the certificate goes, by destination ID.
	DeliveryPaths map[string]string `json:"delivery_paths,omitempty"`
	LatestVersion *versionDTO       `json:"latest_version,omitempty"`
}

type versionDTO struct {
	ID             string  `json:"id"`
	Sequence       int64   `json:"sequence"`
	NotBefore      string  `json:"not_before"`
	NotAfter       string  `json:"not_after"`
	Fingerprint    string  `json:"fingerprint,omitempty"`
	Serial         string  `json:"serial,omitempty"`
	RenewAfter     *string `json:"renew_after,omitempty"`
	HasPrivateKey  bool    `json:"has_private_key"`
	CreatedAt      string  `json:"created_at"`
	CertificatePEM string  `json:"certificate_pem,omitempty"`
	ChainPEM       string  `json:"chain_pem,omitempty"`
}

func toInput(c domain.Certificate) certificateInput {
	return certificateInput{
		Name: c.Name, ProviderKind: string(c.ProviderKind), ACMEProvider: string(c.ACMEProvider), CustomACMEURL: c.CustomACMEURL,
		ChallengeType: string(c.ChallengeType), Domains: slices.Clone(c.Domains), Metadata: c.Metadata,
		ConsumerID: clonePtr(c.ConsumerID), ProfileID: clonePtr(c.ProfileID), IssuerID: clonePtr(c.IssuerID),
		DestinationIDs: mapSlice(c.Destinations, func(d domain.CertificateDestination) uuid.UUID { return d.ID }), RenewalEnabled: c.RenewalEnabled,
		SunsetAt: formatTimePtr(c.SunsetAt), RenewalLeadSeconds: clonePtr(c.RenewalLeadSeconds),
	}
}

// clonePtr keeps a stored value intact when JSON is decoded over its copy.
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func toDTO(c domain.Certificate) certificateDTO {
	paths := map[string]string{}
	for _, d := range c.Destinations {
		paths[d.ID.String()] = d.Path
	}
	return certificateDTO{
		ID: c.ID.String(), certificateInput: toInput(c), Status: string(c.Status), Source: string(c.Source), KeyExposed: c.KeyExposed,
		CreatedAt: formatTime(c.CreatedAt), UpdatedAt: formatTime(c.UpdatedAt), DeliveryPaths: paths,
	}
}

func toVersionDTO(v domain.CertificateVersion) versionDTO {
	return versionDTO{
		ID: v.ID.String(), Sequence: v.Sequence, NotBefore: formatTime(v.NotBefore), NotAfter: formatTime(v.NotAfter), Fingerprint: v.Fingerprint,
		Serial: v.Serial, RenewAfter: formatTimePtr(v.RenewAfter), HasPrivateKey: v.HasPrivateKey, CreatedAt: formatTime(v.CreatedAt),
	}
}

// parseTime reads an optional RFC3339 time; nil or blank means none.
func parseTime(field string, s *string) (*time.Time, error) {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(*s))
	if err != nil {
		return nil, domain.InvalidError(field + " must be an RFC 3339 time")
	}
	t = t.UTC()
	return &t, nil
}

func sameID(a, b *uuid.UUID) bool { return a == b || (a != nil && b != nil && *a == *b) }

// sees reports whether the caller may know that the certificate exists. The tenant is already certain.
func (c *call) sees(cert *domain.Certificate) bool {
	return c.caller.Role != domain.RoleConsumer || (c.caller.ConsumerID != nil && sameID(c.caller.ConsumerID, cert.ConsumerID))
}

// certificate returns the one with the given ID, or an error if the caller may not see it.
func (c *call) certificate(id uuid.UUID) (*domain.Certificate, error) {
	cert, err := c.store.GetCertificate(c.Context(), id)
	if err != nil {
		return nil, err
	}
	if cert == nil || !c.sees(cert) {
		return nil, apierr.ErrNotFound
	}
	return cert, nil
}

// pathCertificate returns the certificate named in the path.
func (c *call) pathCertificate() (*domain.Certificate, error) {
	id, err := c.id("id")
	if err != nil {
		return nil, err
	}
	return c.certificate(id)
}

// checkKind refuses an issuer that would never be used.
func (in *certificateInput) checkKind() error {
	if in.ProviderKind == string(domain.ProviderKindManual) && in.IssuerID != nil {
		return domain.InvalidError("a certificate with an issuer_id cannot have the provider_kind manual")
	}
	return nil
}

// apply checks the input and copies it to the certificate, which is new if it has no ID.
func (h *Handlers) apply(c *call, in certificateInput, cert *domain.Certificate) error {
	in.Name = strings.TrimSpace(in.Name)
	renamed, domains := in.Name != cert.Name, in.Domains
	if renamed || cert.ID == uuid.Nil {
		if err := domain.CheckObjectName(in.Name); err != nil {
			return err
		}
	}
	policy := !sameID(in.ConsumerID, cert.ConsumerID) || !sameID(in.ProfileID, cert.ProfileID) || !sameID(in.IssuerID, cert.IssuerID) ||
		in.ProviderKind != string(cert.ProviderKind)
	if cert.ID == uuid.Nil || !slices.Equal(in.Domains, cert.Domains) {
		var err error
		if domains, err = domain.NormalizeNames(in.Domains); err != nil {
			return err
		}
		policy = true
	}
	if cert.ID != uuid.Nil && !sameID(in.ConsumerID, cert.ConsumerID) {
		// The new consumer can download the private keys issued so far.
		if _, err := apiauth.Authorize(c.Context(), apiauth.PrivateKeysRead); err != nil {
			return apierr.New(http.StatusForbidden, "forbidden", "only an administrator may give a certificate to another consumer")
		}
	}
	sunset, err := parseTime("sunset_at", in.SunsetAt)
	if err != nil {
		return err
	}

	old := *cert
	cert.Name, cert.ProviderKind, cert.ACMEProvider = in.Name, domain.ProviderKind(in.ProviderKind), domain.ACMEProviderName(in.ACMEProvider)
	cert.CustomACMEURL, cert.ChallengeType = in.CustomACMEURL, domain.ChallengeType(in.ChallengeType)
	cert.Domains, cert.Metadata = domains, in.Metadata
	cert.ConsumerID, cert.ProfileID, cert.IssuerID = in.ConsumerID, in.ProfileID, in.IssuerID
	cert.RenewalEnabled, cert.SunsetAt, cert.RenewalLeadSeconds = in.RenewalEnabled, sunset, in.RenewalLeadSeconds
	if cert.ID == uuid.Nil {
		err = cert.ValidateSettings(h.DevMode)
	} else {
		err = cert.ValidateUpdate(&old, h.DevMode)
	}
	if err != nil {
		return err
	}
	if policy {
		if err := acmesvc.CheckPolicy(c.Context(), c.store, cert); err != nil {
			return err
		}
	}
	return h.setDestinations(c, cert, uniqueIDs(in.DestinationIDs))
}

// setDestinations works out where the certificate goes at each destination.
func (h *Handlers) setDestinations(c *call, cert *domain.Certificate, ids []uuid.UUID) error {
	cert.Destinations = nil
	if len(ids) == 0 {
		return nil
	}
	if err := domain.CheckObjectName(cert.Name); err != nil {
		return domain.InvalidError("rename the certificate before adding destinations: " + err.Error())
	}
	if cert.ID == uuid.Nil {
		cert.ID = uuid.New() // may be part of the path
	}
	tenant, err := h.Tenants.GetTenant(c.Context(), c.caller.TenantID)
	if err != nil {
		return err
	}
	if tenant == nil {
		return port.ErrNotFound
	}
	values := storage.PathValues{Tenant: tenant.Name, Name: cert.Name, CertificateID: cert.ID}
	if cert.ConsumerID != nil {
		consumer, err := c.store.GetConsumer(c.Context(), *cert.ConsumerID)
		if err != nil {
			return err
		}
		if consumer == nil {
			return port.ErrBadReference
		}
		values.Consumer, cert.ConsumerRevision = consumer.Name, consumer.Revision
	}
	for _, id := range ids {
		d, err := c.store.GetDestination(c.Context(), id)
		if err != nil {
			return err
		}
		if d == nil {
			return port.ErrBadReference
		}
		settings, err := destinationSettings(d)
		if err != nil {
			return err
		}
		path, err := storage.ExpandPath(settings.Config.PathTemplate, values)
		if err != nil {
			return domain.InvalidError("destination " + d.Name + ": " + err.Error())
		}
		cert.Destinations = append(cert.Destinations, domain.CertificateDestination{ID: id, Path: path, Revision: d.Revision})
	}
	return nil
}

func (h *Handlers) listCertificates(c *call) error {
	list, err := c.store.ListCertificates(c.Context())
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(cert domain.Certificate) bool { return !c.sees(&cert) })
	return c.json(http.StatusOK, mapSlice(list, toDTO))
}

func (h *Handlers) createCertificate(c *call) error {
	in := certificateInput{RenewalEnabled: true}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := in.checkKind(); err != nil {
		return err
	}
	cert := domain.Certificate{Status: domain.StatusDraft}
	if err := h.apply(c, in, &cert); err != nil {
		return err
	}
	if err := c.store.CreateCertificate(c.Context(), &cert); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCertCreate, resourceCertificate, cert.ID.String(), certificateDetails(&cert))
	return c.json(http.StatusCreated, toDTO(cert))
}

func certificateDetails(cert *domain.Certificate) map[string]string {
	d := map[string]string{"name": cert.Name, "provider_kind": string(cert.ProviderKind)}
	if cert.ConsumerID != nil {
		d["consumer_id"] = cert.ConsumerID.String()
	}
	return d
}

func (h *Handlers) getCertificate(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	dto := toDTO(*cert)
	v, err := c.store.GetLatestVersion(c.Context(), cert.ID)
	if err != nil {
		return err
	}
	if v != nil {
		latest := toVersionDTO(*v)
		dto.LatestVersion = &latest
	}
	return c.json(http.StatusOK, dto)
}

func (h *Handlers) patchCertificate(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	in := toInput(*cert)
	in.Metadata = nil // JSON would be merged into an existing map
	absent := uuid.New()
	kept := absent
	in.ProviderKind, in.IssuerID = "", &kept // to see whether they are given
	if err := c.decode(&in); err != nil {
		return err
	}
	issuerGiven := in.IssuerID == nil || *in.IssuerID != absent
	if !issuerGiven {
		in.IssuerID = clonePtr(cert.IssuerID)
	}
	switch {
	case in.ProviderKind != "":
		if err := in.checkKind(); err != nil {
			return err
		}
	case issuerGiven && in.IssuerID != nil:
		in.ProviderKind = string(domain.ProviderKindACME)
	default:
		in.ProviderKind = string(cert.ProviderKind)
	}
	if in.Metadata == nil {
		in.Metadata = cert.Metadata
	}
	if err := h.apply(c, in, cert); err != nil {
		return err
	}
	if err := c.store.UpdateCertificate(c.Context(), cert); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCertUpdate, resourceCertificate, cert.ID.String(), certificateDetails(cert))
	return c.json(http.StatusOK, toDTO(*cert))
}

func (h *Handlers) deleteCertificate(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	if err := c.store.DeleteCertificate(c.Context(), cert.ID); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCertDelete, resourceCertificate, cert.ID.String(), certificateDetails(cert))
	return c.noContent()
}

func (h *Handlers) generateCSR(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	var body struct {
		KeyType string `json:"key_type"`
	}
	if c.ContentLength != 0 {
		if err := c.decode(&body); err != nil {
			return err
		}
	}
	switch body.KeyType {
	case "", "ec256", "ec384", "rsa2048":
	default:
		return domain.InvalidError("key_type must be ec256, ec384 or rsa2048")
	}
	bundle, err := manual.New(c.store).GenerateCSR(c.Context(), cert, body.KeyType)
	if err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCSRGenerate, resourceCertificate, cert.ID.String(), nil)
	return c.pem(bundle.PEM)
}

func (h *Handlers) listVersions(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	list, err := c.store.ListVersions(c.Context(), cert.ID)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toVersionDTO))
}

// pathVersion returns the version named in the path, which may be "latest".
func (c *call) pathVersion() (*domain.CertificateVersion, error) {
	cert, err := c.pathCertificate()
	if err != nil {
		return nil, err
	}
	var v *domain.CertificateVersion
	if chi.URLParam(c.Request, "version_id") == "latest" {
		v, err = c.store.GetLatestVersion(c.Context(), cert.ID)
	} else {
		id, perr := c.id("version_id")
		if perr != nil {
			return nil, perr
		}
		v, err = c.store.GetVersion(c.Context(), cert.ID, id)
	}
	if err == nil && v == nil {
		err = apierr.ErrNotFound
	}
	return v, err
}

func (h *Handlers) getVersion(c *call) error {
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	dto := toVersionDTO(*v)
	dto.CertificatePEM, dto.ChainPEM = string(v.LeafPEM), string(v.ChainPEM)
	return c.json(http.StatusOK, dto)
}

func (h *Handlers) getPrivateKey(c *call) error {
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	key, err := c.store.GetVersionKey(c.Context(), v.CertificateID, v.ID)
	if err != nil {
		return err
	}
	if key == nil {
		return apierr.New(http.StatusNotFound, "no_private_key", "this version has no private key")
	}
	// No key leaves without a record of it.
	if err := h.audit(c, domain.AuditKeyRead, resourceCertificate, v.CertificateID.String(), map[string]string{"version_id": v.ID.String()}); err != nil {
		return err
	}
	return c.pem(key)
}

type deliveryDTO struct {
	ID            string  `json:"id"`
	VersionID     string  `json:"version_id"`
	DestinationID string  `json:"destination_id"`
	State         string  `json:"state"`
	Revision      string  `json:"revision,omitempty"`
	LastError     string  `json:"last_error,omitempty"`
	DeliveredAt   *string `json:"delivered_at,omitempty"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

func (h *Handlers) listDeliveries(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	list, err := c.store.ListDeliveries(c.Context(), cert.ID)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, func(d domain.Delivery) deliveryDTO {
		return deliveryDTO{
			ID: d.ID.String(), VersionID: d.VersionID.String(), DestinationID: d.DestinationID.String(), State: string(d.State),
			Revision: d.Revision, LastError: d.LastError, DeliveredAt: formatTimePtr(d.DeliveredAt),
			CreatedAt: formatTime(d.CreatedAt), UpdatedAt: formatTime(d.UpdatedAt),
		}
	}))
}

type jobDTO struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	CertificateID string `json:"certificate_id"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	MaxAttempts   int    `json:"max_attempts"`
	NextAttemptAt string `json:"next_attempt_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	RequestedBy   string `json:"requested_by"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	FinishedAt    string `json:"finished_at,omitempty"`
}

func toJobDTO(j domain.Job) jobDTO {
	d := jobDTO{
		ID: j.ID.String(), Kind: string(j.Kind), CertificateID: j.SubjectID.String(), State: string(j.State),
		Attempts: j.Attempts, MaxAttempts: j.MaxAttempts, LastError: j.LastError, RequestedBy: j.RequestedBy,
		CreatedAt: formatTime(j.CreatedAt), UpdatedAt: formatTime(j.UpdatedAt),
	}
	if j.State == domain.JobQueued {
		d.NextAttemptAt = formatTime(j.RunAt)
	}
	if j.FinishedAt != nil {
		d.FinishedAt = formatTime(*j.FinishedAt)
	}
	return d
}

func (h *Handlers) enqueueACME(kind domain.JobKind) func(*call) error {
	return func(c *call) error {
		if h.ACME == nil {
			return errors.New("ACME service unavailable")
		}
		cert, err := c.pathCertificate()
		if err != nil {
			return err
		}
		j, err := h.ACME.Enqueue(c.Context(), c.caller.TenantID, cert.ID, kind)
		if err != nil {
			return err
		}
		_ = h.audit(c, domain.AuditJobRequest, resourceCertificate, cert.ID.String(), map[string]string{"kind": string(kind), "job_id": j.ID.String()})
		c.w.Header().Set("Location", "/api/v1/jobs/"+j.ID.String())
		return c.json(http.StatusAccepted, toJobDTO(*j))
	}
}

func (h *Handlers) getJob(c *call) error {
	id, err := c.id("id")
	if err != nil {
		return err
	}
	j, err := c.store.GetJob(c.Context(), id)
	if err != nil {
		return err
	}
	if j == nil {
		return apierr.ErrNotFound
	}
	if c.caller.Role == domain.RoleConsumer {
		if _, err := c.certificate(j.SubjectID); err != nil {
			return err
		}
	}
	return c.json(http.StatusOK, toJobDTO(*j))
}

func (h *Handlers) listJobs(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	list, err := c.store.ListJobs(c.Context(), cert.ID)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toJobDTO))
}
