// Package importer stores certificates that were not issued by this service: from old files, or made by
// hand at a CA.
package importer

import (
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/certimport"
	chcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// parseTime ends well before an HTTP request does.
const parseTime = 45 * time.Second

// Service imports files and uploads.
type Service struct {
	PFX    func(domain.TenantID) certimport.PFXProcess // optional
	Audit  *audit.Logger
	Stored port.VersionStored // optional
}

// Caller is who asks, with the data of their tenant.
type Caller struct {
	domain.Principal
	Store port.TenantStore
	// Resumed means that an earlier attempt may have stored certificates without an entry in the audit log.
	Resumed bool
}

// Action is what an import does with a certificate.
type Action string

const (
	Created    Action = "created"
	NewVersion Action = "new_version" // of a certificate that was imported before
	Present    Action = "present"     // already stored, so nothing was done
	Skipped    Action = "skipped"
)

// Reason says why a certificate was skipped, or what is missing.
type Reason string

const (
	ReasonSuperseded       Reason = "superseded" // a newer version is in the files or stored
	ReasonCA               Reason = "ca_certificate"
	ReasonExpired          Reason = "expired"
	ReasonUnsupportedNames Reason = "unsupported_names"
	ReasonInvalidName      Reason = "invalid_name"
	ReasonNotPermitted     Reason = "not_permitted" // by the consumer or profile
	ReasonNameTaken        Reason = "name_taken"
	ReasonPathTaken        Reason = "path_taken" // at a destination
	// It could be a new version of several certificates, or of one from another CA.
	ReasonAmbiguous Reason = "ambiguous"
	// ReasonKeyNotStored comes with Present: the private key is in the files, but not stored.
	ReasonKeyNotStored Reason = "key_not_stored"
)

// Request is one import.
type Request struct {
	Files     []certimport.Input
	Passwords certimport.Passwords
	DryRun    bool
	// WithKey holds the fingerprints of certificates for which the caller has the private key but does
	// not send it. Only for dry runs.
	WithKey []string
	// The rest applies to certificates that are created. ConsumerID also selects the certificates that
	// can get a new version.
	Name       string // empty derives one for each certificate
	ConsumerID *uuid.UUID
	ProfileID  *uuid.UUID
	// KeyExposed says whether others may have the private keys. Nil means that the caller does not know:
	// see [exposed].
	KeyExposed *bool
	// SetDestinations fills in where a certificate is to be delivered.
	SetDestinations func(*domain.Certificate) error
}

// Item is a certificate that was found, and what was or would be done with it. Like the parser's report,
// it never contains key material.
type Item struct {
	certimport.Certificate
	Action        Action     `json:"action"`
	Reason        Reason     `json:"reason,omitempty"`
	Message       string     `json:"message,omitempty"`
	Name          string     `json:"name,omitempty"`           // of the managed certificate
	CertificateID *uuid.UUID `json:"certificate_id,omitempty"` // none for what a dry run would create
	VersionID     *uuid.UUID `json:"version_id,omitempty"`
}

// Result is the outcome of an import.
type Result struct {
	DryRun       bool                 `json:"dry_run"`
	Certificates []Item               `json:"certificates"`
	Keys         []certimport.Key     `json:"keys"` // without a certificate
	Files        []certimport.File    `json:"files"`
	IgnoredFiles int                  `json:"ignored_files"`
	Truncated    bool                 `json:"truncated"`
	Findings     []certimport.Finding `json:"findings,omitempty"`
}

func (s *Service) parse(ctx context.Context, caller Caller, passwords certimport.Passwords, inputs ...certimport.Input) (*certimport.Report, error) {
	limited, cancel := context.WithTimeout(ctx, parseTime)
	defer cancel()
	opts := certimport.Options{Passwords: passwords}
	if s.PFX != nil {
		opts.PFXProcess = s.PFX(caller.TenantID)
	}
	report, err := certimport.Parse(limited, opts, inputs...)
	switch {
	case errors.Is(err, certimport.ErrTooLarge):
		return nil, domain.InvalidError(err.Error())
	case err != nil && limited.Err() != nil && ctx.Err() == nil:
		return nil, domain.InvalidError("reading the files takes too long; send fewer at a time")
	}
	return report, err
}

// Import stores the certificates in the files, each in its own transaction. After an error some may have
// been stored; importing the same files again is harmless.
func (s *Service) Import(ctx context.Context, caller Caller, req Request) (*Result, error) {
	if req.Name != "" {
		if err := domain.CheckObjectName(req.Name); err != nil {
			return nil, err
		}
	}
	if err := checkReferences(ctx, caller.Store, req); err != nil {
		return nil, err
	}
	if len(req.WithKey) > 0 && !req.DryRun {
		return nil, domain.InvalidError("with_key is only for a dry run; send the private keys")
	}
	report, err := s.parse(ctx, caller, req.Passwords, req.Files...)
	if err != nil {
		return nil, err
	}
	if report.Truncated && !req.DryRun {
		// A newer version could be in the part that was not read.
		return nil, domain.InvalidError("the files hold more than one import may; nothing was stored. Send fewer at a time")
	}
	out := &Result{
		DryRun: req.DryRun, Certificates: []Item{}, Keys: report.Keys, Files: report.Files, IgnoredFiles: report.IgnoredFiles,
		Truncated: report.Truncated, Findings: report.Findings,
	}
	current := 0
	for _, c := range report.Certificates {
		if c.SupersededBy == "" {
			current++
		}
	}
	if req.Name != "" && current > 1 {
		return nil, domain.InvalidError("name can be set only when importing one certificate; the files hold " + strconv.Itoa(current))
	}
	inv := &inventory{store: caller.Store, now: time.Now()}
	for _, c := range report.Certificates {
		if slices.Contains(req.WithKey, c.Fingerprint) {
			c.HasKey = true
			c.Findings = slices.DeleteFunc(c.Findings, func(f certimport.Finding) bool { return f.Code == certimport.CodeNoKey })
		}
		item, err := s.importOne(ctx, caller, req, inv, c)
		if err != nil {
			return nil, err
		}
		out.Certificates = append(out.Certificates, *item)
		if !req.DryRun {
			telemetry.Imported(ctx, string(item.Action))
		}
	}
	for _, c := range report.CAs {
		out.Certificates = append(out.Certificates, Item{
			Certificate: c, Action: Skipped, Reason: ReasonCA, Message: "certificate authorities are stored only as part of a chain",
		})
	}
	return out, nil
}

// checkReferences finds out before anything is stored whether the consumer, profile and destinations exist
// and go together.
func checkReferences(ctx context.Context, store port.TenantStore, req Request) error {
	probe := &domain.Certificate{Name: "probe", ConsumerID: req.ConsumerID, ProfileID: req.ProfileID}
	if err := acmesvc.CheckPolicy(ctx, store, probe); err != nil {
		return err
	}
	return req.setDestinations(probe)
}

func (r Request) setDestinations(c *domain.Certificate) error {
	if r.SetDestinations == nil {
		return nil
	}
	return r.SetDestinations(c)
}

// inventory is what the tenant has, read once for each import.
type inventory struct {
	store port.TenantStore
	now   time.Time
	certs []domain.Certificate
	read  bool
}

func (i *inventory) certificates(ctx context.Context) ([]domain.Certificate, error) {
	if !i.read {
		var err error
		if i.certs, err = i.store.ListCertificates(ctx); err != nil {
			return nil, err
		}
		i.read = true
	}
	return i.certs, nil
}

// plan is a decision about one certificate.
type plan struct {
	Item
	target *domain.Certificate        // to create, or to give a new version
	latest *domain.CertificateVersion // of target, unless it is created
	stored *domain.Certificate        // that has the certificate already, as latest, from an import
}

func (s *Service) importOne(ctx context.Context, caller Caller, req Request, inv *inventory, c certimport.Certificate) (*Item, error) {
	for attempt := 1; ; attempt++ {
		p, err := decide(ctx, req, inv, c)
		if err != nil {
			return nil, err
		}
		if p.target == nil {
			if caller.Resumed && p.stored != nil {
				s.logStored(ctx, caller, domain.AuditCertImport, p.stored, p.latest, map[string]string{"action": string(p.Action), "file": c.Files[0]})
			}
			return &p.Item, nil
		}
		if req.DryRun {
			if p.Action == Created {
				inv.certs = append(inv.certs, *p.target)
			}
			return &p.Item, nil
		}
		v, err := newVersion(&c)
		if err != nil {
			return nil, err
		}
		if p.Action == Created {
			err = caller.Store.ImportCertificate(ctx, p.target, v)
		} else {
			err = caller.Store.AddVersion(ctx, p.target, v, p.latest.Sequence)
		}
		raced := errors.Is(err, port.ErrStored) || errors.Is(err, port.ErrChanged) || errors.Is(err, port.ErrExists)
		if raced && attempt < 3 {
			inv.read = false
			continue
		}
		if err != nil {
			return nil, err
		}
		if p.Action == Created {
			inv.certs = append(inv.certs, *p.target)
		} else {
			inv.read = false
		}
		p.CertificateID, p.VersionID = &p.target.ID, &v.ID
		s.stored(ctx, caller, domain.AuditCertImport, p.target, v, map[string]string{"action": string(p.Action), "file": c.Files[0]})
		return &p.Item, nil
	}
}

func decide(ctx context.Context, req Request, inv *inventory, c certimport.Certificate) (*plan, error) {
	p := &plan{Item: Item{Certificate: c}}
	skip := func(reason Reason, message string) (*plan, error) {
		p.Action, p.Reason, p.Message = Skipped, reason, message
		return p, nil
	}
	certs, err := inv.certificates(ctx)
	if err != nil {
		return nil, err
	}
	versions, err := inv.store.FindVersions(ctx, c.Fingerprint)
	if err != nil {
		return nil, err
	}
	if len(versions) > 0 {
		// The same certificate can be stored several times, for example first without its key.
		v := versions[0]
		if i := slices.IndexFunc(versions, func(v domain.CertificateVersion) bool { return v.HasPrivateKey }); i >= 0 {
			v = versions[i]
		}
		return present(p, req, certs, v), nil
	}
	if c.SupersededBy != "" {
		return skip(ReasonSuperseded, "the files contain a newer version, "+c.SupersededBy)
	}
	if inv.now.After(c.NotAfter) {
		return skip(ReasonExpired, "nothing can use it any more; create a certificate with these names to have a new one issued")
	}
	hosts := hostNames(c.Names)
	domains, err := domain.NormalizeNames(hosts)
	if err != nil {
		return skip(ReasonUnsupportedNames, "it cannot be managed: "+err.Error())
	}
	if len(hosts) < len(c.Names) {
		p.Message = "it also has names that are not host names or IP addresses; a reissued certificate will not have them"
	}
	err = acmesvc.CheckPolicy(ctx, inv.store, &domain.Certificate{Domains: c.Names, ConsumerID: req.ConsumerID, ProfileID: req.ProfileID})
	var invalid domain.InvalidError
	if errors.As(err, &invalid) {
		return skip(ReasonNotPermitted, invalid.Error())
	}
	if err != nil {
		return nil, err
	}

	var older []plan // imported before, and superseded by this one
	var otherIssuer string
	for i := range certs {
		stored := &certs[i]
		if stored.Source != domain.SourceImported || stored.ProviderKind != domain.ProviderKindManual ||
			!sameID(stored.ConsumerID, req.ConsumerID) || !sameNames(stored.Domains, domains) || stored.ID == uuid.Nil {
			continue
		}
		latest, err := inv.store.GetLatestVersion(ctx, stored.ID)
		if err != nil {
			return nil, err
		}
		if latest == nil {
			continue
		}
		leaf := parseLeaf(latest.LeafPEM)
		if leaf == nil {
			continue
		}
		switch c.CompareTo(leaf, latest.HasPrivateKey, inv.now) {
		case certimport.Older:
			p.Name, p.CertificateID = stored.Name, &stored.ID
			return skip(ReasonSuperseded, "certificate "+stored.Name+" already has a newer version")
		case certimport.Newer:
			older = append(older, plan{target: stored, latest: latest})
		case certimport.OtherIssuer:
			otherIssuer = stored.Name
		case certimport.Unrelated, certimport.Independent:
		}
	}
	switch len(older) {
	case 0:
		if otherIssuer != "" {
			return skip(ReasonAmbiguous, "certificate "+otherIssuer+" has the same names but was issued by another CA; to replace it, upload this one as a version of it")
		}
		if slices.ContainsFunc(c.Findings, func(f certimport.Finding) bool { return f.Code == certimport.CodeOtherIssuer }) {
			return skip(ReasonAmbiguous, "the files hold another certificate with the same names from another CA; import the right one by itself")
		}
		return create(p, req, certs, domains)
	case 1:
		target := *older[0].target
		if target.Status == domain.StatusRevoked {
			return skip(ReasonAmbiguous, "certificate "+target.Name+" is revoked; to use it again, upload this one as a version of it")
		}
		target.Status = domain.StatusIssued
		if target.KeyExposed, err = exposed(ctx, inv.store, &c, req.KeyExposed, &target); err != nil {
			return nil, err
		}
		p.Action, p.target, p.latest, p.Name, p.CertificateID = NewVersion, &target, older[0].latest, target.Name, &target.ID
		p.Message = "a newer version of certificate " + target.Name + ", which was imported before"
		return p, nil
	}
	names := make([]string, len(older))
	for i, o := range older {
		names[i] = o.target.Name
	}
	return skip(ReasonAmbiguous, "it could be a new version of "+strings.Join(names, " or ")+"; upload it as a version of the right one")
}

func present(p *plan, req Request, certs []domain.Certificate, v domain.CertificateVersion) *plan {
	p.Action, p.CertificateID, p.VersionID = Present, &v.CertificateID, &v.ID
	for _, stored := range certs {
		if stored.ID != v.CertificateID {
			continue
		}
		p.Name = stored.Name
		if stored.Source == domain.SourceImported {
			p.stored, p.latest = &stored, &v
		}
		switch {
		case p.HasKey && !v.HasPrivateKey:
			p.Reason = ReasonKeyNotStored
			p.Message = "it is stored without its private key; to add the key, upload it as a new version of " + stored.Name
		case p.HasKey && isTrue(req.KeyExposed) && !stored.KeyExposed:
			p.Message = "its private key is in these files, but certificate " + stored.Name + " is not marked as exposed"
		}
	}
	return p
}

func create(p *plan, req Request, certs []domain.Certificate, domains []string) (*plan, error) {
	skip := func(reason Reason, message string) (*plan, error) {
		p.Action, p.Reason, p.Message = Skipped, reason, message
		return p, nil
	}
	p.Name = req.Name
	if p.Name == "" {
		p.Name = p.SuggestedName
	}
	if err := domain.CheckObjectName(p.Name); err != nil {
		return skip(ReasonInvalidName, "import it by itself with another name: "+err.Error())
	}
	for _, stored := range certs {
		if stored.Name == p.Name && sameID(stored.ConsumerID, req.ConsumerID) {
			return skip(ReasonNameTaken, "another certificate has the name "+p.Name+"; import this one by itself with another name")
		}
	}
	cert := &domain.Certificate{
		Name: p.Name, ProviderKind: domain.ProviderKindManual, Source: domain.SourceImported, Status: domain.StatusIssued,
		Domains: domains, ConsumerID: req.ConsumerID, ProfileID: req.ProfileID, KeyExposed: isTrue(req.KeyExposed) && p.HasKey,
		RenewalEnabled: true, // from when it gets an issuer
	}
	if err := req.setDestinations(cert); err != nil {
		return nil, err
	}
	for _, stored := range certs {
		for _, d := range stored.Destinations {
			if slices.ContainsFunc(cert.Destinations, func(own domain.CertificateDestination) bool { return own.ID == d.ID && own.Path == d.Path }) {
				return skip(ReasonPathTaken, "certificate "+stored.Name+" is already delivered to "+d.Path)
			}
		}
	}
	p.Action, p.target = Created, cert
	return p, nil
}

func newVersion(c *certimport.Certificate) (*domain.CertificateVersion, error) {
	v := &domain.CertificateVersion{
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, LeafPEM: c.CertificatePEM(), ChainPEM: c.ChainPEM(), ProviderKind: domain.ProviderKindManual,
	}
	var err error
	if c.HasKey {
		v.PrivateKeyPEM, err = c.PrivateKeyPEM()
	}
	return v, err
}

// stored records a new version and passes it on. It does so even if the caller has gone.
func (s *Service) stored(ctx context.Context, caller Caller, action domain.AuditAction, c *domain.Certificate, v *domain.CertificateVersion, details map[string]string) {
	ctx = context.WithoutCancel(ctx)
	s.logStored(ctx, caller, action, c, v, details)
	if s.Stored == nil {
		return
	}
	if err := s.Stored(ctx, caller.TenantID, c.ID); err != nil {
		slog.ErrorContext(ctx, "queue delivery of a new version", "tenant_id", caller.TenantID, "certificate_id", c.ID, "error", err)
	}
}

// logStored records in the audit log, once for each version, how it got here.
func (s *Service) logStored(ctx context.Context, caller Caller, action domain.AuditAction, c *domain.Certificate, v *domain.CertificateVersion, details map[string]string) {
	details["name"], details["version_id"], details["fingerprint"] = c.Name, v.ID.String(), v.Fingerprint
	details["has_private_key"], details["key_exposed"] = strconv.FormatBool(v.HasPrivateKey), strconv.FormatBool(c.KeyExposed)
	if c.ConsumerID != nil {
		details["consumer_id"] = c.ConsumerID.String()
	}
	_ = s.Audit.Log(ctx, caller.TenantID, domain.AuditEvent{
		ID: domain.AuditEventID(v.ID, "stored"), Actor: caller.Actor, Action: action, ResourceType: "certificate", ResourceID: c.ID.String(), Details: details,
	})
}

func isTrue(b *bool) bool { return b != nil && *b }

// exposed says whether others may have the key of c, which is about to become the newest version of cert.
// Without a word from the caller, the key of the current version stays as it is marked. Any other key that
// was used before counts as exposed, because the mark for it was lost when another key took its place. So does a
// key that was revoked for key_compromise, whatever the caller says.
func exposed(ctx context.Context, store port.TenantStore, c *certimport.Certificate, said *bool, cert *domain.Certificate) (bool, error) {
	if compromised, err := store.KeyCompromised(ctx, chcrypto.CertificateKeyHash(c.CertificatePEM())); compromised || err != nil {
		return compromised, err
	}
	if said != nil && (c.HasKey || !*said) {
		return *said, nil
	}
	versions, err := store.ListVersions(ctx, cert.ID)
	if err != nil {
		return false, err
	}
	slices.SortFunc(versions, func(a, b domain.CertificateVersion) int { return cmp.Compare(b.Sequence, a.Sequence) })
	for i, v := range versions {
		if sameKey(c.CertificatePEM(), v.LeafPEM) {
			return i > 0 || cert.KeyExposed, nil
		}
	}
	return false, nil
}

func sameKey(a, b []byte) bool {
	x, y := parseLeaf(a), parseLeaf(b)
	if x == nil || y == nil {
		return false
	}
	pub, ok := x.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(y.PublicKey)
}

// parseLeaf returns nil for what older versions stored without checking it.
func parseLeaf(text []byte) *x509.Certificate {
	b, _ := pem.Decode(text)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// hostNames returns the names that a managed certificate can have.
func hostNames(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		_, err := domain.NormalizeNames([]string{n})
		return err != nil
	})
}

// canonical makes different spellings of a name equal.
func canonical(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.Unmap().String()
	}
	return name
}

func sameNames(a, b []string) bool {
	set := func(names []string) []string {
		out := make([]string, len(names))
		for i, n := range names {
			out[i] = canonical(n)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(set(a), set(b))
}

func sameID(a, b *uuid.UUID) bool { return a == b || (a != nil && b != nil && *a == *b) }
