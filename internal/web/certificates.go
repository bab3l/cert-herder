package web

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/api/apierr"
	"github.com/bab3l/cert-herder/internal/apiauth"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

func (c *call) mayWrite() bool { return c.may(apiauth.CertificatesWrite) }

// choices are the objects that a certificate can refer to.
type choices struct {
	issuers, profiles, consumers, destinations []object
}

func (c *call) choices() (ch choices, err error) {
	for path, list := range map[string]*[]object{
		"/issuers": &ch.issuers, "/profiles": &ch.profiles, "/consumers": &ch.consumers, "/destinations": &ch.destinations,
	} {
		if *list, err = get[[]object](c, path); err != nil {
			return ch, err
		}
	}
	return ch, nil
}

// nameOf returns the name of the object with the ID, or "" if there is none.
func nameOf(list []object, id string) string {
	for _, o := range list {
		if o.text("id") == id {
			return o.text("name")
		}
	}
	return ""
}

// current is the certificate's newest version with what only the certificate itself says.
type current struct {
	version
	Subject, Issuer, Key string
	Names                []string
}

type certificateView struct {
	also, stillValid []version // after a revocation
	page
	certificate
	choices
	health             health
	current            *current
	versions           []version
	issuing            []job
	deliveries         []delivery
	older              []delivery // of earlier versions and former destinations
	mayWrite, mayReadK bool
	maySign            bool
	active             bool // something is about to change, so look again soon
	pollEnded          bool // this answers the last look, so the notice about progress goes
	poll               string
	now                time.Time
}

const shownJobs = 10

func (c *call) certificate() (*certificate, error) {
	id, err := c.id("id")
	if err != nil {
		return nil, err
	}
	cert, err := get[certificate](c, "/certificates/"+id)
	return &cert, err
}

func certificatePage(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	v := certificateView{
		page: c.page(cert.Name, "/"), certificate: *cert, mayWrite: c.mayWrite(), mayReadK: c.may(apiauth.PrivateKeysRead), now: c.now,
		maySign: c.may(apiauth.CSRSign),
	}
	if v.choices, err = c.choices(); err != nil {
		return err
	}
	base := "/certificates/" + cert.ID
	if v.versions, err = get[[]version](c, base+"/versions"); err != nil {
		return err
	}
	if len(v.versions) > 0 {
		full, err := get[version](c, base+"/versions/"+v.versions[0].ID)
		if err != nil {
			return err
		}
		v.current = describe(full)
	}
	v.also, v.stillValid = c.revocationResult(v.versions)
	jobs, err := get[[]job](c, base+"/jobs")
	if err != nil {
		return err
	}
	for _, j := range jobs {
		v.active = v.active || j.State == "running" || j.State == "queued" && (j.NextAttemptAt == nil || j.NextAttemptAt.Before(c.now.Add(time.Minute)))
		if strings.HasPrefix(j.Kind, "cert.") && len(v.issuing) < shownJobs {
			v.issuing = append(v.issuing, j)
		}
	}
	deliveries, err := get[[]delivery](c, base+"/deliveries")
	if err != nil {
		return err
	}
	for _, d := range deliveries {
		if d.Current {
			v.deliveries = append(v.deliveries, d)
		} else {
			v.older = append(v.older, d)
		}
	}
	if v.health, err = c.judge(cert.ID, v.destinations); err != nil {
		return err
	}
	v.showProgress(c.URL.Query().Get("done"), c.Header.Get("HX-Request") != "")
	return c.render(http.StatusOK, certificateDetails(v))
}

// pollPath keeps the notice in the address, so that the pages that replace this one still have it.
func (v *certificateView) pollPath() string {
	if v.poll != "" {
		return v.path() + "?done=" + url.QueryEscape(v.poll)
	}
	return v.path()
}

// showProgress makes a notice that promises progress true: once nothing is going on, it is shortened, and the
// page that asked for the progress loses it.
func (v *certificateView) showProgress(done string, polled bool) {
	over, promises := progressOver[done]
	switch {
	case !promises:
	case v.active:
		v.poll = done
	case polled:
		v.Notice, v.pollEnded = "", true
	default:
		v.Notice = over
	}
}

// judge returns the state of one certificate.
func (c *call) judge(id string, destinations []object) (health, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return health{}, err
	}
	list, err := c.store().CertificateOverviews(c.Context(), &parsed)
	if err != nil {
		return health{}, err
	}
	if len(list) == 0 {
		return health{}, port.ErrNotFound
	}
	names := map[uuid.UUID]string{}
	for _, d := range destinations {
		if did, err := uuid.Parse(d.text("id")); err == nil {
			names[did] = d.text("name")
		}
	}
	return assess(&list[0], names, c.now, c.h.RenewalLead), nil
}

func describe(v version) *current {
	out := &current{version: v}
	b, _ := pem.Decode([]byte(v.CertificatePEM))
	if b == nil {
		return out
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return out
	}
	out.Subject, out.Issuer, out.Names = leaf.Subject.String(), leaf.Issuer.String(), leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		out.Key = fmt.Sprintf("RSA, %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		out.Key = "ECDSA, " + k.Params().Name
	case ed25519.PublicKey:
		out.Key = "Ed25519"
	}
	return out
}

// providers are the CAs that a certificate can name itself, without a configured issuer.
var providers = []link{
	{string(domain.ACMELetsEncrypt), "Let's Encrypt"},
	{string(domain.ACMELetsEncryptStaging), "Let's Encrypt staging (not trusted, for tests)"},
	{string(domain.ACMEZeroSSL), "ZeroSSL"},
	{string(domain.ACMEGoogleTrust), "Google Trust Services"},
	{string(domain.ACMEGoogleTrustTest), "Google Trust Services test (not trusted)"},
	{string(domain.ACMESectigoDV), "Sectigo DV"},
	{string(domain.ACMESSLcomDV_RSA), "SSL.com DV (RSA)"},
	{string(domain.ACMEDigiCert), "DigiCert"},
}

func providerName(id string) string {
	for _, p := range providers {
		if p.Path == id {
			return p.Text
		}
	}
	return id
}

// issuerName says where the certificate comes from.
func (v *certificateView) issuerName() string {
	switch {
	case v.manual():
		return "None: requested from a CA by hand"
	case v.IssuerID != "":
		return nameOf(v.issuers, v.IssuerID)
	case v.ACMEProvider == string(domain.ACMECustom):
		return v.CustomACMEURL
	}
	return providerName(v.ACMEProvider)
}

// internalIssuer reports whether the issuer is a CA of our own, which needs no proof of ownership.
func internalIssuer(o object) bool {
	return domain.IssuerType(o.text("type")).ProviderKind() == domain.ProviderKindInternal
}

func (ch choices) issuersThat(internal bool) []object {
	var out []object
	for _, i := range ch.issuers {
		if internalIssuer(i) == internal {
			out = append(out, i)
		}
	}
	return out
}

type certificateForm struct {
	page
	form
	choices
	// cert is the one being edited, or nil for a new one.
	cert *certificate
	// extra is the certificate's own CA if it is none of those offered.
	extra *link
}

// The values of the form's choice of an issuer.
const (
	sourceManual = "manual"
	sourceIssuer = "issuer:"
	sourceACME   = "acme:"
)

func newCertificatePage(c *call) error {
	f := form{v: map[string][]string{"renewal_enabled": {"on"}, "issue": {"on"}}}
	ch, err := c.choices()
	if err != nil {
		return err
	}
	if len(ch.issuers) == 1 {
		f.v["source"] = []string{sourceIssuer + ch.issuers[0].text("id")}
	}
	return c.certificateForm(http.StatusOK, nil, f)
}

func (c *call) certificateForm(status int, cert *certificate, f form) error {
	ch, err := c.choices()
	if err != nil {
		return err
	}
	title := "New certificate"
	v := certificateForm{form: f, choices: ch, cert: cert}
	if cert != nil {
		title = "Edit " + cert.Name
		if p := cert.ACMEProvider; !cert.manual() && cert.IssuerID == "" && !slices.ContainsFunc(providers, func(l link) bool { return l.Path == p }) {
			v.extra = &link{sourceACME + p, "As it is now: " + p + " " + cert.CustomACMEURL}
		}
	}
	v.page = c.page(title, "/")
	return c.render(status, certificateEditor(v))
}

func editCertificatePage(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	return c.certificateForm(http.StatusOK, cert, form{v: cert.values()})
}

// values fills the form with what is stored.
func (c *certificate) values() map[string][]string {
	v := map[string][]string{
		"name": {c.Name}, "domains": {strings.Join(c.Domains, "\n")}, "profile_id": {c.ProfileID}, "consumer_id": {c.ConsumerID},
		"challenge_type": {c.ChallengeType}, "destination_ids": c.DestinationIDs,
		"revision": {strconv.FormatInt(c.Revision, 10)},
	}
	switch {
	case c.manual():
		v["source"] = []string{sourceManual}
	case c.IssuerID != "":
		v["source"] = []string{sourceIssuer + c.IssuerID}
	default:
		v["source"] = []string{sourceACME + c.ACMEProvider}
	}
	if c.RenewalEnabled {
		v["renewal_enabled"] = []string{"on"}
	}
	v["lead_days"] = []string{toDays(c.RenewalLeadSeconds)}
	if c.SunsetAt != nil {
		v["sunset_at"] = []string{c.SunsetAt.UTC().Format(inputTime)}
	}
	return v
}

const (
	inputTime   = "2006-01-02T15:04"
	daySeconds  = 24 * 60 * 60
	maxDays     = 10 * 365 // as in the API
	badDays     = domain.InvalidError("Enter a number of days above 0 and up to 3650, such as 30, or leave the field empty.")
	badTimeText = domain.InvalidError("Enter the time as YYYY-MM-DDTHH:MM, in UTC.")
)

func toDays(seconds *int) string {
	if seconds == nil {
		return ""
	}
	return strconv.FormatFloat(float64(*seconds)/daySeconds, 'f', -1, 64)
}

// fromDays returns nil for an empty field.
func fromDays(s string) (*int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	d, err := strconv.ParseFloat(s, 64)
	if err != nil || !(d > 0 && d <= maxDays) {
		return nil, badDays
	}
	n := max(1, int(math.Round(d*daySeconds)))
	return &n, nil
}

// fromInputTime reads a datetime-local field, which has no time zone, as UTC.
func fromInputTime(s string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	for _, layout := range []string{inputTime, "2006-01-02T15:04:05", time.RFC3339, "2006-01-02 15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t, nil
		}
	}
	return nil, badTimeText
}

func splitWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// orNil makes an empty ID null in JSON.
func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// certificateInput reads the form into what the API expects. old is nil for a new certificate.
func (c *call) certificateInput(old *certificate) (map[string]any, error) {
	in := map[string]any{
		"name": strings.TrimSpace(c.PostFormValue("name")), "domains": splitWords(c.PostFormValue("domains")),
		"profile_id": orNil(c.PostFormValue("profile_id")), "consumer_id": orNil(c.PostFormValue("consumer_id")),
		"renewal_enabled": c.PostFormValue("renewal_enabled") != "", "challenge_type": c.PostFormValue("challenge_type"),
		"destination_ids": append([]string{}, c.PostForm["destination_ids"]...),
		"provider_kind":   "acme", "issuer_id": nil, "acme_provider": "", "custom_acme_url": "",
	}
	source := c.PostFormValue("source")
	if id, ok := strings.CutPrefix(source, sourceIssuer); ok {
		in["issuer_id"] = orNil(id)
		delete(in, "provider_kind") // the API picks it from the issuer's type
		issuers, err := get[[]object](c, "/issuers")
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(issuers, func(i object) bool { return i.text("id") == id && internalIssuer(i) }) {
			delete(in, "challenge_type") // the form cannot hide it everywhere, and our own CAs need no proof
		}
	} else if p, ok := strings.CutPrefix(source, sourceACME); ok {
		in["acme_provider"] = p
		if old != nil && p == old.ACMEProvider {
			in["custom_acme_url"] = old.CustomACMEURL
		}
	} else if source == sourceManual {
		in["provider_kind"] = sourceManual
	} else {
		return nil, domain.InvalidError("Choose where the certificate comes from.")
	}
	if old != nil {
		in["revision"] = c.revision()
	}
	lead, err := fromDays(c.PostFormValue("lead_days"))
	if err != nil {
		return nil, err
	}
	in["renewal_lead_seconds"] = lead
	raw := c.PostFormValue("sunset_at")
	if old != nil && old.SunsetAt != nil && raw == old.SunsetAt.UTC().Format(inputTime) {
		return in, nil // unchanged; the field does not show the seconds
	}
	sunset, err := fromInputTime(raw)
	if err != nil {
		return nil, err
	}
	in["sunset_at"] = sunset
	return in, nil
}

func createCertificate(c *call) error {
	var cert certificate
	in, err := c.certificateInput(nil)
	if err == nil {
		err = c.api(http.MethodPost, "/certificates", in, &cert)
	}
	if err != nil {
		e := c.explain(err)
		return c.certificateForm(e.Status, nil, form{v: c.PostForm, Error: e.Message})
	}
	if cert.manual() || c.PostFormValue("issue") == "" {
		return c.done(cert.path(), "created")
	}
	if err := c.api(http.MethodPost, "/certificates/"+cert.ID+"/issue", nil, nil); err != nil {
		_ = c.explain(err) // logs what is not the user's fault
		return c.done(cert.path(), "created-unqueued")
	}
	return c.done(cert.path(), "created-queued")
}

func updateCertificate(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	in, err := c.certificateInput(cert)
	if err == nil {
		err = c.api(http.MethodPatch, "/certificates/"+cert.ID, in, nil)
	}
	if outdated(err) {
		return c.certificateConflict()
	}
	if err != nil {
		e := c.explain(err)
		return c.certificateForm(e.Status, cert, form{v: c.PostForm, Error: e.Message})
	}
	return c.done(cert.path(), "saved")
}

func (c *call) certificateConflict() error {
	cert, err := c.certificate() // as it is now
	if err != nil {
		return err
	}
	ch, err := c.choices()
	if err != nil {
		return err
	}
	sources := append(objectLinks(sourceIssuer, ch.issuers), link{sourceManual, "I request it from a CA myself"})
	for _, p := range providers {
		sources = append(sources, link{sourceACME + p.Path, p.Text})
	}
	settings := []setting{
		{"name", "Name", showText}, {"domains", "Domains", showLines}, {"source", "Issuer", showChoice(sources)}, {"challenge_type", "Proof", showProof},
		{"profile_id", "Profile", showChoice(objectLinks("", ch.profiles))}, {"consumer_id", "Consumer", showChoice(objectLinks("", ch.consumers))},
		{"destination_ids", "Destinations", showChoice(objectLinks("", ch.destinations))}, {"renewal_enabled", "Renew automatically", showBox},
		{"lead_days", "Days before expiry", showText}, {"sunset_at", "Stop renewing after (UTC)", showText},
	}
	shown := conflict(settings, cert.values(), c.PostForm)
	if len(shown.changes) == 0 { // as after a double click
		return c.done(cert.path(), "saved")
	}
	return c.certificateForm(http.StatusConflict, cert, shown)
}

// issueCertificate issues the first version, or renews.
func issueCertificate(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	versions, err := get[[]version](c, "/certificates/"+cert.ID+"/versions")
	if err != nil {
		return err
	}
	action := "/renew"
	switch {
	case cert.revokedStatus(): // renewing is refused
		if c.PostFormValue("confirm") == "" {
			return c.issueAgain(http.StatusBadRequest, cert, "Tick the box to confirm.")
		}
		action = "/issue"
	case len(versions) == 0:
		action = "/issue"
	}
	if err := c.api(http.MethodPost, "/certificates/"+cert.ID+action, nil, nil); err != nil {
		return err
	}
	return c.done(cert.path(), "queued")
}

func deliverCertificate(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	if err := c.api(http.MethodPost, "/certificates/"+cert.ID+"/deliver", nil, nil); err != nil {
		return err
	}
	return c.done(cert.path(), "deliver")
}

func createCSR(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	var csr []byte
	if err := c.api(http.MethodPost, "/certificates/"+cert.ID+"/csr", map[string]string{"key_type": c.PostFormValue("key_type")}, &csr); err != nil {
		return err
	}
	return c.attachment(cert.Name+".csr", csr)
}

func (c *call) deletion(cert *certificate) confirmation {
	text := []string{"This deletes all versions of the certificate and their private keys from cert-herder. It cannot be undone."}
	if len(cert.DestinationIDs) > 0 {
		text = append(text, "What was delivered stays at the destinations. Delete it there yourself if it is no longer needed.")
	}
	return confirmation{
		Title: "Delete " + cert.Name + "?", Action: cert.path() + "/delete", Button: "Delete certificate", Cancel: cert.path(),
		Text: append(text, "The certificate is not revoked at the CA."),
	}
}

func (c *call) confirm(status int, section string, q confirmation) error {
	return c.render(status, confirmationPage(c.page(q.Title, section), q))
}

func deleteCertificatePage(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, "/", c.deletion(cert))
}

func deleteCertificate(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	if err := c.api(http.MethodDelete, "/certificates/"+cert.ID, nil, nil); err != nil {
		e, q := c.explain(err), c.deletion(cert)
		q.Error = e.Message
		return c.confirm(e.Status, "/", q)
	}
	return c.done("/", "deleted")
}

// pathVersion returns the certificate and version named in the path.
func (c *call) pathVersion() (*certificate, *version, error) {
	cert, err := c.certificate()
	if err != nil {
		return nil, nil, err
	}
	id, err := c.id("version_id")
	if err != nil {
		return nil, nil, err
	}
	v, err := get[version](c, "/certificates/"+cert.ID+"/versions/"+id)
	return cert, &v, err
}

func downloadVersion(c *call) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	name := cert.Name + "-" + strconv.FormatInt(v.Sequence, 10)
	switch c.URL.Query().Get("part") {
	case "certificate":
		return c.attachment(name+".crt", []byte(v.CertificatePEM))
	case "chain":
		if v.ChainPEM == "" {
			return apierr.New(http.StatusNotFound, "no_chain", "This version was stored without a chain.")
		}
		return c.attachment(name+"-chain.pem", []byte(v.ChainPEM))
	}
	return c.attachment(name+"-fullchain.pem", []byte(strings.TrimRight(v.CertificatePEM, "\n")+"\n"+v.ChainPEM))
}

var noPrivateKey = apierr.New(http.StatusNotFound, "no_private_key", "cert-herder does not have the private key of this version.")

func keyQuestion(cert *certificate, v *version) confirmation {
	return confirmation{
		Title:  "Download the private key of " + cert.Name + "?",
		Action: cert.path() + "/versions/" + v.ID + "/private-key", Button: "Download private key", Cancel: cert.path(),
		Text: []string{
			fmt.Sprintf("This is the key of version %d, unencrypted. Whoever has it can pose as this service until %s.", v.Sequence, formatTime(v.NotAfter)),
			"The download is recorded in the audit log with your name.",
		},
		Tick: "I need the key and will keep it safe",
	}
}

func privateKeyPage(c *call) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	if !v.HasPrivateKey {
		return noPrivateKey
	}
	return c.confirm(http.StatusOK, "/", keyQuestion(cert, v))
}

// downloadPrivateKey uses the API's own way to read a key, which records it first.
func downloadPrivateKey(c *call) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	if c.PostFormValue("confirm") == "" {
		q := keyQuestion(cert, v)
		q.Error = confirmDownload
		return c.confirm(http.StatusBadRequest, "/", q)
	}
	var key []byte
	if err := c.api(http.MethodGet, "/certificates/"+cert.ID+"/versions/"+v.ID+"/private-key", nil, &key); err != nil {
		return err
	}
	return c.attachment(cert.Name+"-"+strconv.FormatInt(v.Sequence, 10)+".key", key)
}
