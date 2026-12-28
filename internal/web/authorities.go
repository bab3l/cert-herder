package web

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// The pages of the CAs of built-in issuers. Everything that cannot be undone is confirmed on a page of its own.

type rootCA struct {
	ID            string     `json:"id"`
	NotAfter      time.Time  `json:"not_after"`
	HasKey        bool       `json:"has_key"`
	KeyExportedAt *time.Time `json:"key_exported_at"`
}

type authority struct {
	ID                    string     `json:"id"`
	State                 string     `json:"state"`
	Subject               string     `json:"subject"`
	NotBefore             *time.Time `json:"not_before"`
	NotAfter              *time.Time `json:"not_after"`
	PermittedDNSNames     []string   `json:"permitted_dns_names"`
	ClientOnly            bool       `json:"client_only"`
	CSRPEM                string     `json:"csr_pem"`
	CRLURL                string     `json:"crl_url"`
	CertificatesIssued    int        `json:"certificates_issued"`
	CertificatesUnexpired int        `json:"certificates_unexpired"`
	Warning               string     `json:"warning"`
	Root                  *rootCA    `json:"root"`
	CreatedAt             time.Time  `json:"created_at"`
	RevokedAt             *time.Time `json:"revoked_at"`
	RevocationReason      string     `json:"revocation_reason"`
}

func (a *authority) pending() bool { return a.State == "pending" }
func (a *authority) revoked() bool { return a.RevokedAt != nil }

// name is what to call it. A CA that waits for its certificate has its name in the request only.
func (a *authority) name() string {
	if a.Subject == "" {
		if csr, err := crypto.ParseCSR([]byte(a.CSRPEM)); err == nil && csr.Subject.CommonName != "" {
			return csr.Subject.CommonName
		}
		return "CA requested on " + a.CreatedAt.UTC().Format("2006-01-02")
	}
	for part := range strings.SplitSeq(a.Subject, ",") {
		if cn, ok := strings.CutPrefix(part, "CN="); ok {
			return cn
		}
	}
	return a.Subject
}

// state says in plain words where the CA is, and what it still does.
func (a *authority) state(now time.Time) (string, level, string) {
	switch {
	case a.pending():
		return "Waiting for its certificate", neutral, "cert-herder has made its key and a signing request (CSR). " +
			"Have your offline root sign the request and upload the result. Until then it signs nothing."
	case a.revoked():
		return "Revoked", bad, "It signs nothing any more. Its root leaves the trust bundle, unless another CA has the same root."
	case a.NotAfter != nil && !a.NotAfter.After(now):
		return "Expired", bad, "It and its certificates are no longer valid."
	case a.State == "ready":
		return "Ready, not signing yet", neutral, "Its root is in the trust bundle already. Activate it once every program that must trust it has the bundle."
	case a.State == "active":
		return "Active", good, "It signs new certificates and the revocation list."
	}
	return "Retired", neutral, "It signs no new certificates. It still signs the revocation list, and stays in the trust bundle until its last certificate has expired; " +
		"an imported CA stays until it expires itself."
}

// trusted reports whether it may be in the trust bundle. Which retired ones are, only the API knows.
func (a *authority) trusted(now time.Time) bool {
	return !a.pending() && !a.revoked() && a.NotAfter != nil && a.NotAfter.After(now)
}

func (a *authority) rootText() string {
	r := a.Root
	switch {
	case r == nil && a.pending():
		return "Kept by you: cert-herder never sees its key."
	case r == nil:
		return "Kept elsewhere. cert-herder cannot sign or revoke with it."
	case r.HasKey && r.KeyExportedAt == nil:
		return "Made here, and its key is still here. Export it, keep it offline, and then delete it here."
	case r.HasKey:
		return "Its key was exported on " + formatTime(*r.KeyExportedAt) + " and is still here too."
	case r.KeyExportedAt != nil:
		return "Its key was exported on " + formatTime(*r.KeyExportedAt) + " and deleted here."
	}
	return "Its key was deleted here without an export."
}

type caList struct {
	issuer   string // the issuer's page
	items    []authority
	mayWrite bool
	now      time.Time
}

func (l *caList) path(a authority, action string) string {
	return l.issuer + "/authorities/" + a.ID + "/" + action
}
func (l *caList) trusted() bool {
	return slices.ContainsFunc(l.items, func(a authority) bool { return a.trusted(l.now) })
}

// distrusted reports whether there were CAs to trust, and none is left.
func (l *caList) distrusted() bool {
	return !l.trusted() && slices.ContainsFunc(l.items, func(a authority) bool { return !a.pending() })
}

func (c *call) authorities(issuerID string) (*caList, error) {
	items, err := get[[]authority](c, "/issuers/"+issuerID+"/authorities")
	return &caList{
		issuer: "/web/issuers/" + issuerID, items: items, mayWrite: c.may(apiauth.CAManage), now: c.now,
	}, err
}

// builtin returns the built-in issuer named in the path.
func (c *call) builtin() (object, *caList, error) {
	id, err := c.id("id")
	if err != nil {
		return nil, nil, err
	}
	issuer, err := get[object](c, "/issuers/"+id)
	if err == nil && issuer.text("type") != string(domain.IssuerBuiltin) {
		err = apierr.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	list, err := c.authorities(id)
	return issuer, list, err
}

// caInPath returns the issuer and the CA named in the path.
func (c *call) caInPath() (object, *caList, authority, error) {
	issuer, list, err := c.builtin()
	if err != nil {
		return nil, nil, authority{}, err
	}
	id, err := c.id("authority_id")
	if err != nil {
		return nil, nil, authority{}, err
	}
	i := slices.IndexFunc(list.items, func(a authority) bool { return a.ID == id })
	if i < 0 {
		return nil, nil, authority{}, apierr.ErrNotFound
	}
	return issuer, list, list.items[i], nil
}

// api returns the path in the API of a CA of the issuer.
func (l *caList) api(a authority) string {
	return strings.TrimPrefix(l.issuer, "/web") + "/authorities/" + a.ID
}

func authorityRoutes() []route {
	const (
		issuer = "/web/issuers/{id}"
		one    = issuer + "/authorities/{authority_id}"
	)
	list := []route{
		{"GET", issuer + "/trust-bundle", apiauth.InventoryRead, downloadTrustBundle},
		{"GET", issuer + "/authorities/new", apiauth.CAManage, newAuthorityPage},
		{"POST", issuer + "/authorities", apiauth.CAManage, createAuthority},
		{"GET", one + "/csr", apiauth.CAManage, downloadCACSR},
		{"GET", one + "/certificate", apiauth.CAManage, completePage},
		{"POST", one + "/certificate", apiauth.CAManage, completeAuthority},
		{"GET", one + "/export-root-key", apiauth.CAManage, exportRootPage},
		{"POST", one + "/export-root-key", apiauth.CAManage, exportRootKey},
	}
	for name, a := range caActions {
		list = append(list, route{"GET", one + "/" + name, apiauth.CAManage, a.page}, route{"POST", one + "/" + name, apiauth.CAManage, a.do})
	}
	return list
}

func downloadTrustBundle(c *call) error {
	issuer, _, err := c.builtin()
	if err != nil {
		return err
	}
	var bundle []byte
	if err := c.api(http.MethodGet, "/issuers/"+issuer.text("id")+"/trust-bundle", nil, &bundle); err != nil {
		var e *apierr.Error
		if errors.As(err, &e) && e.Code == "no_trusted_ca" {
			return apierr.New(http.StatusConflict, e.Code, noTrustedCA)
		}
		return err
	}
	return c.attachment(issuer.text("name")+"-trust.pem", bundle)
}

func downloadCACSR(c *call) error {
	issuer, _, a, err := c.caInPath()
	if err != nil {
		return err
	}
	if a.CSRPEM == "" {
		return apierr.New(http.StatusNotFound, "no_csr", "This CA has its certificate already.")
	}
	return c.attachment(issuer.text("name")+"-ca.csr", []byte(a.CSRPEM))
}

const noTrustedCA = "There is no CA left to trust. Stop using any trust bundle that you have from here, " +
	"and refuse the client certificates of this issuer until there is a new one."

// The ways to add a CA.
const (
	methodGenerate = "generate"
	methodCSR      = "csr"
	methodImport   = "import"
)

type newCA struct {
	page
	form
	issuer object
	method string // empty to choose one
	roots  []link // that another CA can be signed by
}

func (v *newCA) path() string { return "/web/issuers/" + v.issuer.text("id") }

func (c *call) newCA(status int, f form) error {
	issuer, list, err := c.builtin()
	if err != nil {
		return err
	}
	v := newCA{form: f, issuer: issuer, method: f.get("method")}
	for _, a := range list.items {
		if a.Root != nil && a.Root.HasKey {
			v.roots = append(v.roots, link{a.ID, "The root of " + a.name()})
		}
	}
	v.page = c.page("Add a CA to "+issuer.text("name"), "/web/issuers")
	return c.render(status, newAuthorityView(v))
}

func newAuthorityPage(c *call) error {
	_, list, err := c.builtin()
	if err != nil {
		return err
	}
	f := form{v: map[string][]string{}}
	switch m := c.URL.Query().Get("method"); m {
	case methodGenerate, methodCSR, methodImport:
		f.v["method"] = []string{m}
	}
	if !slices.ContainsFunc(list.items, func(a authority) bool { return a.State == "active" }) {
		f.v["activate"] = []string{"on"}
	}
	return c.newCA(http.StatusOK, f)
}

const badYears = domain.InvalidError("Enter a number of years above 0 and up to 30, or leave the field empty.")

func fromYears(s string) (int, error) {
	if s = strings.TrimSpace(s); s == "" {
		return 0, nil
	}
	y, err := strconv.ParseFloat(s, 64)
	if err != nil || !(y > 0 && y <= 30) {
		return 0, badYears
	}
	return int(y * 365 * daySeconds), nil
}

// textOrFile returns what was pasted into a field, or else the file chosen next to it.
func (c *call) textOrFile(name string) (string, error) {
	if text := strings.TrimSpace(c.PostFormValue(name)); text != "" {
		return text, nil
	}
	if c.MultipartForm != nil {
		if files := c.MultipartForm.File[name+"_file"]; len(files) > 0 {
			f, err := files[0].Open()
			if err != nil {
				return "", err
			}
			b, err := io.ReadAll(f)
			_ = f.Close()
			return string(b), err
		}
	}
	return "", nil
}

func (c *call) authorityInput() (map[string]any, error) {
	method := c.PostFormValue("method")
	in := map[string]any{"method": method}
	activate := c.PostFormValue("activate") != ""
	if method == methodImport {
		cert, err := c.textOrFile("certificate_pem")
		if err != nil {
			return nil, err
		}
		key, err := c.textOrFile("private_key_pem")
		if err != nil {
			return nil, err
		}
		in["certificate_pem"], in["private_key_pem"], in["activate"] = cert, key, activate
		return in, nil
	}
	value := func(name string) string { return strings.TrimSpace(c.PostFormValue(name)) }
	in["subject"] = map[string]string{"common_name": value("common_name"), "organization": value("organization"), "country": strings.ToUpper(value("country"))}
	in["key_type"] = value("key_type")
	if method != methodGenerate {
		return in, nil
	}
	for field, name := range map[string]string{"lifetime_seconds": "years", "root_lifetime_seconds": "root_years"} {
		seconds, err := fromYears(c.PostFormValue(name))
		if err != nil {
			return nil, err
		}
		if seconds != 0 {
			in[field] = seconds
		}
	}
	if names := splitWords(c.PostFormValue("permitted_dns_names")); len(names) > 0 {
		in["permitted_dns_names"] = names
	}
	if root := value("same_root_as"); root != "" {
		if _, err := uuid.Parse(root); err != nil {
			return nil, domain.InvalidError("Choose a root from the list.")
		}
		in["same_root_as"] = root
	}
	in["client_only"], in["activate"] = c.PostFormValue("client_only") != "", activate
	return in, nil
}

func createAuthority(c *call) error {
	issuer, _, err := c.builtin()
	if err != nil {
		return err
	}
	in, err := c.authorityInput()
	if err == nil {
		err = c.api(http.MethodPost, "/issuers/"+issuer.text("id")+"/authorities", in, nil)
	}
	if err != nil {
		e := c.explain(err)
		e.Message = strings.ReplaceAll(e.Message, "common_name", "the name of the CA")
		v := map[string][]string{}
		// Never the private key.
		for _, name := range []string{
			"method", "common_name", "organization", "country", "key_type", "years", "root_years", "permitted_dns_names",
			"same_root_as", "client_only", "activate", "certificate_pem",
		} {
			v[name] = c.PostForm[name]
		}
		return c.newCA(e.Status, form{v: v, Error: e.Message})
	}
	return c.done("/web/issuers/"+issuer.text("id"), "ca-created")
}

type completeView struct {
	page
	form
	issuer string
	a      authority
}

func (c *call) complete(status int, issuer object, a authority, f form) error {
	if !a.pending() {
		return apierr.New(http.StatusConflict, "not_pending", "This CA has its certificate already.")
	}
	v := completeView{form: f, issuer: "/web/issuers/" + issuer.text("id"), a: a}
	v.page = c.page("Upload the certificate of "+a.name(), "/web/issuers")
	return c.render(status, completeAuthorityView(v))
}

func completePage(c *call) error {
	issuer, _, a, err := c.caInPath()
	if err != nil {
		return err
	}
	return c.complete(http.StatusOK, issuer, a, form{})
}

func completeAuthority(c *call) error {
	issuer, list, a, err := c.caInPath()
	if err != nil {
		return err
	}
	text, err := c.textOrFile("certificate_pem")
	if err != nil {
		return err
	}
	if err := c.api(http.MethodPost, list.api(a)+"/certificate", map[string]string{"certificate_pem": text}, nil); err != nil {
		e := c.explain(err)
		return c.complete(e.Status, issuer, a, form{v: map[string][]string{"certificate_pem": {text}}, Error: e.Message})
	}
	return c.done(list.issuer, "ca-completed")
}

// caAction is something that is done to a CA after a question.
type caAction struct {
	// question returns what to ask, or why it cannot be done.
	question func(l *caList, a authority) (confirmation, error)
	// run does it, and returns the notice to show.
	run func(c *call, l *caList, a authority) (string, error)
}

func (x caAction) ask(c *call, status int, message string) error {
	_, list, a, err := c.caInPath()
	if err != nil {
		return err
	}
	q, err := x.question(list, a)
	if err != nil {
		return err
	}
	q.Cancel, q.Error = list.issuer, message
	return c.confirm(status, "/web/issuers", q)
}

func (x caAction) page(c *call) error { return x.ask(c, http.StatusOK, "") }

func (x caAction) do(c *call) error {
	_, list, a, err := c.caInPath()
	if err != nil {
		return err
	}
	q, err := x.question(list, a)
	if err != nil {
		return err
	}
	switch {
	case c.PostFormValue("confirm") == "":
		return x.ask(c, http.StatusBadRequest, "Tick the box to confirm.")
	case q.Force != "" && c.PostFormValue("force") == "":
		return x.ask(c, http.StatusBadRequest, "Tick both boxes to confirm what would be lost.")
	}
	notice, err := x.run(c, list, a)
	var known *apierr.Error
	if errors.As(err, &known) && known.Code == "in_use" { // the API knows of more that would be lost
		_, lost, _ := strings.Cut(known.Message, ": ")
		q.Text = append(q.Text, "Would be lost: "+lost+".")
		q.Force, q.Cancel, q.Error = "Delete it anyway, and lose what is listed above", list.issuer, "It is still of use. Read what would be lost, and tick both boxes."
		return c.confirm(known.Status, "/web/issuers", q)
	}
	if err != nil {
		e := c.explain(err)
		return x.ask(c, e.Status, e.Message)
	}
	return c.done(list.issuer, notice)
}

func forceQuery(c *call) string {
	if c.PostFormValue("force") != "" {
		return "?force=true"
	}
	return ""
}

func cannot(message string) error { return apierr.New(http.StatusConflict, "not_possible", message) }

var caActions = map[string]caAction{
	"activate": {
		question: func(l *caList, a authority) (confirmation, error) {
			if a.State != "ready" {
				return confirmation{}, cannot("Only a CA that is ready can be activated.")
			}
			q := confirmation{
				Title: "Activate " + a.name() + "?", Action: l.path(a, "activate"), Button: "Activate", Tick: "Everything that must trust it has the trust bundle",
				Text: []string{"From now on this CA signs new certificates and renewals. Certificates that exist change to it when they are renewed."},
			}
			if i := slices.IndexFunc(l.items, func(o authority) bool { return o.State == "active" }); i >= 0 {
				q.Text = append(q.Text, l.items[i].name()+" is retired and signs no more certificates. This cannot be undone.")
			}
			return q, nil
		},
		run: func(c *call, l *caList, a authority) (string, error) {
			return "activated", c.api(http.MethodPost, l.api(a)+"/activate", nil, nil)
		},
	},
	"revoke": {
		question: func(l *caList, a authority) (confirmation, error) {
			if a.pending() || a.revoked() {
				return confirmation{}, cannot("This CA has no certificate that could be revoked.")
			}
			q := confirmation{
				Title: "Revoke " + a.name() + "?", Action: l.path(a, "revoke"), Button: "Revoke the CA", Fields: reasonField(""),
				Tick: "I understand that this cannot be undone",
				Text: []string{
					"Do this only if the CA's key may be in the wrong hands, or the CA was made by mistake. It cannot be undone.",
					"The CA is retired. Its root leaves the trust bundle, unless another CA of this issuer has the same root.",
					"With a root of its own, its " + count(a.CertificatesUnexpired, "certificate that has", "certificates that have") +
						" not expired stop being trusted wherever the new bundle is used, so activate another CA and renew them first. " +
						"With a shared root they are still accepted by every program that does not check the root's revocation list: " +
						"replace the other CAs too, by one with a new root.",
				},
			}
			if a.Root == nil || !a.Root.HasKey {
				q.Text = append(q.Text, "The root's key is not here, so cert-herder cannot tell others through the root's revocation list. "+
					"Revoke the CA at your root as well, or stop trusting the root.")
			}
			return q, nil
		},
		run: func(c *call, l *caList, a authority) (string, error) {
			return "ca-revoked", c.api(http.MethodPost, l.api(a)+"/revoke", map[string]string{"reason": c.PostFormValue("reason")}, nil)
		},
	},
	"delete-root-key": {
		question: func(l *caList, a authority) (confirmation, error) {
			if a.Root == nil || !a.Root.HasKey {
				return confirmation{}, cannot("The root's key is not here.")
			}
			q := confirmation{
				Title: "Delete the root key of " + a.name() + " here?", Action: l.path(a, "delete-root-key"), Button: "Delete the root key",
				Tick: "I understand that this cannot be undone",
				Text: []string{
					"cert-herder first signs the root's last revocation list, which is valid as long as the root, and then deletes the key. This cannot be undone.",
					"Afterwards no new CA can be made below this root here, and cert-herder cannot revoke a CA of this root.",
				},
			}
			if a.Root.KeyExportedAt == nil {
				q.Force = "The key was never exported: delete it, although it is then lost for good"
			} else {
				q.Text = append(q.Text, "Before you continue, check that you can open the exported file with your password.")
			}
			return q, nil
		},
		run: func(c *call, l *caList, a authority) (string, error) {
			return "root-key-deleted", c.api(http.MethodDelete, l.api(a)+"/root-key"+forceQuery(c), nil, nil)
		},
	},
	"delete": {
		question: func(l *caList, a authority) (confirmation, error) {
			q := confirmation{
				Title: "Delete " + a.name() + "?", Action: l.path(a, "delete"), Button: "Delete the CA",
				Tick: "I understand that this cannot be undone",
				Text: []string{"This destroys the CA's key and its records. It cannot be undone."},
			}
			var lost []string
			if a.State == "active" {
				lost = append(lost, "this CA is active, so nothing can be issued until another CA is activated")
			}
			if n := a.CertificatesUnexpired; n > 0 {
				lost = append(lost, count(n, "certificate of this CA has", "certificates of this CA have")+" not expired and could not be revoked any more")
			}
			if a.Root != nil && a.Root.HasKey && !slices.ContainsFunc(l.items, func(o authority) bool {
				return o.ID != a.ID && o.Root != nil && o.Root.ID == a.Root.ID
			}) {
				lost = append(lost, "the key of its root is deleted with it")
			}
			if len(lost) > 0 {
				q.Force = "Delete it anyway, and lose what is listed above"
				for _, s := range lost {
					q.Text = append(q.Text, "Would be lost: "+s+".")
				}
			}
			return q, nil
		},
		run: func(c *call, l *caList, a authority) (string, error) {
			return "ca-deleted", c.api(http.MethodDelete, l.api(a)+forceQuery(c), nil, nil)
		},
	},
}

// maxRootPassword is what the API accepts for the file with a root's key.
const maxRootPassword = 128

func exportQuestion(l *caList, a authority) (confirmation, error) {
	switch r := a.Root; {
	case r != nil && r.KeyExportedAt != nil:
		return confirmation{}, cannot("The root's key was exported on " + formatTime(*r.KeyExportedAt) + ", and that is possible only once.")
	case r == nil || !r.HasKey:
		return confirmation{}, cannot("The root's key is not here.")
	}
	return confirmation{
		Title: "Export the root key of " + a.name() + "?", Action: l.path(a, "export-root-key"), Button: "Export the root key", Cancel: l.issuer,
		Text: []string{
			"This is possible only once. If the download is lost or you forget the password, the key cannot be exported again.",
			"You get a PFX (PKCS#12) file with the root certificate and its key. Whoever can open it can make certificates that everything which trusts the root accepts.",
			"Keep the file and the password apart and offline. Check that you can open the file, and then delete the key here. " +
				"The export is recorded in the audit log with your name.",
		},
		Fields: passwordFields(maxRootPassword, "12 to 128 ASCII characters (no accented letters). It is all that protects the key in the file, and it is not stored."),
		Tick:   "I will keep the file and the password safe",
	}, nil
}

func exportRootPage(c *call) error {
	_, list, a, err := c.caInPath()
	if err != nil {
		return err
	}
	q, err := exportQuestion(list, a)
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, "/web/issuers", q)
}

// exportRootKey never sends the password back.
func exportRootKey(c *call) error {
	issuer, list, a, err := c.caInPath()
	if err != nil {
		return err
	}
	q, err := exportQuestion(list, a)
	if err != nil {
		return err
	}
	refuse := func(status int, message string) error {
		q.Error = message
		return c.confirm(status, "/web/issuers", q)
	}
	password := c.PostFormValue("password")
	switch {
	case c.PostFormValue("confirm") == "":
		return refuse(http.StatusBadRequest, "Tick the box to confirm.")
	case password != c.PostFormValue("password_again"):
		return refuse(http.StatusBadRequest, "The two passwords are not the same.")
	}
	var file []byte
	if err := c.api(http.MethodPost, list.api(a)+"/root-key", map[string]string{"password": password}, &file); err != nil {
		e := c.explain(err)
		return refuse(e.Status, e.Message)
	}
	return c.file(issuer.text("name")+"-root.p12", "application/x-pkcs12", file)
}
