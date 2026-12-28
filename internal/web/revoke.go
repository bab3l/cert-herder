package web

import (
	"net/http"
	"strconv"
)

// Revoking a version and signing a CSR, which only internal CAs do.

var reasons = []link{
	{"unspecified", "No particular reason"},
	{"key_compromise", "The private key was stolen or may be known to others"},
	{"superseded", "It was replaced by another one"},
	{"cessation_of_operation", "It is not used any more"},
	{"affiliation_changed", "Its owner's role or organisation changed"},
	{"privilege_withdrawn", "Its owner may not use it any more"},
}

func reasonText(r string) string {
	for _, l := range reasons {
		if l.Path == r {
			return l.Text
		}
	}
	return r
}

// revocable reports whether to offer revoking a version. Whether it can be is decided again by the API.
func (v *certificateView) revocable(of version) bool {
	return v.mayWrite && v.internal() && of.RevokedAt == nil && of.NotAfter.After(v.now)
}

func (c *call) revocation(status int, message string) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	if v.RevokedAt != nil {
		return cannot("This version is revoked already.")
	}
	versions, err := get[[]version](c, "/certificates/"+cert.ID+"/versions")
	if err != nil {
		return err
	}
	newest := len(versions) > 0 && versions[0].ID == v.ID
	q := confirmation{
		Title: "Revoke version " + strconv.FormatInt(v.Sequence, 10) + " of " + cert.Name + "?", Action: cert.path() + "/versions/" + v.ID + "/revoke",
		Button: "Revoke", Cancel: cert.path(), Error: message, Tick: "I understand that this cannot be undone",
		Fields: revocationFields(c.PostFormValue("reason"), newest && v.HasPrivateKey, c.PostFormValue("replace") != ""),
		Text:   []string{"The CA records that this version must not be trusted any more. It cannot be undone."},
	}
	if newest {
		q.Text = append(q.Text, "Without a replacement the certificate is marked as revoked and is not renewed until you issue it again.")
	}
	q.Text = append(q.Text, "Many programs never check revocation lists. Where it matters, also remove the access of this certificate's name at the server.")
	return c.confirm(status, "/", q)
}

func revokePage(c *call) error { return c.revocation(http.StatusOK, "") }

func revokeVersion(c *call) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	if c.PostFormValue("confirm") == "" {
		return c.revocation(http.StatusBadRequest, "Tick the box to confirm.")
	}
	replace := c.PostFormValue("replace") != ""
	in := map[string]any{"reason": c.PostFormValue("reason"), "replace": replace}
	if err := c.api(http.MethodPost, versionPath(cert, v)+"/revoke", in, nil); err != nil {
		e := c.explain(err)
		return c.revocation(e.Status, e.Message)
	}
	if replace {
		return c.done(cert.path(), "revoked-replacing")
	}
	return c.done(cert.path(), "version-revoked")
}

type signView struct {
	page
	form
	cert *certificate
}

func (c *call) signForm(status int, f form) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	if !cert.internal() {
		return cannot("Only a CA of your own signs requests here. This certificate has none as its issuer.")
	}
	return c.render(status, signCSRView(signView{page: c.page("Sign a request for "+cert.Name, "/"), form: f, cert: cert}))
}

func signPage(c *call) error { return c.signForm(http.StatusOK, form{}) }

func signCSR(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	text, err := c.textOrFile("csr")
	if err != nil {
		return err
	}
	if err := c.api(http.MethodPost, "/certificates/"+cert.ID+"/sign-csr", map[string]string{"csr": text}, nil); err != nil {
		e := c.explain(err)
		return c.signForm(e.Status, form{v: map[string][]string{"csr": {text}}, Error: e.Message})
	}
	return c.done(cert.path(), "signed")
}
