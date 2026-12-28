package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/domain"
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
	q.Text = append(q.Text, "If you choose that the private key was stolen, the other versions with the same key are revoked too, "+
		"and that key can never be used again.")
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
	var out struct {
		Revoked    []string `json:"revoked"`
		StillValid []string `json:"still_valid"`
	}
	if err := c.api(http.MethodPost, versionPath(cert, v)+"/revoke", in, &out); err != nil {
		var e *apierr.Error
		if errors.As(err, &e) && e.Code == "in_progress" { // the version is revoked, nothing is ordered
			return c.done(cert.path(), "revoked-not-replaced")
		}
		e = c.explain(err)
		return c.revocation(e.Status, e.Message)
	}
	notice := "version-revoked"
	if replace {
		notice = "revoked-replacing"
	}
	q := url.Values{"done": {notice}}
	if len(out.Revoked) > 1 {
		q.Set("also", strings.Join(out.Revoked[1:], ",")) // the first is the one that was asked for
	}
	if len(out.StillValid) > 0 {
		q.Set("valid", strings.Join(out.StillValid, ","))
	}
	return c.redirect(cert.path() + "?" + q.Encode())
}

// revocationResult picks from the versions those that the address names after a revocation: the ones that were
// revoked with it, and the ones that are still valid.
func (c *call) revocationResult(versions []version) (also, valid []version) {
	q := c.URL.Query()
	for _, v := range versions {
		switch {
		case v.RevokedAt != nil && slices.Contains(strings.Split(q.Get("also"), ","), v.ID):
			also = append(also, v)
		case v.RevokedAt == nil && slices.Contains(strings.Split(q.Get("valid"), ","), v.ID):
			valid = append(valid, v)
		}
	}
	return also, valid
}

func sequences(list []version) string {
	s := make([]string, len(list))
	for i, v := range list {
		s[i] = strconv.FormatInt(v.Sequence, 10)
	}
	slices.Sort(s)
	return strings.Join(s, ", ")
}

func (c *certificate) revokedStatus() bool { return c.Status == string(domain.StatusRevoked) }

func (c *call) issueAgain(status int, cert *certificate, message string) error {
	return c.confirm(status, "/", confirmation{
		Title: "Issue " + cert.Name + " again?", Action: cert.path() + "/issue", Button: "Issue again", Cancel: cert.path(), Error: message,
		Tick: "Whatever this certificate is for should be trusted again",
		Text: []string{
			"Its current version was revoked. This reopens the certificate: a new one is made with a new private key, and it is renewed automatically again.",
			"The revoked version stays revoked.",
		},
	})
}

func issueAgainPage(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	if !cert.revokedStatus() {
		return cannot("This certificate is not revoked.")
	}
	return c.issueAgain(http.StatusOK, cert, "")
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
