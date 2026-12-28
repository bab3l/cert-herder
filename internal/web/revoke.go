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
	return v.mayWrite && of.ProviderKind == "internal" && of.RevokedAt == nil && of.NotAfter.After(v.now)
}

// compromisable reports whether to offer to revoke a revoked version again, for a key that turned out to be stolen.
func (v *certificateView) compromisable(of version) bool {
	return v.mayWrite && of.ProviderKind == "internal" && of.RevokedAt != nil && of.RevocationReason != keyCompromise && of.NotAfter.After(v.now)
}

const keyCompromise = string(domain.RevokedKeyCompromise)

func (c *call) revocation(status int, message string) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	versions, err := get[[]version](c, "/certificates/"+cert.ID+"/versions")
	if err != nil {
		return err
	}
	newest := len(versions) > 0 && versions[0].ID == v.ID
	canReplace, replace := newest && v.HasPrivateKey, c.PostFormValue("replace") != ""
	reason := c.PostFormValue("reason")
	if reason == "" {
		reason = c.URL.Query().Get("reason") // to repeat a revocation
	}
	q := confirmation{
		Title: "Revoke version " + strconv.FormatInt(v.Sequence, 10) + " of " + cert.Name + "?", Action: cert.path() + "/versions/" + v.ID + "/revoke",
		Button: "Revoke", Cancel: cert.path(), Error: message, Tick: "I understand that this cannot be undone",
		Fields: revocationFields(reason, canReplace, replace),
	}
	const stolen = "every other version and certificate with the same key is revoked too, and the key can never be used again"
	switch {
	case v.RevokedAt != nil: // only a stolen key changes anything
		q.Title = "Report the key of version " + strconv.FormatInt(v.Sequence, 10) + " of " + cert.Name + " as stolen?"
		q.Button, q.Fields = "Revoke for a stolen key", stolenKeyFields(canReplace, replace)
		q.Text = []string{
			"This version is revoked already: " + reasonText(v.RevocationReason) + ".",
			"If its private key was stolen or may be known to others, " + stolen + ". The revocation list keeps the first reason. Repeating this is safe.",
		}
	case v.RevocationPending:
		q.Title = "Repeat the revocation of version " + strconv.FormatInt(v.Sequence, 10) + " of " + cert.Name + "?"
		q.Text = []string{
			"The CA has not confirmed the revocation yet, so programs still accept this version. It is retried automatically. Repeating it by hand is safe.",
			"Choose the same reason as before. If the private key was stolen, " + stolen + ".",
		}
	default:
		q.Text = []string{"The CA records that this version must not be trusted any more. It cannot be undone."}
		if newest {
			q.Text = append(q.Text, "Without a replacement the certificate is marked as revoked and is not renewed until you issue it again.")
		}
		q.Text = append(q.Text, "If you choose that the private key was stolen, "+stolen+".")
	}
	q.Text = append(q.Text, "Many programs never check revocation lists. Where it matters, also remove the access of this certificate's name at the server.")
	return c.confirm(status, "/", q)
}

func revokePage(c *call) error { return c.revocation(http.StatusOK, "") }

// revokeAnswer is what the API says it revoked. It says so too if a CA then failed, or nothing could be ordered.
type revokeAnswer struct {
	Revoked    []string `json:"revoked"`
	StillValid []string `json:"still_valid"`
	Others     []struct {
		ID         string   `json:"certificate_id"`
		Name       string   `json:"name"`
		Revoked    []string `json:"revoked"`
		StillValid []string `json:"still_valid"`
	} `json:"other_certificates"`
	OtherSerials []string `json:"other_serials"`
}

// affected is a certificate in the answer, with its versions as they are now.
type affected struct {
	certificate   certificate
	revoked, open []version // open ones are still accepted by programs
}

type revocationView struct {
	page
	reason  string
	problem string // why it is not finished
	pending bool   // a CA has not confirmed
	list    []affected
	serials []string // of certificates that were deleted here
}

func (c *call) affected(id, name string, revoked, open []string) (affected, error) {
	a := affected{certificate: certificate{ID: id, Name: name}}
	versions, err := get[[]version](c, "/certificates/"+id+"/versions")
	for _, v := range versions {
		switch {
		case slices.Contains(revoked, v.ID):
			a.revoked = append(a.revoked, v)
		case slices.Contains(open, v.ID):
			a.open = append(a.open, v)
		}
	}
	return a, err
}

// revocationDone shows what a revocation did, if that is more than the certificate's page can say.
func (c *call) revocationDone(status int, cert *certificate, v revocationView, out revokeAnswer) error {
	a, err := c.affected(cert.ID, cert.Name, out.Revoked, out.StillValid)
	if err != nil {
		return err
	}
	v.list = []affected{a}
	for _, o := range out.Others {
		if a, err = c.affected(o.ID, o.Name, o.Revoked, o.StillValid); err != nil {
			return err
		}
		v.list = append(v.list, a)
	}
	v.pending = slices.ContainsFunc(v.list, func(a affected) bool {
		return slices.ContainsFunc(a.open, func(o version) bool { return o.RevocationPending })
	})
	title := "Revoked"
	switch {
	case v.pending:
		title = "The revocation is not finished"
	case v.problem != "":
		title = "Revoked, but not replaced"
	}
	v.page, v.serials = c.page(title, "/"), out.OtherSerials
	return c.render(status, revocationDoneView(v))
}

func revokeVersion(c *call) error {
	cert, v, err := c.pathVersion()
	if err != nil {
		return err
	}
	if c.PostFormValue("confirm") == "" {
		return c.revocation(http.StatusBadRequest, "Tick the box to confirm.")
	}
	reason, replace := c.PostFormValue("reason"), c.PostFormValue("replace") != ""
	var out revokeAnswer
	err = c.api(http.MethodPost, versionPath(cert, v)+"/revoke", map[string]any{"reason": reason, "replace": replace}, &out)
	others := len(out.Others) > 0 || len(out.OtherSerials) > 0
	if err != nil {
		var e *apierr.Error
		if !errors.As(err, &e) || out.Revoked == nil { // nothing was decided
			e = c.explain(err)
			return c.revocation(e.Status, e.Message)
		}
		problem := "No replacement was ordered, because a renewal from before was still running; nobody gets its result. " +
			"Use “Issue again” on the certificate's page in a moment."
		if e.Code != "in_progress" {
			// What follows the CA's own words is about the API's answer.
			e.Message, _, _ = strings.Cut(e.Message, ". The revocation is recorded here")
			problem = c.explain(e).Message
		} else if !others {
			return c.done(cert.path(), "revoked-not-replaced")
		}
		return c.revocationDone(e.Status, cert, revocationView{reason: reason, problem: problem}, out)
	}
	if others {
		return c.revocationDone(http.StatusOK, cert, revocationView{reason: reason}, out)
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
