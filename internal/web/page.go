package web

import (
	"slices"

	"github.com/a-h/templ"

	"github.com/bab3l/cert-herder/internal/apiauth"
	buildversion "github.com/bab3l/cert-herder/internal/version"
)

// page is what the frame around every page needs.
type page struct {
	Title   string
	Section string // the link in the navigation that leads here
	Actor   string // empty if there is no login
	Links   []link
	Notice  string
	Version string
}

type link struct{ Path, Text string }

// notices are the texts that [call.done] can name.
var notices = map[string]string{
	"created":           "Created.",
	"saved":             "Saved.",
	"deleted":           "Deleted.",
	"queued":            "Requested. This page shows the progress.",
	"created-queued":    "Created. The certificate is being requested now, and this page shows the progress.",
	"created-unqueued":  "Created, but requesting the certificate could not be started. Use “Issue now” to try again.",
	"deliver":           "Delivery requested. This page shows the progress.",
	"uploaded":          "The new version was stored.",
	"uploaded-present":  "This is the current version already, so nothing was stored.",
	"retry":             "Saved without changes, so that cert-herder logs in again now. Reload this page in a moment to see the result.",
	"revoked":           "The API key was revoked and no longer works.",
	"version-revoked":   "Revoked.",
	"revoked-replacing": "Revoked. A new certificate is being requested.",
	"revoked-not-replaced": "Revoked. No replacement was ordered, because a renewal from before was still running; " +
		"nobody gets its result. Use “Issue again” in a moment.",
	"signed":           "The request was signed. Download the certificate below.",
	"ca-created":       "The CA was added.",
	"ca-completed":     "The certificate was stored. The CA can be activated now.",
	"activated":        "Activated. This CA signs from now on.",
	"ca-revoked":       "The CA was revoked.",
	"ca-deleted":       "The CA was deleted.",
	"root-key-deleted": "The root's key was deleted here.",
	"key-exists": "This form had made its key already, so no second one was made. A key is shown only once: " +
		"if you did not copy it, revoke it and create another.",
}

func (c *call) page(title, section string) page {
	p := page{Title: title, Section: section, Notice: notices[c.URL.Query().Get("done")], Version: buildversion.Version}
	if c.h.Session != nil {
		p.Actor = c.who.Actor
	}
	for _, l := range []struct {
		link
		perm apiauth.Permission
	}{
		{link{"/", "Certificates"}, apiauth.InventoryRead},
		{link{"/web/issuers", "Issuers"}, apiauth.InventoryRead},
		{link{"/web/profiles", "Profiles"}, apiauth.InventoryRead},
		{link{"/web/dns-zones", "DNS zones"}, apiauth.InventoryRead},
		{link{"/web/destinations", "Destinations"}, apiauth.InventoryRead},
		{link{"/web/api-keys", "API keys"}, apiauth.CredentialsManage},
		{link{"/web/audit", "Audit log"}, apiauth.AuditRead},
	} {
		if c.may(l.perm) {
			p.Links = append(p.Links, l.link)
		}
	}
	return p
}

// progressOver replaces the notices that promise progress once there is none.
var progressOver = map[string]string{
	"queued":            "Requested.",
	"created-queued":    "Created. The certificate was requested.",
	"deliver":           "Delivery requested.",
	"revoked-replacing": "Revoked. A new certificate was requested.",
}

// level ranks how much something needs attention.
type level int

const (
	good level = iota
	neutral
	warning
	bad
)

func (l level) class() string { return [...]string{"good", "neutral", "warning", "bad"}[l] }

// symbol goes with the colour, for those who cannot tell colours apart.
func (l level) symbol() string { return [...]string{"✓", "…", "!", "✕"}[l] }

// confirmation asks before something that cannot be undone. It is a page, so that it works without JavaScript.
type confirmation struct {
	Title, Action, Button, Cancel string
	Text                          []string
	// Fields, if set, are more inputs of the form.
	Fields templ.Component
	// Tick, if set, is the text of a box that must be ticked.
	Tick string
	// Force, if set, is the text of a second box that must be ticked, about what would be lost.
	Force string
	Error string
}

// form is what a form shows: what is stored, or what someone just sent and must correct.
type form struct {
	v       map[string][]string
	Error   string
	changes []difference // from what is stored, if someone else changed it
}

func (f form) get(name string) string {
	if len(f.v[name]) == 0 {
		return ""
	}
	return f.v[name][0]
}

func (f form) has(name, value string) bool { return slices.Contains(f.v[name], value) }
