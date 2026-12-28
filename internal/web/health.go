package web

import (
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Kinds of issues, which are also the values of the overview's filter.
const (
	issueFailed      = "failed"
	issueExpired     = "expired"
	issueDelivery    = "delivery"
	issueExpiring    = "expiring"
	issueExposed     = "exposed"
	issueUncollected = "uncollected"
	issueWaiting     = "waiting"
	issueEnded       = "ended"   // on purpose, so it needs no attention
	issueRevoked     = "revoked" // on purpose too
	issueUnconfirmed = "unconfirmed"
)

// issue is something about a certificate that a person may have to act on.
type issue struct {
	kind   string
	level  level
	text   string
	detail string // what the CA or destination said
}

// health is a certificate with a judgement of its state.
type health struct {
	*domain.CertificateOverview
	issues []issue // worst first
	// renewal says when it is renewed, and why.
	renewal string
}

func (h health) has(kind string) bool {
	return slices.ContainsFunc(h.issues, func(i issue) bool { return i.kind == kind })
}

func (h health) level() level {
	if len(h.issues) == 0 {
		return good
	}
	return h.issues[0].level
}

func (h health) label() string {
	if len(h.issues) == 0 {
		return "Valid"
	}
	switch i := h.issues[0]; i.kind {
	case issueFailed:
		return "Issuing failed"
	case issueExpired:
		return "Expired"
	case issueDelivery:
		return "Not delivered"
	case issueExpiring:
		return "Expires soon"
	case issueExposed:
		return "Key exposed"
	case issueUncollected:
		return "Not collected"
	case issueEnded:
		return "Ended"
	case issueUnconfirmed:
		return "Revocation not finished"
	case issueRevoked:
		return "Revoked"
	default:
		if h.JobState != "" {
			return "In progress"
		}
		if h.VersionID != uuid.Nil {
			return "Being delivered"
		}
		return "Not issued"
	}
}

// renewalGrace is how late a renewal may start before it counts as not working.
const renewalGrace = time.Hour

// assess judges a certificate. names are those of the destinations.
func assess(o *domain.CertificateOverview, names map[uuid.UUID]string, now time.Time, lead time.Duration) health {
	h := health{CertificateOverview: o}
	add := func(kind string, l level, format string, args ...any) {
		h.issues = append(h.issues, issue{kind: kind, level: l, text: fmt.Sprintf(format, args...)})
	}
	addDetail := func(kind string, l level, text, detail string) {
		h.issues = append(h.issues, issue{kind, l, text, sentence(detail)})
	}
	issued := o.VersionID != uuid.Nil
	revoked := o.Status == domain.StatusRevoked
	// A retired or revoked certificate is expected to lapse.
	retired := revoked || o.SunsetAt != nil && !now.Before(*o.SunsetAt)
	works := h.planRenewal(now, lead)

	if o.Failing() && !retired {
		text := "The last attempt to issue it failed."
		switch {
		case o.JobState == domain.JobRunning:
			text += " It is being tried again now."
		case o.NextAttemptAt != nil && o.NextAttemptAt.After(now):
			text += " Next attempt " + distance(*o.NextAttemptAt, now) + "."
		}
		addDetail(issueFailed, bad, text, o.JobError)
	}
	if issued && !retired {
		left := o.NotAfter.Sub(now)
		soon := min(30*24*time.Hour, o.NotAfter.Sub(o.NotBefore)/3)
		switch {
		case left <= 0:
			add(issueExpired, bad, "Expired %s.", distance(o.NotAfter, now))
		case left < soon && !works:
			l := warning
			if left < soon/3 {
				l = bad
			}
			add(issueExpiring, l, "Expires %s. %s", distance(o.NotAfter, now), h.renewal)
		}
	}
	if revoked {
		add(issueRevoked, bad, "The current version was revoked, and it is not renewed. Issue it again to get a new one.")
	}
	if issued && retired && !revoked && !now.Before(o.NotAfter) {
		add(issueEnded, neutral, "Expired %s. %s", distance(o.NotAfter, now), h.renewal)
	}
	for _, d := range o.Undelivered {
		name := names[d.DestinationID]
		switch {
		case d.State == domain.DeliveryFailed:
			addDetail(issueDelivery, bad, name+" did not accept it.", d.LastError)
		case d.State == domain.DeliveryDrifted:
			addDetail(issueDelivery, warning, name+" no longer holds what was delivered.", d.LastError)
		case d.LastError != "":
			addDetail(issueDelivery, warning, "Not at "+name+" yet. It will be tried again.", d.LastError)
		default:
			add(issueWaiting, neutral, "Waiting to be delivered to %s.", name)
		}
	}
	if o.UncollectedSince != nil && !retired && !h.delivering() {
		h.uncollected(now)
	}
	if o.KeyExposed && issued && !retired {
		add(issueExposed, warning, "Others may have the private key. Replace the certificate with one that has a new key.")
	}
	if !o.Failing() {
		switch {
		case o.JobState == domain.JobRunning:
			add(issueWaiting, neutral, "Being issued now.")
		case o.JobState != "":
			add(issueWaiting, neutral, "Waiting to be issued.")
		case !issued && o.ProviderKind == domain.ProviderKindManual:
			add(issueWaiting, neutral, "Nothing was uploaded yet.")
		case !issued:
			add(issueWaiting, neutral, "Nothing was issued yet.")
		}
	}
	slices.SortStableFunc(h.issues, func(a, b issue) int { return int(b.level) - int(a.level) })
	return h
}

// unconfirmed says that the current version is not safely revoked: the CA has not confirmed it.
func (h *health) unconfirmed() {
	h.issues = slices.DeleteFunc(h.issues, func(i issue) bool { return i.kind == issueRevoked })
	h.issues = slices.Insert(h.issues, 0, issue{kind: issueUnconfirmed, level: bad, text: "A revocation was asked for, but the CA has not confirmed it, " +
		"so programs still accept the current version. Repeat the revocation."})
}

// delivering reports whether the current version is on its way to a destination, so that it is too early to say
// that nobody has it.
func (h *health) delivering() bool {
	return slices.ContainsFunc(h.Undelivered, func(d domain.Undelivered) bool { return d.State == domain.DeliveryPending && d.LastError == "" })
}

// uncollected warns that whatever uses the certificate still has an old version.
func (h *health) uncollected(now time.Time) {
	i := issue{kind: issueUncollected, level: warning}
	i.text = "Nobody has collected the renewed certificate since " + formatTime(*h.UncollectedSince) +
		": its key was not downloaded, and it was not delivered."
	switch old := h.CollectedExpiresAt; {
	case old == nil:
	case old.After(now):
		i.text += " The old one, which is probably still in use, works until " + formatTime(*old) + " (" + distance(*old, now) + ")."
		if old.Sub(now) < 7*24*time.Hour {
			i.level = bad
		}
	default:
		i.text += " The old one expired " + distance(*old, now) + ", so whatever still uses it no longer works."
		i.level = bad
	}
	h.issues = append(h.issues, i)
}

// planRenewal sets h.renewal, and reports whether the certificate will be replaced in time without anyone
// doing something.
func (h *health) planRenewal(now time.Time, lead time.Duration) bool {
	at, why := domain.RenewalTime(h.RenewalCandidate, now, lead)
	switch {
	case h.Status == domain.StatusRevoked:
		h.renewal = "It was revoked, so it is not renewed."
		return false
	case !h.ProviderKind.Automatic():
		h.renewal = "It is not renewed automatically, because you request it from the CA yourself. Upload a new version."
		return false
	case h.VersionKind == domain.ProviderKindInternal && h.VersionKeyless:
		h.renewal = "It is not renewed automatically, because it was signed for a CSR. Sign a new request in time."
		return false
	case !h.RenewalEnabled:
		h.renewal = "Automatic renewal is turned off."
		return false
	case h.SunsetAt != nil && !now.Before(*h.SunsetAt):
		h.renewal = "Renewal stopped on " + formatTime(*h.SunsetAt) + ", as set."
		return true
	case h.VersionID == uuid.Nil:
		h.renewal = "Renewal starts once a certificate has been issued."
		return true
	case h.SunsetAt != nil && h.SunsetAt.Before(at):
		h.renewal = "It is not renewed any more, because renewal stops on " + formatTime(*h.SunsetAt) + ", as set."
		return true
	case h.Failing():
		h.renewal = "Renewal fails at the moment."
		if h.NextAttemptAt != nil && h.NextAttemptAt.After(now) {
			h.renewal += " Next attempt on " + formatTime(*h.NextAttemptAt) + " (" + distance(*h.NextAttemptAt, now) + "), after " +
				count(h.Failures, "failure", "failures") + "."
		}
		return false
	case now.After(at.Add(renewalGrace)):
		h.renewal = "It should have been renewed on " + formatTime(at) + ", but was not. Look at the service's log."
		return h.JobState != ""
	}
	h.renewal = "Renewal on " + formatTime(at) + " (" + distance(at, now) + "): " + h.reason(why, at) + "."
	return true
}

func (h *health) reason(why domain.RenewalReason, at time.Time) string {
	switch why {
	case domain.RenewalByCA:
		return "the CA advises this time"
	case domain.RenewalByCALate:
		return "the CA advises " + formatTime(*h.RenewAfter) + ", but that leaves too little time if something goes wrong"
	case domain.RenewalByLead:
		where, seconds := "certificate", h.RenewalLeadSeconds
		if seconds == nil {
			where, seconds = "profile", h.ProfileLeadSeconds
		}
		if time.Duration(*seconds)*time.Second >= h.NotAfter.Sub(h.NotBefore) {
			return duration(h.NotAfter.Sub(at)) + " before expiry, because the time set on the " + where + " is longer than the certificate is valid"
		}
		return duration(h.NotAfter.Sub(at)) + " before expiry, because of the setting on the " + where
	case domain.RenewalByAge:
		return "earlier would be too soon after it was issued"
	}
	return duration(h.NotAfter.Sub(at)) + " before expiry, which is the default for this lifetime"
}
