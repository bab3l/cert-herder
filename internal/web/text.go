package web

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
)

// fieldNames replaces the API's field names in its messages by what the forms call them.
var fieldNames = strings.NewReplacer(
	"custom_acme_url", "the CA's address", "provider_kind", "the issuer", "acme_provider", "the issuer", "issuer_id", "the issuer",
	"challenge_type", "the kind of proof", "renewal_lead_seconds", "the time to renew before expiry", "lifetime_seconds", "the lifetime",
	"sunset_at", "the time to stop renewing", "destination_ids", "the destinations", "expires_at", "the expiry time", "directory_url", "the directory address",
	"contact_email", "the contact address", "eab_key_id", "the account key ID", "eab_hmac", "account key", "path_template", "the path",
	"auth.role_id", "the role ID", "auth.mount", "the login mount", "auth.method", "the login method", "ca_pem", "the CA certificate",
	"hosted_zone_id", "the hosted zone ID", "role_arn", "the IAM role", "name_patterns", "the permitted names", "key_type", "the key type",
	"secret_id", "secret ID", "set force to store it anyway", "tick “Store it anyway” to do so",
)

var entry = regexp.MustCompile(`^(domains|name_patterns|files)\[(\d+)\](\.name)?`)

// plain rewords an error of the API for someone who sees a form instead of JSON.
func plain(e *apierr.Error) string {
	switch e.Code {
	case "exists":
		if _, detail, ok := strings.Cut(e.Message, ": "); ok {
			return sentence(detail)
		}
		return "Something with this name already exists. Choose another name."
	case "in_use":
		return "This is still in use, for example by a certificate. Change what uses it first."
	case "in_progress":
		return "Work on this is already in progress. Wait until it has finished and try again."
	case "changed":
		return "Someone else, or a renewal, changed this in the meantime. Nothing was saved. Open the page again and repeat your change."
	case "bad_reference":
		return "Something that you chose no longer exists. Reload the page and choose again."
	case "internal":
		return "The server could not do this. The reason is in its log. Try again, and tell your administrator if it keeps happening."
	case "not_found":
		return "This does not exist, or it was deleted."
	case "unauthenticated":
		return "Sign in first."
	}
	if e.Status == http.StatusForbidden && e.Message == apierr.ErrForbidden.Message {
		return "Your account may not do this."
	}
	msg := entry.ReplaceAllStringFunc(e.Message, func(m string) string {
		p := entry.FindStringSubmatch(m)
		n, _ := strconv.Atoi(p[2])
		return map[string]string{"domains": "Domain", "name_patterns": "Permitted name", "files": "The name of file"}[p[1]] + " " + strconv.Itoa(n+1)
	})
	return sentence(fieldNames.Replace(msg))
}

// sentence adds a capital letter and a full stop.
func sentence(s string) string {
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.ContainsAny(s[len(s)-1:], ".!?") {
		s += "."
	}
	return s
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// distance says how far t is from now, such as "in 12 days" or "3 hours ago".
func distance(t, now time.Time) string {
	d := t.Sub(now)
	if d >= 0 {
		return "in " + duration(d)
	}
	return duration(-d) + " ago"
}

func duration(d time.Duration) string {
	switch hours := int(d.Hours()); {
	case hours >= 48:
		return count(hours/24, "day", "days")
	case hours >= 1:
		return count(hours, "hour", "hours")
	case d >= time.Minute:
		return count(int(d.Minutes()), "minute", "minutes")
	}
	return "less than a minute"
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
