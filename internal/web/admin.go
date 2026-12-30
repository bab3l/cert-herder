package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/api"
	"github.com/bab3l/cert-herder/internal/api/apierr"
	"github.com/bab3l/cert-herder/internal/domain"
)

// webRoles are the roles offered for new keys. A consumer's key is created through the API, which can
// say for which consumer.
var webRoles = []link{
	{string(domain.RoleViewer), "Viewer: reads everything except private keys"},
	{string(domain.RoleOperator), "Operator: also manages certificates"},
	{string(domain.RoleAdmin), "Administrator: everything, including private keys"},
}

type apiKeysView struct {
	page
	form
	keys []apiKey
	now  time.Time
	// once becomes the ID of the key that the form makes, so that sending it again cannot make another.
	once string
}

func (k apiKey) state(now time.Time) (string, level) {
	switch {
	case k.RevokedAt != nil:
		return "Revoked", neutral
	case !k.ExpiresAt.After(now):
		return "Expired", neutral
	}
	return "Active", good
}

func (c *call) apiKeys(status int, f form) error {
	keys, err := get[[]apiKey](c, "/credentials")
	if err != nil {
		return err
	}
	return c.render(status, apiKeysPageView(apiKeysView{c.page("API keys", "/web/api-keys"), f, keys, c.now, uuid.NewString()}))
}

func apiKeysPage(c *call) error {
	return c.apiKeys(http.StatusOK, form{v: map[string][]string{"expires_at": {c.now.AddDate(1, 0, 0).Format(inputTime)}}})
}

func createAPIKey(c *call) error {
	var key apiKey
	expires, err := fromInputTime(c.PostFormValue("expires_at"))
	if err == nil {
		in := map[string]any{"name": strings.TrimSpace(c.PostFormValue("name")), "role": c.PostFormValue("role"), "expires_at": ""}
		if expires != nil {
			in["expires_at"] = expires.Format(time.RFC3339Nano)
		}
		if id, err := uuid.Parse(c.PostFormValue("once")); err == nil && id != uuid.Nil {
			c.Request = c.WithContext(api.WithObjectID(c.Context(), id))
		}
		err = c.api(http.MethodPost, "/credentials", in, &key)
	}
	if e := (*apierr.Error)(nil); errors.As(err, &e) && e.Code == "exists" {
		return c.done("/web/api-keys", "key-exists") // the form was sent before, for example by a reload
	}
	if err != nil {
		e := c.explain(err)
		return c.apiKeys(e.Status, form{v: c.PostForm, Error: e.Message})
	}
	return c.render(http.StatusOK, apiKeyCreated(c.page("API key created", "/web/api-keys"), key))
}

func (c *call) apiKey() (confirmation, error) {
	id, err := c.id("id")
	if err != nil {
		return confirmation{}, err
	}
	keys, err := get[[]apiKey](c, "/credentials")
	if err != nil {
		return confirmation{}, err
	}
	i := slices.IndexFunc(keys, func(k apiKey) bool { return k.ID == id })
	if i < 0 {
		return confirmation{}, apierr.ErrNotFound
	}
	return confirmation{
		Title: "Revoke the API key " + keys[i].Name + "?", Action: "/web/api-keys/" + id + "/revoke", Button: "Revoke key", Cancel: "/web/api-keys",
		Text: []string{"Whatever uses this key loses access at once. A revoked key cannot be used again; create a new one instead."},
	}, nil
}

func revokeAPIKeyPage(c *call) error {
	q, err := c.apiKey()
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, "/web/api-keys", q)
}

func revokeAPIKey(c *call) error {
	id, err := c.id("id")
	if err != nil {
		return err
	}
	if err := c.api(http.MethodPost, "/credentials/"+id+"/revoke", nil, nil); err != nil {
		return err
	}
	return c.done("/web/api-keys", "revoked")
}

const shownEvents = 200

type auditView struct {
	page
	events []domain.AuditEvent
}

func auditPage(c *call) error {
	events, err := c.h.Audit.Repo.ListRecent(c.Context(), c.who.TenantID, shownEvents)
	if err != nil {
		return err
	}
	return c.render(http.StatusOK, auditPageView(auditView{c.page("Audit log", "/web/audit"), events}))
}

// eventPath returns the page of what an event is about, or "" if it has none. It may have been deleted.
func eventPath(e domain.AuditEvent) string {
	if e.Details["tenant_id"] != "" {
		return "" // it belongs to a tenant that this administrator set up
	}
	for kind, path := range map[string]string{
		"certificate": "/web/certificates/", "issuer": "/web/issuers/", "profile": "/web/profiles/", "dns_zone": "/web/dns-zones/", "destination": "/web/destinations/",
	} {
		if e.ResourceType == kind && !strings.HasSuffix(string(e.Action), ".delete") {
			return path + e.ResourceID
		}
	}
	return ""
}

func eventDetails(e domain.AuditEvent) string {
	var out []string
	for k, v := range e.Details {
		out = append(out, strings.ReplaceAll(k, "_", " ")+": "+v)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}
