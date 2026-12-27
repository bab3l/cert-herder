package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	pageSize  = 50
	groupSize = 5
)

// stateFilters are the choices of the overview, with the texts for groups that need attention.
var stateFilters = []struct{ value, text, heading string }{
	{issueFailed, "Issuing failed", "Issuing failed"},
	{issueExpired, "Expired", "Expired"},
	{issueDelivery, "Not delivered", "Not delivered"},
	{issueExpiring, "Expires soon without renewal", "Expires soon, and no renewal is on its way"},
	{issueExposed, "Private key exposed", "Private key exposed"},
	{issueWaiting, "Waiting or in progress", "Waiting or in progress"},
	{"valid", "No problems", ""},
}

var expiryFilters = []struct {
	value, text string
	days        int
}{{"7", "7 days", 7}, {"30", "30 days", 30}, {"90", "90 days", 90}}

// group is a part of what needs attention.
type group struct {
	kind, heading string
	level         level
	items         []health // the first ones
	total         int
}

type refusedLogin struct{ ID, Name, Error string }

type overview struct {
	page
	mayWrite bool
	groups   []group
	logins   []refusedLogin
	total    int // certificates there are

	query, state, expires string
	found                 int // certificates that fit the filter
	pageParam             string
	number, pages         int
	list                  []health
	now                   time.Time
}

func overviewPage(c *call) error {
	all, err := c.store().CertificateOverviews(c.Context(), nil)
	if err != nil {
		return err
	}
	destinations, err := get[[]object](c, "/destinations")
	if err != nil {
		return err
	}
	o := overview{
		page: c.page("Certificates", "/"), mayWrite: c.mayWrite(), total: len(all), now: c.now,
		query: strings.TrimSpace(c.FormValue("q")), state: c.FormValue("state"), expires: c.FormValue("expires"),
		pageParam: c.FormValue("page"),
	}
	names := map[uuid.UUID]string{}
	for _, d := range destinations {
		if id, err := uuid.Parse(d.text("id")); err == nil {
			names[id] = d.text("name")
		}
		if e := d.text("login_error"); e != "" {
			o.logins = append(o.logins, refusedLogin{d.text("id"), d.text("name"), sentence(e)})
		}
	}
	judged := make([]health, len(all))
	for i := range all {
		judged[i] = assess(&all[i], names, c.now, c.h.RenewalLead)
	}
	o.groups = attention(judged)
	o.filter(judged)
	return c.render(http.StatusOK, overviewView(o))
}

// attention sorts problems by what to look at first.
func attention(all []health) []group {
	var out []group
	for _, f := range stateFilters {
		g := group{kind: f.value, heading: f.heading}
		for _, h := range all {
			if f.heading == "" || !h.has(f.value) {
				continue
			}
			if g.total++; len(g.items) < groupSize {
				g.items = append(g.items, h)
			}
			for _, i := range h.issues {
				if i.kind == f.value {
					g.level = max(g.level, i.level)
				}
			}
		}
		if g.total > 0 {
			out = append(out, g)
		}
	}
	return out
}

// textOf returns what a certificate's issues of one kind say.
func (h health) textOf(kind string) string {
	var out []string
	for _, i := range h.issues {
		if i.kind == kind {
			out = append(out, i.text)
		}
	}
	return strings.Join(out, " ")
}

// filter picks the certificates to list.
func (o *overview) filter(all []health) {
	query := strings.ToLower(o.query)
	var before time.Time
	for _, f := range expiryFilters {
		if f.value == o.expires {
			before = o.now.AddDate(0, 0, f.days)
		}
	}
	list := slices.DeleteFunc(all, func(h health) bool {
		if query != "" && !strings.Contains(strings.ToLower(h.Name), query) &&
			!slices.ContainsFunc(h.Domains, func(d string) bool { return strings.Contains(strings.ToLower(d), query) }) {
			return true
		}
		if o.state == "valid" && len(h.issues) > 0 || o.state != "" && o.state != "valid" && !h.has(o.state) {
			return true
		}
		return !before.IsZero() && (h.VersionID == uuid.Nil || !h.NotAfter.Before(before))
	})
	if !before.IsZero() {
		slices.SortStableFunc(list, func(a, b health) int { return a.NotAfter.Compare(b.NotAfter) })
	}
	o.found = len(list)
	o.pages = max(1, (len(list)+pageSize-1)/pageSize)
	n, _ := strconv.Atoi(o.pageParam)
	o.number = min(max(n, 1), o.pages)
	first := (o.number - 1) * pageSize
	o.list = list[first:min(first+pageSize, len(list))]
}

// at returns the address of another page of the same list.
func (o *overview) at(number int) string {
	q := url.Values{}
	for k, v := range map[string]string{"q": o.query, "state": o.state, "expires": o.expires} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if number > 1 {
		q.Set("page", strconv.Itoa(number))
	}
	if len(q) == 0 {
		return "/"
	}
	return "/?" + q.Encode()
}

func (o *overview) filtered() bool { return o.query != "" || o.state != "" || o.expires != "" }

// summary says how many certificates are listed.
func (o *overview) summary() string {
	s := count(o.found, "certificate", "certificates")
	if o.filtered() {
		s += " of " + strconv.Itoa(o.total)
	}
	if o.pages > 1 {
		s += ", page " + strconv.Itoa(o.number) + " of " + strconv.Itoa(o.pages)
	}
	return s
}
