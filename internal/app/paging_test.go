package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// pages follows the links from path to the end, and returns the ID (or what identifies it) of each object. between
// runs after every page.
func (f *accessFixture) pages(key, path string, size int, between func()) []string {
	f.t.Helper()
	var ids []string
	for path != "" {
		w := f.do(key, "GET "+path, "")
		var page []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK || page == nil {
			f.t.Fatalf("%s: %d %v %s", path, w.Code, err, w.Body)
		}
		for _, o := range page {
			id := fmt.Sprint(o["id"])
			if o["id"] == nil {
				id = fmt.Sprint(o["serial"], o["destination_id"], o["version_id"])
			}
			ids = append(ids, id)
		}
		link := w.Header().Get("Link")
		if len(page) > size || link != "" && len(page) != size {
			f.t.Fatalf("%s: %d objects, and the link %q", path, len(page), link)
		}
		path = ""
		if link != "" {
			next, ok := strings.CutSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`)
			if !ok || !strings.HasPrefix(next, "/api/v1/") {
				f.t.Fatalf("link %q", link)
			}
			path = next
		}
		if between != nil {
			between()
		}
	}
	return ids
}

// Each list gives the same objects in pages as at once.
func TestPaging_everyList(t *testing.T) {
	f := newAccessFixture(t)
	a := f.populate(domain.DefaultTenant, "a")
	b := f.populate(domain.DefaultTenant, "b")
	acme := a.ids["/api/v1/certificates"]
	st := f.st.Tenant(domain.DefaultTenant)
	certID := uuid.MustParse(acme)
	for range 60 { // more than are returned without paging
		j := &domain.Job{Kind: domain.JobCertIssue, SubjectID: certID, MaxAttempts: 1, RunAt: time.Now(), RequestedBy: "x"}
		if _, err := st.EnqueueJobIfNone(t.Context(), j); err != nil {
			t.Fatal(err)
		}
		claimed, err := f.st.ClaimJob(t.Context(), port.JobClaim{LockedBy: "w", Now: time.Now().Add(time.Second), Until: time.Now().Add(time.Minute)})
		if err != nil || claimed == nil {
			t.Fatal(claimed, err)
		}
		claimed.State = domain.JobSucceeded
		if ok, err := f.st.ReleaseJob(t.Context(), claimed); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	const certificates = "/api/v1/certificates"
	link := f.do(a.key, "GET "+certificates+"?limit=1", "").Header().Get("Link")
	_, foreign, _ := strings.Cut(strings.TrimSuffix(link, `>; rel="next"`), "?")
	if !strings.Contains(foreign, "cursor=") {
		t.Fatalf("link %q", link)
	}
	for path, item := range f.doc.Paths.Map() {
		if item.Get == nil || item.Get.Parameters.GetByInAndName("query", "limit") == nil {
			continue
		}
		filled := strings.TrimPrefix(a.fill("GET "+path), "GET ")
		all := f.pages(a.key, filled, 1<<30, nil)
		for _, size := range []int{1, 2, 500} {
			got := f.pages(a.key, fmt.Sprintf("%s?limit=%d", filled, size), size, nil)
			if strings.HasSuffix(path, "/jobs") {
				if len(all) != 50 || len(got) <= 50 || !slices.Equal(got[:50], all) {
					t.Errorf("%s: %d in pages, %d at once", path, len(got), len(all))
				}
				continue
			}
			// The order of objects from the same moment may differ.
			if len(all) == 0 || !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(all))) {
				t.Errorf("%s in pages of %d: %v, at once %v", path, size, got, all)
			}
		}
		for _, query := range []string{"limit=0", "limit=501", "limit=x", "limit=", "cursor=", "cursor=*", "limit=1&cursor=*"} {
			if w := f.do(a.key, "GET "+filled+"?"+query, ""); w.Code != http.StatusBadRequest {
				t.Errorf("%s?%s: %d", path, query, w.Code)
			}
		}
		if w := f.do(a.key, "GET "+filled+"?"+foreign, ""); path != certificates && w.Code != http.StatusBadRequest {
			t.Errorf("%s with the cursor of another list: %d", path, w.Code)
		}
	}

	// A consumer's pages have only its own certificates, and say nothing about others.
	consumer := uuid.MustParse(b.ids["/api/v1/consumers"])
	key := f.key(domain.DefaultTenant, domain.RoleConsumer, &consumer)
	if got := f.pages(key, "/api/v1/certificates?limit=1", 1, nil); len(got) != 2 || slices.Contains(got, acme) {
		t.Errorf("the consumer got %v", got)
	}
}

func TestPaging_changesMeanwhile(t *testing.T) {
	f := newAccessFixture(t)
	st := f.st.Tenant(domain.DefaultTenant)
	key := f.key(domain.DefaultTenant, domain.RoleAdmin, nil)
	at := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	add := func(at time.Time) string {
		c := &domain.Certificate{Name: uuid.NewString(), ProviderKind: domain.ProviderKindManual, Domains: []string{"a.test"}, Status: domain.StatusDraft, CreatedAt: at}
		if err := st.CreateCertificate(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		return c.ID.String()
	}
	var want []string
	for i := range 12 {
		want = append(want, add(at.Add(time.Duration(i/6)))) // six from the same nanosecond
	}
	// Meanwhile others appear.
	got := f.pages(key, "/api/v1/certificates?limit=2", 2, func() { add(at.Add(time.Hour)) })
	slices.Sort(want)
	if !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("got %v, want %v", got, want)
	}

	// The object that the cursor names can be gone.
	path := "/api/v1/certificates?limit=5"
	seen := map[string]bool{}
	for path != "" {
		w := f.do(key, "GET "+path, "")
		var page []struct{ ID string }
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, c := range page {
			if seen[c.ID] {
				t.Errorf("%s twice", c.ID)
			}
			seen[c.ID] = true
			if w := f.do(key, "DELETE /api/v1/certificates/"+c.ID, ""); w.Code != http.StatusNoContent {
				t.Fatal(w.Code)
			}
		}
		path, _, _ = strings.Cut(strings.TrimPrefix(w.Header().Get("Link"), "<"), ">")
	}
	if left := f.do(key, "GET /api/v1/certificates", "").Body.String(); strings.TrimSpace(left) != "[]" {
		t.Errorf("skipped %s", left)
	}
}

func TestFilters(t *testing.T) {
	f := newAccessFixture(t)
	a, b := f.populate(domain.DefaultTenant, "a"), f.populate(domain.DefaultTenant, "b")
	tenant := f.tenant("team")
	for query, want := range map[string][]string{
		"/certificates?name=a":                                            {a.ids["/api/v1/certificates"]},
		"/certificates?name=A":                                            nil,
		"/certificates?name=":                                             nil,
		"/certificates?name=a%20or%201":                                   nil,
		"/certificates?consumer_id=" + b.ids["/api/v1/consumers"]:         {b.ids["/api/v1/certificates"], b.ids["internal"]},
		"/certificates?limit=1&consumer_id=" + b.ids["/api/v1/consumers"]: {b.ids["/api/v1/certificates"], b.ids["internal"]},
		"/certificates?name=b&consumer_id=" + a.ids["/api/v1/consumers"]:  nil,
		"/consumers?name=b":                                               {b.ids["/api/v1/consumers"]},
		"/consumers?limit=5&name=b":                                       {b.ids["/api/v1/consumers"]},
		"/profiles?name=b":                                                {b.ids["/api/v1/profiles"]},
		"/issuers?name=b-ca":                                              {b.ids["builtin"]},
		"/destinations?name=b":                                            {b.ids["/api/v1/destinations"]},
		"/credentials?name=b":                                             {b.ids["/api/v1/credentials"]},
		"/tenants?name=team":                                              {string(tenant)},
		"/dns-zones?domain=b.test":                                        {b.ids["/api/v1/dns-zones"]},
		"/dns-zones?domain=c.test":                                        nil,
		"/tenants/default/dns-zones?domain=a.test":                        {a.ids["/api/v1/dns-zones"]},
		"/tenants/" + string(tenant) + "/dns-zones?domain=a.test":         nil,
	} {
		size := 5
		if strings.Contains(query, "limit=1") {
			size = 1
		}
		got := f.pages(a.key, "/api/v1"+query, size, nil)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", query, got, want)
		}
	}
	if w := f.do(a.key, "GET /api/v1/certificates?consumer_id=x", ""); w.Code != http.StatusBadRequest {
		t.Errorf("%d", w.Code)
	}
}
