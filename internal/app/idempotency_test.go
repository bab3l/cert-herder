package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// faults makes the store fail as if the service had ended at that point.
type faults struct {
	AppData
	port.AuditRepository
	answers, activation, audit *atomic.Bool
	// missed are the entries that a fault kept out of the audit log.
	missed []string
	// expired makes every attempt believe that the lease of the one before has ended.
	expired *atomic.Bool
	// creating, if set, runs once, before a consumer is stored.
	creating func()
}

type faultyTenant struct {
	port.TenantStore
	*faults
}

var errFault = errors.New("a fault for this test")

func (f *faults) Tenant(id domain.TenantID) port.TenantStore {
	return faultyTenant{f.AppData.Tenant(id), f}
}

func logged(tenant domain.TenantID, ev domain.AuditEvent) string {
	return fmt.Sprint(tenant, ev.Actor, ev.Action, ev.ResourceType, ev.ResourceID)
}

func (f *faults) Append(ctx context.Context, tenant domain.TenantID, ev *domain.AuditEvent) error {
	if f.audit.Load() {
		f.missed = append(f.missed, logged(tenant, *ev))
		return errFault
	}
	return f.AuditRepository.Append(ctx, tenant, ev)
}

func (f faultyTenant) AnswerRequest(ctx context.Context, c *domain.RequestClaim, a domain.StoredAnswer) error {
	if f.answers.Load() {
		return errFault
	}
	return f.TenantStore.AnswerRequest(ctx, c, a)
}

func (f faultyTenant) ClaimRequest(ctx context.Context, r domain.IdempotentRequest, now time.Time) (*domain.RequestClaim, error) {
	if f.expired.Load() {
		now = now.Add(domain.RequestLease + time.Second)
	}
	return f.TenantStore.ClaimRequest(ctx, r, now)
}

func (f faultyTenant) CreateConsumer(ctx context.Context, c *domain.Consumer) error {
	if do := f.creating; do != nil {
		f.creating = nil
		do()
	}
	return f.TenantStore.CreateConsumer(ctx, c)
}

func (f faultyTenant) ActivateAuthority(ctx context.Context, issuer, id uuid.UUID, now time.Time) error {
	if f.activation.Load() {
		return errFault
	}
	return f.TenantStore.ActivateAuthority(ctx, issuer, id, now)
}

func once(key string) http.Header { return http.Header{"Idempotency-Key": {key}} }

// creating returns a request for each operation with an Idempotency-Key, by its route in the document.
func (f *accessFixture) creating(a objects, name string) map[string]struct{ path, body string } {
	f.t.Helper()
	type request = struct{ path, body string }
	quote := func(b []byte) string {
		out, err := json.Marshal(string(b))
		if err != nil {
			f.t.Fatal(err)
		}
		return string(out)
	}
	files := func(name string) string {
		c := certtest.Server(f.t, nil, name)
		out, err := json.Marshal([]map[string]any{{"name": "x.pem", "content": append(c.PEM(), c.KeyPEM(f.t)...)}})
		if err != nil {
			f.t.Fatal(err)
		}
		return string(out)
	}
	manual := f.create(a.key, "/certificates", `{"name":"manual-`+name+`","provider_kind":"manual","domains":["m.test"]}`)
	other := func() string {
		return f.create(a.key, "/certificates", `{"name":"`+uuid.NewString()+`","provider_kind":"acme","acme_provider":"letsencrypt","domains":["m.test"]}`)
	}
	leaf := certtest.Server(f.t, nil, "m.test")
	zone := `{"provider":"route53","domain":"` + name + `.test","hosted_zone_id":"Z1"}`
	const expires = `"expires_at":"2099-01-01T00:00:00Z"`
	out := map[string]request{
		"/certificates": {"", `{"name":"` + name + `","provider_kind":"acme","acme_provider":"letsencrypt","domains":["m.test"],"destination_ids":["` +
			a.ids["/api/v1/destinations"] + `"]}`},
		"/certificates/import":        {"", `{"files":` + files(name+"-import.test") + `}`},
		"/certificates/{id}/issue":    {"/certificates/" + other() + "/issue", ""},
		"/certificates/{id}/renew":    {"/certificates/" + other() + "/renew", ""},
		"/certificates/{id}/versions": {"/certificates/" + manual + "/versions", `{"certificate_pem":` + quote(leaf.PEM()) + `}`},
		"/certificates/{id}/sign-csr": {"/certificates/" + a.ids["internal"] + "/sign-csr", csrBody(f.t)},
		"/consumers":                  {"", `{"name":"` + name + `","name_patterns":["**"]}`},
		"/profiles":                   {"", `{"name":"` + name + `","usage":"server","key_type":"ec256","name_patterns":["**"]}`},
		"/issuers":                    {"", `{"name":"` + name + `","type":"builtin"}`},
		"/issuers/{id}/authorities":   {"/issuers/" + a.ids["builtin"] + "/authorities", `{"method":"generate","subject":{"common_name":"` + name + `"},"activate":true}`},
		"/dns-zones":                  {"", zone},
		"/tenants/{id}/dns-zones":     {"/tenants/" + a.ids["/api/v1/tenants"] + "/dns-zones", zone},
		"/destinations":               {"", strings.Replace(a.bodies["/api/v1/destinations"], `"name":"a"`, `"name":"`+name+`"`, 1)},
		"/credentials":                {"", `{"name":"` + name + `","role":"viewer",` + expires + `}`},
		"/tenants":                    {"", `{"name":"` + name + `"}`},
		"/tenants/{id}/credentials":   {"/tenants/" + a.ids["/api/v1/tenants"] + "/credentials", `{"name":"` + name + `",` + expires + `}`},
	}
	for route, r := range out {
		if r.path == "" {
			out[route] = request{route, r.body}
		}
	}
	return out
}

func newFaultyFixture(t *testing.T) (f *accessFixture, a objects, broken *faults) {
	broken = &faults{answers: &atomic.Bool{}, activation: &atomic.Bool{}, audit: &atomic.Bool{}, expired: &atomic.Bool{}}
	f = newAccessFixtureWith(t, func(d AppData) AppData {
		broken.AppData = d
		return broken
	})
	broken.AuditRepository = f.st
	a = f.populate(domain.DefaultTenant, "a")
	a.ids["/api/v1/tenants"] = string(f.tenant("team")) // so that its zones are not those of /dns-zones
	return f, a, broken
}

// auditLog returns the entries of the two tenants that creating is about.
func (f *accessFixture) auditLog(a objects) (out []string) {
	f.t.Helper()
	for _, tenant := range []domain.TenantID{domain.DefaultTenant, domain.TenantID(a.ids["/api/v1/tenants"])} {
		events, err := f.st.ListRecent(f.t.Context(), tenant, 500)
		if err != nil || len(events) == 500 {
			f.t.Fatal(len(events), err)
		}
		for _, ev := range events {
			out = append(out, logged(tenant, ev))
		}
	}
	slices.Sort(out)
	return out
}

// everything returns what the API lists, as text, to compare.
func (f *accessFixture) everything(a objects) string {
	f.t.Helper()
	var out strings.Builder
	for _, path := range []string{
		"/certificates", "/certificates/" + a.ids["internal"] + "/versions", "/consumers", "/profiles", "/issuers", "/issuers/" + a.ids["builtin"] + "/authorities",
		"/issuers/" + a.ids["builtin"] + "/issued", "/dns-zones", "/tenants/" + a.ids["/api/v1/tenants"] + "/dns-zones", "/destinations", "/credentials", "/tenants",
	} {
		w := f.do(a.key, "GET /api/v1"+path, "")
		if w.Code != http.StatusOK {
			f.t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		out.Write(w.Body.Bytes())
	}
	return out.String()
}

func TestIdempotency_everyOperationThatCreates(t *testing.T) {
	f, a, broken := newFaultyFixture(t)
	documented := map[string]bool{}
	for path, item := range f.doc.Paths.Map() {
		for method, op := range item.Operations() {
			if op.Parameters.GetByInAndName("header", "Idempotency-Key") != nil {
				if method != http.MethodPost {
					t.Errorf("%s %s has an Idempotency-Key", method, path)
				}
				documented[strings.TrimPrefix(path, "/api/v1")] = true
			}
		}
	}
	replayed, resumed := f.creating(a, "replayed"), f.creating(a, "resumed")
	if got := slices.Sorted(maps.Keys(replayed)); !slices.Equal(got, slices.Sorted(maps.Keys(documented))) {
		t.Fatalf("tested %v, documented %v", got, slices.Sorted(maps.Keys(documented)))
	}
	for route, r := range replayed {
		first := f.send(a.key, "POST /api/v1"+r.path, r.body, once(route))
		if first.Code >= 300 || first.Header().Get("Idempotency-Replayed") != "" {
			t.Errorf("%s: %d %s", route, first.Code, first.Body)
			continue
		}
		before := f.everything(a)
		again := f.send(a.key, "POST /api/v1"+r.path, r.body, once(route))
		if again.Code != first.Code || again.Body.String() != first.Body.String() || again.Header().Get("Idempotency-Replayed") != "true" {
			t.Errorf("%s: repeated: %d %s, first %d %s", route, again.Code, again.Body, first.Code, first.Body)
		}
		if again.Header().Get("Location") != first.Header().Get("Location") || again.Header().Get("Cache-Control") != first.Header().Get("Cache-Control") {
			t.Errorf("%s: repeated with other headers: %v, first %v", route, again.Header(), first.Header())
		}
		if f.everything(a) != before {
			t.Errorf("%s: the repeated request changed something", route)
		}
		if w := f.send(a.key, "POST /api/v1"+r.path, r.body+" ", once(route)); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "idempotency_mismatch") {
			t.Errorf("%s: another request with the key: %d %s", route, w.Code, w.Body)
		}
	}
	// The service ends after it made the object, and before or after it wrote to the audit log.
	unaudited := f.creating(a, "unaudited")
	for route, r := range unaudited {
		broken.missed = nil
		before := f.auditLog(a)
		broken.answers.Store(true)
		broken.audit.Store(true)
		f.send(a.key, "POST /api/v1"+r.path, r.body, once("unaudited:"+route))
		broken.answers.Store(false)
		broken.audit.Store(false)
		w := f.send(a.key, "POST /api/v1"+r.path, r.body, once("unaudited:"+route))
		want := slices.Sorted(slices.Values(slices.Concat(before, broken.missed)))
		if got := f.auditLog(a); w.Code >= 300 || len(broken.missed) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: %d, audit log %v, want %v", route, w.Code, got, want)
		}
	}
	for route, r := range resumed {
		broken.answers.Store(true)
		first := f.send(a.key, "POST /api/v1"+r.path, r.body, once("resume:"+route))
		broken.answers.Store(false)
		if first.Code >= 300 {
			t.Errorf("%s: %d %s", route, first.Code, first.Body)
			continue
		}
		before, log := f.everything(a), f.auditLog(a)
		again := f.send(a.key, "POST /api/v1"+r.path, r.body, once("resume:"+route))
		if got := f.auditLog(a); !slices.Equal(got, log) {
			t.Errorf("%s: audit log %v, before %v", route, got, log)
		}
		if f.everything(a) != before {
			t.Errorf("%s: resuming the request changed something", route)
		}
		if again.Code >= 300 || again.Header().Get("Idempotency-Replayed") != "" {
			t.Errorf("%s: resumed: %d %s", route, again.Code, again.Body)
		}
		if route == "/certificates/import" {
			if !strings.Contains(again.Body.String(), `"action":"present"`) {
				t.Errorf("%s: resumed: %s", route, again.Body)
			}
			continue
		}
		var one, two struct{ ID, Key string }
		if err := errors.Join(json.Unmarshal(first.Body.Bytes(), &one), json.Unmarshal(again.Body.Bytes(), &two)); err != nil || one != two || one.ID == "" {
			t.Errorf("%s: resumed with %s, first %s", route, again.Body, first.Body)
		}
	}
}

func TestIdempotency_oneOfManyAtOnce(t *testing.T) {
	f, a, _ := newFaultyFixture(t)
	const body = `{"name":"one","role":"viewer","expires_at":"2099-01-01T00:00:00Z"}`
	f.do(a.key, "GET /api/v1/version", "") // so that the key is known
	var mu sync.Mutex
	var wg sync.WaitGroup
	keys, first := map[string]bool{}, 0
	for range 20 {
		wg.Go(func() {
			w := f.send(a.key, "POST /api/v1/credentials", body, once("k"))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case w.Code == http.StatusCreated:
				var out struct{ Key string }
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Error(err)
				}
				keys[out.Key] = true
				if w.Header().Get("Idempotency-Replayed") == "" {
					first++
				}
			case w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "in_progress"):
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	if list := f.do(a.key, "GET /api/v1/credentials?name=one", "").Body.String(); len(keys) != 1 || first != 1 || strings.Count(list, `"key_id"`) != 1 {
		t.Errorf("%d keys, %d first answers: %s", len(keys), first, list)
	}
}

func TestIdempotency_failures(t *testing.T) {
	f, a, broken := newFaultyFixture(t)
	const path = "POST /api/v1/consumers"
	post := func(key string, header http.Header, body string, want int) string {
		t.Helper()
		w := f.send(key, path, body, header)
		if w.Code != want {
			t.Fatalf("%s: %d, want %d: %s", body, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	for _, h := range []http.Header{once(""), once("two words"), once("schlüssel"), once(strings.Repeat("x", 256)), {"Idempotency-Key": {"a", "b"}}} {
		post(a.key, h, `{"name":"x","name_patterns":["**"]}`, http.StatusBadRequest)
	}
	// What changed nothing is not kept, so the key works for the corrected request.
	post(a.key, once("k"), `{"name":"x"}`, http.StatusBadRequest)
	post(a.key, once("k"), `{"name":"a","name_patterns":["**"]}`, http.StatusConflict)
	first := post(a.key, once("k"), `{"name":"x","name_patterns":["**"]}`, http.StatusCreated)
	// Another API key has its own.
	if w := post(f.key(domain.DefaultTenant, domain.RoleAdmin, nil), once("k"), `{"name":"y","name_patterns":["**"]}`, http.StatusCreated); w == first {
		t.Error("got the answer to someone else")
	}

	// The CA was made, but could not be activated. The repeat goes on from there.
	route, body := "POST /api/v1/issuers/"+a.ids["builtin"]+"/authorities", `{"method":"generate","subject":{"common_name":"Next"},"activate":true}`
	broken.activation.Store(true)
	if w := f.send(a.key, route, body, once("ca")); w.Code != http.StatusInternalServerError {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	broken.activation.Store(false)
	if w := f.send(a.key, route, body, once("ca")); w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"state":"active"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A job that waits already runs at once instead of a new one. A repeat must find it, also when it has ended.
func TestIdempotency_waitingJob(t *testing.T) {
	f, a, broken := newFaultyFixture(t)
	path := "/api/v1/certificates/" + a.ids["/api/v1/certificates"]
	job := func(header http.Header) string {
		t.Helper()
		w := f.send(a.key, "POST "+path+"/renew", "", header)
		var out struct{ ID string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusAccepted {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return out.ID
	}
	waiting := job(nil)
	broken.answers.Store(true)
	if got := job(once("k")); got != waiting {
		t.Fatalf("got the job %s, not %s", got, waiting)
	}
	broken.answers.Store(false)
	for {
		j, err := f.st.ClaimJob(t.Context(), port.JobClaim{LockedBy: "w", Now: time.Now().Add(time.Second), Until: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			break
		}
		j.State = domain.JobSucceeded
		if ok, err := f.st.ReleaseJob(t.Context(), j); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	jobs := f.do(a.key, "GET "+path+"/jobs", "").Body.String()
	if got := job(once("k")); got != waiting {
		t.Errorf("repeated: got the job %s, not %s", got, waiting)
	}
	if after := f.do(a.key, "GET "+path+"/jobs", "").Body.String(); after != jobs || !strings.Contains(jobs, `"succeeded"`) {
		t.Errorf("before %s, after %s", jobs, after)
	}
}

// A crash while the CA signs leaves the certificate locked. The repeat must not have another one signed until then.
func TestIdempotency_interruptedSigning(t *testing.T) {
	f, a, broken := newFaultyFixture(t)
	st, id := f.st.Tenant(domain.DefaultTenant), uuid.MustParse(a.ids["internal"])
	body := csrBody(t)
	send := func(want int) string {
		t.Helper()
		w := f.send(a.key, "POST /api/v1/certificates/"+id.String()+"/sign-csr", body, once("k"))
		if w.Code != want {
			t.Fatalf("%d, want %d: %s", w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	started := time.Now()
	if ok, err := st.ClaimRenewal(t.Context(), id, started, started); err != nil || !ok {
		t.Fatal(ok, err)
	}
	broken.expired.Store(true)
	if got := send(http.StatusConflict); !strings.Contains(got, "in_progress") {
		t.Error(got)
	}
	if err := st.FinishRenewal(t.Context(), id, started, 0, nil); err != nil {
		t.Fatal(err)
	}
	send(http.StatusCreated)
}

func TestIdempotency_dryRunsAreNotKept(t *testing.T) {
	f, a, _ := newFaultyFixture(t)
	files, err := json.Marshal([]map[string]any{{"name": "x.pem", "content": certtest.Server(t, nil, "dry.test").PEM()}})
	if err != nil {
		t.Fatal(err)
	}
	const route = "POST /api/v1/certificates/import"
	for _, dry := range []string{"true", "true", "false"} { // even the same key can be used for the import itself
		w := f.send(a.key, route, `{"files":`+string(files)+`,"dry_run":`+dry+`}`, once("k"))
		if w.Code != http.StatusOK || w.Header().Get("Idempotency-Replayed") != "" || !strings.Contains(w.Body.String(), `"action":"created"`) {
			t.Fatalf("dry_run %s: %d %v %s", dry, w.Code, w.Header(), w.Body)
		}
	}
}

// An attempt can be so slow that the next one takes over, and makes the object first.
func TestIdempotency_slowerThanTheLease(t *testing.T) {
	f, a, broken := newFaultyFixture(t)
	const route, body = "POST /api/v1/consumers", `{"name":"slow","name_patterns":["**"]}`
	broken.creating = func() {
		broken.expired.Store(true)
		defer broken.expired.Store(false)
		if w := f.send(a.key, route, body, once("k")); w.Code != http.StatusCreated {
			t.Errorf("the attempt that took over: %d %s", w.Code, w.Body)
		}
	}
	if w := f.send(a.key, route, body, once("k")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "in_progress") {
		t.Errorf("the slow attempt: %d %s", w.Code, w.Body)
	}
	if w := f.send(a.key, route, body, once("k")); w.Code != http.StatusCreated || w.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("repeated: %d %s", w.Code, w.Body)
	}
	if w := f.send(a.key, route, body, once("other")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "exists") {
		t.Errorf("another request for the same name: %d %s", w.Code, w.Body)
	}
}

func TestIdempotency_replaysCheckAccess(t *testing.T) {
	f, a, _ := newFaultyFixture(t)
	consumer := uuid.MustParse(a.ids["/api/v1/consumers"])
	key := f.key(domain.DefaultTenant, domain.RoleConsumer, &consumer)
	route, body := "POST /api/v1/certificates/"+a.ids["internal"]+"/sign-csr", csrBody(t)
	for _, replayed := range []string{"", "true"} {
		if w := f.send(key, route, body, once("k")); w.Code != http.StatusCreated || w.Header().Get("Idempotency-Replayed") != replayed {
			t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body)
		}
	}
	if w := f.do(a.key, "PATCH /api/v1/certificates/"+a.ids["internal"], `{"consumer_id":null}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := f.send(key, route, body, once("k")); w.Code != http.StatusNotFound {
		t.Errorf("the certificate belongs to someone else now: %d %s", w.Code, w.Body)
	}
}
