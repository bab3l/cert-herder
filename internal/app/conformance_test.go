package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// loadDocument reads api/openapi.yaml, and forbids fields that it does not describe.
var loadDocument = sync.OnceValues(func() (*openapi3.T, error) {
	text, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		return nil, err
	}
	doc, err := openapi3.NewLoader().LoadFromData(text)
	if err != nil {
		return nil, err
	}
	no := false
	for _, s := range doc.Components.Schemas {
		if len(s.Value.Properties) > 0 {
			s.Value.AdditionalProperties = openapi3.AdditionalProperties{Has: &no}
		}
	}
	for _, format := range []string{"application/x-pkcs12", "application/pkix-crl"} {
		openapi3filter.RegisterBodyDecoder(format, openapi3filter.FileBodyDecoder)
	}
	return doc, nil
})

// documented checks every answer of the API against api/openapi.yaml.
type documented struct {
	t      *testing.T
	next   http.Handler
	doc    *openapi3.T
	router routers.Router
	// requests is whether what is accepted must be documented too. The server is more tolerant than it says, and some
	// tests are about that.
	requests bool
	mu       sync.Mutex
	seen     map[string]map[int]bool // the statuses of each operation
}

func newDocumented(t *testing.T, next http.Handler) *documented {
	t.Helper()
	doc, err := loadDocument()
	if err != nil {
		t.Fatal(err)
	}
	router, err := legacy.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &documented{t: t, next: next, doc: doc, router: router, seen: map[string]map[int]bool{}}
}

func (d *documented) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/web/") || r.URL.Path == "/" {
		d.next.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		d.t.Error(err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	out := httptest.NewRecorder()
	d.next.ServeHTTP(out, r)
	d.check(r, body, out)
	maps.Copy(w.Header(), out.Header())
	w.WriteHeader(out.Code)
	_, _ = w.Write(out.Body.Bytes())
}

func (d *documented) check(r *http.Request, body []byte, out *httptest.ResponseRecorder) {
	d.t.Helper()
	what := r.Method + " " + r.URL.String()
	route, path, err := d.router.FindRoute(r)
	if err != nil {
		d.t.Errorf("%s is not in the document: %v", what, err)
		return
	}
	d.mu.Lock()
	id := route.Operation.OperationID
	if d.seen[id] == nil {
		d.seen[id] = map[int]bool{}
	}
	d.seen[id][out.Code] = true
	d.mu.Unlock()

	// The outer context of the request can have ended.
	ctx := context.WithoutCancel(r.Context())
	in := r.Clone(ctx)
	in.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) > 0 {
		in.Header.Set("Content-Type", "application/json")
	}
	options := &openapi3filter.Options{IncludeResponseStatus: true, AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
	request := &openapi3filter.RequestValidationInput{Request: in, PathParams: path, Route: route, Options: options}
	if d.requests && out.Code < 300 {
		if err := openapi3filter.ValidateRequest(ctx, request); err != nil {
			d.t.Errorf("%s was accepted, but the document forbids it: %v", what, err)
		}
	}
	err = openapi3filter.ValidateResponse(ctx, &openapi3filter.ResponseValidationInput{
		RequestValidationInput: request, Status: out.Code, Header: out.Header(), Body: io.NopCloser(bytes.NewReader(out.Body.Bytes())), Options: options,
	})
	if err != nil {
		d.t.Errorf("%s: the answer %d is not as documented: %v", what, out.Code, err)
		return
	}
	response := route.Operation.Responses.Status(out.Code).Value
	for _, name := range []string{"Location", "Link", "Retry-After", "Idempotency-Replayed", "X-Certificate-Version"} {
		if _, ok := response.Headers[name]; !ok && out.Header().Get(name) != "" {
			d.t.Errorf("%s: the header %s of the answer %d is not documented", what, name, out.Code)
		}
	}
	if out.Code >= 400 && strings.HasPrefix(r.URL.Path, "/api/") && response.Content.Get("application/json") == nil {
		d.t.Errorf("%s: the document does not say what the error %d looks like", what, out.Code)
	}
}

// Every operation is tried with success and with errors, and each answer must be as documented.
func TestConformance(t *testing.T) {
	f := newAccessFixture(t)
	f.requests = true
	admin := f.key(domain.DefaultTenant, domain.RoleAdmin, nil)
	a := f.populate(domain.DefaultTenant, "a")
	send := func(route, body string, want int) string {
		t.Helper()
		w := f.do(admin, route, body)
		if w.Code != want {
			t.Errorf("%s: status %d, want %d: %s", route, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	quote := func(v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// Reading, and changes without effect.
	for route := range roles {
		switch {
		case strings.HasPrefix(route, "GET /api/"):
			send(a.fill(route), "", http.StatusOK)
		case strings.HasPrefix(route, "PATCH /api/"):
			send(a.fill(route), "{}", http.StatusOK)
		}
	}
	const api = "POST /api/v1"
	acme, version := "/certificates/"+a.ids["/api/v1/certificates"], "/versions/"+a.ids["version"]
	send("GET /api/v1"+acme+version+"/bundle.pem?key=true", "", http.StatusOK)
	send(api+acme+version+"/pfx", `{"password":"a long enough password","format":"legacy"}`, http.StatusOK)
	send(api+acme+"/deliver", "", http.StatusAccepted)
	send(api+acme+"/issue", "", http.StatusAccepted)
	send(api+acme+"/renew", "", http.StatusAccepted)

	// Certificates from elsewhere.
	leaf := certtest.Server(t, nil, "b.test")
	manual := f.create(admin, "/certificates", `{"name":"manual","provider_kind":"manual","domains":["b.test"],"metadata":{"k":"v"},"sunset_at":"2099-01-01T00:00:00Z","renewal_lead_seconds":60}`)
	send(api+"/certificates/"+manual+"/csr", `{"key_type":"ec384"}`, http.StatusOK)
	upload := `{"certificate_pem":` + quote(string(leaf.PEM())) + `,"private_key_pem":` + quote(string(leaf.KeyPEM(t))) + `}`
	send(api+"/certificates/"+manual+"/versions", upload, http.StatusCreated)
	send(api+"/certificates/"+manual+"/versions", upload, http.StatusOK)
	send(api+"/certificates/"+manual+"/versions", `{"certificate_pem":"x"}`, http.StatusBadRequest)
	other := certtest.Server(t, nil, "c.test")
	files := quote([]map[string]any{
		{"name": "c.pem", "content": append(other.PEM(), other.KeyPEM(t)...)}, {"name": "key.pem", "content": certtest.Server(t, nil, "d.test").KeyPEM(t)}, {"name": "e.txt", "content": []byte("nothing")},
	})
	send(api+"/certificates/import", `{"files":`+files+`,"dry_run":true}`, http.StatusOK)
	send(api+"/certificates/import", `{"files":`+files+`}`, http.StatusOK)
	send(api+"/certificates/import", `{"files":`+files+`}`, http.StatusOK)

	// The built-in CA.
	issuer, internal := "/issuers/"+a.ids["builtin"], "/certificates/"+a.ids["internal"]
	var signed struct{ Serial string }
	if err := json.Unmarshal([]byte(send("GET /api/v1"+internal+"/versions/current", "", http.StatusOK)), &signed); err != nil {
		t.Fatal(err)
	}
	send(api+internal+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusOK)
	send(api+internal+"/sign-csr", csrBody(t), http.StatusCreated)
	send(api+internal+"/versions/current/revoke", `{"reason":"superseded","replace":true}`, http.StatusBadRequest)
	send(api+issuer+"/revoke", `{"reason":"superseded","serial":"`+signed.Serial+`"}`, http.StatusOK)
	send(api+issuer+"/renew-certificates", "", http.StatusAccepted)
	send(api+issuer+"/renew-certificates", `{"over_seconds":0}`, http.StatusAccepted)
	profile := `{"name":"client","usage":"client","key_type":"ec256","name_patterns":["**"],"lifetime_seconds":3600,"renewal_lead_seconds":60}`
	f.create(admin, "/profiles", profile)

	pending := `{"method":"csr","subject":{"common_name":"Pending","organization":"O","country":"AU"}}`
	var made struct {
		ID  string `json:"id"`
		CSR string `json:"csr_pem"`
	}
	if err := json.Unmarshal([]byte(send(api+issuer+"/authorities", pending, http.StatusCreated)), &made); err != nil {
		t.Fatal(err)
	}
	root := certtest.CA(t, nil, "Offline")
	authority := issuer + "/authorities/" + made.ID
	send(api+authority+"/certificate", `{"certificate_pem":`+quote(signCA(t, root, []byte(made.CSR)))+`}`, http.StatusOK)
	send(api+authority+"/activate", "", http.StatusOK)
	first := issuer + "/authorities/" + a.ids["authority"]
	send(api+first+"/root-key", `{"password":"a long enough password"}`, http.StatusOK)
	send("DELETE /api/v1"+first+"/root-key?force=true", "", http.StatusNoContent)
	send(api+first+"/revoke", `{"reason":"superseded"}`, http.StatusOK)
	send(api+first+"/activate", "", http.StatusBadRequest)
	send("GET /api/v1"+issuer+"/authorities", "", http.StatusOK)
	f.create(admin, issuer+"/authorities", `{"method":"generate","subject":{"common_name":"Limited"},"client_only":true,"permitted_dns_names":["a.test"],"lifetime_seconds":86400}`)

	// Keys and tenants.
	const secret = "0123456789-0123456789_0123456789-0123456789"
	key := f.create(admin, "/credentials", `{"name":"k","role":"viewer","expires_at":"2099-01-01T00:00:00Z","secret":"`+secret+`"}`)
	send(api+"/credentials/"+key+"/revoke", "", http.StatusNoContent)
	send("GET /api/v1/credentials", "", http.StatusOK)
	send("DELETE /api/v1/credentials/"+key, "", http.StatusNoContent)
	tenant := f.create(admin, "/tenants", `{"name":"t"}`)
	send(api+"/tenants/"+tenant+"/credentials", `{"name":"k","expires_at":"2099-01-01T00:00:00Z"}`, http.StatusCreated)
	zone := `{"provider":"route53","domain":"z.test","hosted_zone_id":"Z1","region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/dns"}`
	send("DELETE /api/v1/tenants/"+tenant+"/dns-zones/"+f.create(admin, "/tenants/"+tenant+"/dns-zones", zone), "", http.StatusNoContent)

	// Deleting, first what is in use.
	send("DELETE /api/v1/consumers/"+a.ids["/api/v1/consumers"], "", http.StatusConflict)
	send("DELETE /api/v1"+issuer, "", http.StatusConflict)
	send("DELETE /api/v1"+first+"?force=true", "", http.StatusNoContent)
	send("DELETE /api/v1/certificates/"+manual, "", http.StatusNoContent)
	for path, body := range map[string]string{
		"/dns-zones": zone, "/consumers": `{"name":"x","name_patterns":["*"]}`, "/profiles": strings.Replace(profile, "client", "x", 1),
		"/issuers":      `{"name":"x","type":"vault_pki","config":{"address":"https://vault.test","role":"r","auth":{"method":"token"}},"secrets":{"token":"t"}}`,
		"/destinations": strings.Replace(a.bodies["/api/v1/destinations"], `"name":"a"`, `"name":"x"`, 1),
	} {
		send("DELETE /api/v1"+path+"/"+f.create(admin, path, body), "", http.StatusNoContent)
	}

	// Public routes.
	send("GET /health", "", http.StatusNoContent)
	send("GET /metrics", "", http.StatusOK)
	if err := f.st.Tenant(domain.DefaultTenant).HTTP01Tokens().Put(t.Context(), "token", "answer"); err != nil {
		t.Fatal(err)
	}
	send("GET /.well-known/acme-challenge/token", "", http.StatusOK)
	send("GET /.well-known/acme-challenge/other", "", http.StatusNotFound)
	authorities, err := f.st.Tenant(domain.DefaultTenant).ListAuthorities(t.Context(), uuid.MustParse(a.ids["builtin"]), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range authorities {
		if !x.Root && x.State == domain.AuthorityActive {
			send("GET /crl/"+x.CRLID+".crl", "", http.StatusOK)
			send("HEAD /crl/"+x.CRLID+".crl", "", http.StatusOK)
		}
	}
	send("GET /crl/other.crl", "", http.StatusNotFound)
	send("HEAD /crl/other.crl", "", http.StatusNotFound)

	// Errors that every operation can have.
	for route := range roles {
		if !strings.Contains(route, " /api/") {
			continue
		}
		method, path, _ := strings.Cut(route, " ")
		f.do("wrong", a.fill(route), "")
		f.do(f.key(domain.DefaultTenant, domain.RoleViewer, nil), a.fill(route), "")
		f.do(admin, method+" "+strings.NewReplacer("{id}", "x", "{version_id}", "x", "{zone_id}", "x", "{authority_id}", "x").Replace(path), bodyFor(route))
		if method == http.MethodGet {
			f.do(admin, a.fill(route)+"?limit=0", "")
			f.do(admin, a.fill(route)+"?limit=1", "")
		} else if method != http.MethodDelete {
			for _, body := range []string{"{", `{"unknown":1}`, `{"name":1}`, `{"name":"` + strings.Repeat("x", 9<<20) + `"}`} {
				f.do(admin, a.fill(route), body)
			}
		}
	}

	f.complete()
}

// complete fails unless every operation had an answer with success, and one with an error if it documents any.
func (d *documented) complete() {
	d.t.Helper()
	for path, item := range d.doc.Paths.Map() {
		for method, op := range item.Operations() {
			var succeeded, failed, canFail bool
			for status := range d.seen[op.OperationID] {
				succeeded, failed = succeeded || status < 300, failed || status >= 400
			}
			for status := range op.Responses.Map() {
				canFail = canFail || status >= "4"
			}
			if !succeeded || canFail && !failed {
				d.t.Errorf("%s %s: only the statuses %v were tried", method, path, slices.Sorted(maps.Keys(d.seen[op.OperationID])))
			}
		}
	}
}

// signCA returns a CA certificate for the CSR, and its root.
func signCA(t *testing.T, root *certtest.Cert, csrPEM []byte) string {
	t.Helper()
	csr, err := crypto.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: root.SerialNumber, Subject: csr.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root.Certificate, csr.PublicKey, root.Key)
	if err != nil {
		t.Fatal(err)
	}
	return string((&certtest.Cert{Certificate: &x509.Certificate{Raw: der}}).PEM()) + string(root.PEM())
}
