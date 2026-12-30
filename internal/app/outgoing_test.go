package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
)

// keyFor returns an API key with the role.
func (f *composed) keyFor(role domain.Role) string {
	f.Helper()
	k, err := f.st.Tenant(domain.DefaultTenant).CreateCredential(f.Context(), &domain.Credential{Name: string(role), Role: role, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		f.Fatal(err)
	}
	return k
}

// order has the key's owner order a certificate from the directory, and returns the job after its first attempt.
func (f *composed) order(key, name, directory string) map[string]any {
	f.Helper()
	cert := f.do(key, "POST", "/certificates", `{"name":"`+name+`","provider_kind":"acme","acme_provider":"custom","custom_acme_url":"`+directory+`",`+
		`"challenge_type":"http-01","domains":["a.test"]}`, http.StatusCreated)["id"].(string)
	j := f.do(key, "POST", "/certificates/"+cert+"/issue", "", http.StatusAccepted)
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if j = f.do(key, "GET", "/jobs/"+j["id"].(string), "", http.StatusOK); j["state"] == string(domain.JobSucceeded) || j["last_error"] != nil {
			return j
		}
	}
	f.Fatalf("%s: no result: %v", name, j)
	return nil
}

// probes are addresses with which an operator could explore the server's network. asked counts the requests they got.
func probes(t *testing.T) (list map[string]string, asked *atomic.Int32) {
	asked = &atomic.Int32{}
	serve := func(start func(http.Handler) *httptest.Server, status int, body string) string {
		srv := start(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked.Add(1)
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return strings.Replace(srv.URL, "http://", "https://", 1)
	}
	return map[string]string{
		"refused":  "https://127.0.0.1:1/dir",
		"unknown":  "https://nowhere.invalid/dir",
		"no-tls":   serve(httptest.NewServer, 200, ""),
		"page":     serve(httptest.NewTLSServer, 200, "<p>hidden</p>"),
		"json":     serve(httptest.NewTLSServer, 200, `{"hidden":"hidden"}`),
		"mistyped": serve(httptest.NewTLSServer, 200, `{"newNonce":["hidden"]}`),
		"error":    serve(httptest.NewTLSServer, 500, "hidden"),
		"detail":   serve(httptest.NewTLSServer, 404, `{"detail":"hidden"}`),
		"problem":  serve(httptest.NewTLSServer, 404, `{"type":"about:blank","detail":"hidden"}`),
	}, asked
}

// An operator must not learn from custom_acme_url what is in the server's network.
func TestCompose_customCAProbes(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"by default": nil,
		"allowed":    {"CERT_HERDER_CUSTOM_ACME_NETWORKS": "127.0.0.0/8"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newComposed(t, nil, env)
			operator, admin := f.keyFor(domain.RoleOperator), f.keyFor(domain.RoleAdmin)
			list, asked := probes(t)
			errs := map[any][]string{}
			for probe, directory := range list {
				j := f.order(operator, probe, directory)
				errs[j["last_error"]] = append(errs[j["last_error"]], probe)
				if full := f.do(admin, "GET", "/jobs/"+j["id"].(string), "", http.StatusOK)["last_error"].(string); !strings.HasPrefix(full, j["last_error"].(string)+"\n") {
					t.Errorf("%s: an administrator sees no details: %s", probe, full)
				}
			}
			if len(errs) != 1 {
				t.Errorf("the errors differ: %v", errs)
			}
			for text := range errs {
				if !strings.Contains(fmt.Sprint(text), "CERT_HERDER_CUSTOM_ACME_NETWORKS") {
					t.Errorf("the error does not say what to do: %v", text)
				}
			}
			if n := asked.Load(); (n > 0) != (env != nil) {
				t.Errorf("%d requests to private addresses", n)
			}
			if strings.Contains(f.seen.String(), "hidden") || strings.Contains(f.logs.String(), "hidden") {
				t.Error("a response or the log has the body of an answer")
			}
		})
	}
}

// deliveryError returns why the certificate is not at its only destination.
func (f *composed) deliveryError(key, cert string) string {
	f.Helper()
	req := httptest.NewRequest("GET", "/api/v1/certificates/"+cert+"/deliveries", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	var list []struct {
		LastError string `json:"last_error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 {
		f.Fatalf("%s: %v", w.Body, err)
	}
	return list[0].LastError
}

// Why a server that an administrator chose cannot be reached is for administrators.
func TestCompose_deliveryErrorDetails(t *testing.T) {
	f := newComposed(t, nil, nil)
	admin, viewer := f.keyFor(domain.RoleAdmin), f.keyFor(domain.RoleViewer)
	dest := f.do(admin, "POST", "/destinations", `{"name":"vault","type":"vault_kv","config":{"address":"https://127.0.0.1:1","mount":"kv","path_template":"{name}",`+
		`"auth":{"method":"token"}},"secrets":{"token":"t"}}`, http.StatusCreated)["id"].(string)
	cert := f.do(admin, "POST", "/certificates", `{"name":"a","provider_kind":"manual","domains":["a.test"],"destination_ids":["`+dest+`"]}`, http.StatusCreated)["id"].(string)
	f.do(admin, "POST", "/certificates/"+cert+"/versions", uploadBody(t, "a.test"), http.StatusCreated)
	for deadline := time.Now().Add(20 * time.Second); f.deliveryError(admin, cert) == ""; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no attempt was recorded")
		}
	}
	if all, some := f.deliveryError(admin, cert), f.deliveryError(viewer, cert); !strings.Contains(all, "connection refused") || !strings.HasPrefix(all, some+"\n") || !strings.Contains(some, "cannot be reached") {
		t.Errorf("administrator: %q, viewer: %q", all, some)
	}
}

// A private CA works for an operator once an administrator has vouched for it, in either way.
func TestCompose_customCAOnPrivateAddress(t *testing.T) {
	t.Run("setting", func(t *testing.T) {
		f := newComposed(t, nil, map[string]string{"CERT_HERDER_CUSTOM_ACME_NETWORKS": "127.0.0.1"})
		f.ca.Kind = "http-01"
		if j := f.order(f.keyFor(domain.RoleOperator), "a", f.ca.URL+"/dir"); j["state"] != string(domain.JobSucceeded) {
			t.Errorf("got %v", j)
		}
	})
	t.Run("issuer", func(t *testing.T) {
		f := newComposed(t, nil, nil)
		f.ca.Kind = "http-01"
		operator := f.keyFor(domain.RoleOperator)
		if j := f.order(operator, "before", f.ca.URL+"/dir"); j["last_error"] == nil || f.ca.Accounts != 0 {
			t.Errorf("without an issuer: %v", j)
		}
		f.do(f.keyFor(domain.RoleAdmin), "POST", "/issuers", `{"name":"ca","type":"acme","config":{"directory_url":"`+f.ca.URL+`/dir"}}`, http.StatusCreated)
		if j := f.order(operator, "after", f.ca.URL+"/dir"); j["state"] != string(domain.JobSucceeded) {
			t.Errorf("got %v", j)
		}
		// What the CA itself says about an order stays visible.
		f.ca.AuthzStatus, f.ca.AuthzError = "invalid", "redundant with a wildcard domain"
		if j := f.order(operator, "invalid", f.ca.URL+"/dir"); !strings.Contains(fmt.Sprint(j["last_error"]), f.ca.AuthzError) {
			t.Errorf("got %v", j)
		}
	})
}

// Each part of the service that connects for its users keeps to the settings.
func TestCompose_privateNetworks(t *testing.T) {
	const setting = "CERT_HERDER_PRIVATE_NETWORKS"
	var asked atomic.Int32
	vault := newVaultPKI(t, func(string) (int, string) { asked.Add(1); return 0, "" })
	refused := func(t *testing.T, text string) {
		t.Helper()
		if !strings.Contains(text, "127.0.0.1 is private, and not in "+setting) || asked.Load() != 0 {
			t.Errorf("%d requests, and %q", asked.Load(), text)
		}
	}
	const login = `"auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"s"}}`

	f := newComposed(t, nil, map[string]string{setting: "10.0.0.0/8", "CERT_HERDER_CUSTOM_ACME_NETWORKS": "", "CERT_HERDER_RENEWAL_POLL_INTERVAL": "20ms"})
	admin := f.keyFor(domain.RoleAdmin)
	create := func(path, body string) string {
		return f.do(admin, "POST", path, body, http.StatusCreated)["id"].(string)
	}
	logged := func(what string) string {
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			for line := range strings.Lines(f.logs.String()) {
				if strings.Contains(line, what) {
					return line
				}
			}
		}
		return "nothing logged"
	}

	t.Run("vault_pki", func(t *testing.T) {
		issuer := create("/issuers", `{"name":"v","type":"vault_pki","config":{"address":"`+vault+`","role":"web",`+login)
		cert := create("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+issuer+`"}`)
		f.do(admin, "POST", "/certificates/"+cert+"/sign-csr", csrBody(t), http.StatusServiceUnavailable)
		refused(t, logged("a CA failed"))
	})
	t.Run("delivery", func(t *testing.T) {
		dest := create("/destinations", `{"name":"d","type":"vault_kv","config":{"address":"`+vault+`","mount":"kv","path_template":"{name}",`+login)
		cert := create("/certificates", `{"name":"d","provider_kind":"manual","domains":["d.test"],"destination_ids":["`+dest+`"]}`)
		create("/certificates/"+cert+"/versions", uploadBody(t, "d.test"))
		text := ""
		for deadline := time.Now().Add(20 * time.Second); text == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			text = f.deliveryError(admin, cert)
		}
		refused(t, text)
	})
	t.Run("renewal advice", func(t *testing.T) {
		f.ca.RenewalInfo = func(http.ResponseWriter, *http.Request) { asked.Add(1) }
		issuer := create("/issuers", `{"name":"a","type":"acme","config":{"directory_url":"`+f.ca.URL+`/dir"}}`)
		cert := uuid.MustParse(create("/certificates", `{"name":"a","domains":["a.test"],"issuer_id":"`+issuer+`"}`))
		of := uuid.MustParse(issuer)
		if err := f.st.Tenant(domain.DefaultTenant).InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
			CertificateID: cert, IssuerID: &of, ProviderKind: domain.ProviderKindACME, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			LeafPEM: f.ca.Sign([]string{"a.test"}, f.ca.Key.Public()),
		}); err != nil {
			t.Fatal(err)
		}
		refused(t, logged("no renewal advice"))
	})
}
