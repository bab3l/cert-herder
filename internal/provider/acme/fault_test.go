package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme/acmetest"
)

// A CA that may be used must not lead to an address that may not, in any of the ways in which it can name one.
func TestIssuer_doesNotFollowToRefusedAddress(t *testing.T) {
	ca := acmetest.New(t) // for its trusted certificate
	const metadata = "https://169.254.169.254/latest"
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, metadata, http.StatusFound) },
		"link": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%[1]q,"newOrder":%[1]q}`, metadata)
		},
	} {
		srv := httptest.NewTLSServer(handler)
		req := ca.Request("example.com")
		req.CustomACMEURL = srv.URL
		_, err := newTestIssuer(&recorder{}).Issue(t.Context(), req)
		srv.Close()
		if err == nil || domain.WithoutDetails(err.Error()) != noCustomServer || !strings.Contains(err.Error(), "169.254.169.254 is never allowed") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestIssuer_doesNotFollowLaterLinks(t *testing.T) {
	const metadata = "https://169.254.169.254/latest"
	refused := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "169.254.169.254 is never allowed") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	ca := acmetest.New(t)
	next := ca.Config.Handler
	ca.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cert":
			w.Header().Set("Link", "<"+metadata+`>;rel="alternate"`)
		case "/renewal-dir":
			_, _ = fmt.Fprintf(w, `{"renewalInfo":%q}`, metadata)
			return
		}
		next.ServeHTTP(w, r)
	})
	_, err := newTestIssuer(&recorder{}).Issue(t.Context(), ca.Request("example.com"))
	refused("alternate certificate", err)
	for _, custom := range []bool{true, false} {
		_, err = newTestIssuer(&recorder{}).RenewalWindow(t.Context(), port.Directory{URL: ca.URL + "/renewal-dir", Custom: custom}, ca.Sign([]string{"example.com"}, ca.Key.Public()), nil)
		refused("renewal information", err)
	}
}

func TestIssuer_boundsAnswers(t *testing.T) {
	ca := acmetest.New(t)
	long := strings.Repeat("x", 5000)
	for name, body := range map[string]string{
		"problem": `{"type":"urn:ietf:params:acme:error:malformed","detail":"why ` + long + `","subproblems":[{"detail":"` + long + `"}],"other":"unknown field"}`,
		"endless": `{"type":"urn:ietf:params:acme:error:malformed","detail":"why ` + strings.Repeat(long, 1000) + `"}`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, body)
		}))
		req := ca.Request("example.com")
		req.CustomACMEURL = srv.URL
		_, err := newTestIssuer(&recorder{}).Issue(t.Context(), req)
		srv.Close()
		if err == nil || len(err.Error()) > 3*maxProblemText || strings.Contains(err.Error(), "unknown field") ||
			strings.Contains(err.Error(), "why") != (name == "problem") {
			t.Errorf("%s: got %.2000v", name, err)
		}
	}
}

// answer replaces what the CA answers below a path.
func answer(ca *acmetest.CA, path string, h http.HandlerFunc) {
	next := ca.Config.Handler
	ca.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, path) {
			w.Header().Set("Replay-Nonce", "nonce")
			h(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(v any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(v) }
}

// Something that answers like a CA in part must not have its answers shown to those who may choose it.
func TestIssuer_hidesUnknownAnswers(t *testing.T) {
	type object = map[string]any
	hidden := object{"type": "dns", "value": "hidden.test"}
	for name, set := range map[string]func(*acmetest.CA){
		"no nonce": func(ca *acmetest.CA) {
			ca.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/dir" {
					writeJSON(object{"newNonce": ca.URL + "/nonce", "newAccount": ca.URL + "/account", "newOrder": ca.URL + "/order"})(w, r)
				}
			})
		},
		"other names in the order": func(ca *acmetest.CA) { answer(ca, "/order", writeJSON(object{"identifiers": []any{hidden}})) },
		"other name to prove": func(ca *acmetest.CA) {
			answer(ca, "/authz", writeJSON(object{"status": "pending", "identifier": hidden, "challenges": []any{object{"type": "http-01", "token": "a"}}}))
		},
		"unknown status": func(ca *acmetest.CA) { ca.AuthzStatus = "hidden" },
		"unknown reason": func(ca *acmetest.CA) {
			ca.AuthzStatus = "invalid"
			answer(ca, "/authz", func(w http.ResponseWriter, r *http.Request) {
				status := "pending"
				if len(ca.Submitted) > 0 {
					status = "invalid"
				}
				writeJSON(object{"status": status, "identifier": object{"type": "dns", "value": "example.com"}, "challenges": []any{object{
					"type": "dns-01", "token": "a", "url": ca.URL + "/challenge/0", "error": object{"type": "https://ca.test/x", "detail": "hidden"},
				}}})(w, r)
			})
		},
		"other error": func(ca *acmetest.CA) {
			answer(ca, "/order", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"type":"https://ca.test/errors/quota","detail":"your contract is hidden","other":"never shown"}`)
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			ca := acmetest.New(t)
			set(ca)
			_, err := newTestIssuer(&recorder{}).Issue(t.Context(), ca.Request("example.com"))
			if err == nil {
				t.Fatal("no error")
			}
			full := err.Error()
			if text := domain.WithoutDetails(full); text != noCustomServer {
				t.Errorf("everybody sees %q", text)
			}
			if !strings.Contains(full, "hidden") && name != "no nonce" || strings.Contains(full, "never shown") || len(full) > 2*maxErrorText {
				t.Errorf("administrators see %q", full)
			}
		})
	}
}

func TestIssuer_showsKnownStatus(t *testing.T) {
	ca := acmetest.New(t)
	ca.AuthzStatus = "expired"
	_, err := newTestIssuer(&recorder{}).Issue(t.Context(), ca.Request("example.com"))
	if err == nil || !strings.Contains(domain.WithoutDetails(err.Error()), "example.com: the authorization is expired") {
		t.Errorf("got %v", err)
	}
}

// lego waits a moment for each authorization, so their number could keep a worker for hours.
func TestIssuer_limitsAuthorizations(t *testing.T) {
	ca := acmetest.New(t)
	var asked atomic.Int32
	answer(ca, "/order", writeJSON(map[string]any{
		"identifiers": []any{map[string]string{"type": "dns", "value": "example.com"}}, "authorizations": make([]string, 50),
	}))
	answer(ca, "/authz", func(http.ResponseWriter, *http.Request) { asked.Add(1) })
	start := time.Now()
	_, err := newTestIssuer(&recorder{}).Issue(t.Context(), ca.Request("example.com"))
	if err == nil || !strings.Contains(err.Error(), "50 authorizations") || asked.Load() != 0 {
		t.Errorf("after %s and %d requests: %v", time.Since(start), asked.Load(), err)
	}
}

// Once the names are proven, the order goes on without its context. It must still end.
func TestIssuer_limitsFinalizing(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"json":       writeJSON(map[string]string{"a": "b"}),
		"processing": writeJSON(map[string]string{"status": "processing"}),
		"silent":     func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			ca := acmetest.New(t)
			answer(ca, "/finalize", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body) // so that the server notices when the client goes away
				h(w, r)
			})
			answer(ca, "/order/", h)
			iss := newTestIssuer(&recorder{})
			iss.finish = time.Second
			start := time.Now()
			_, err := iss.Issue(t.Context(), ca.Request("example.com"))
			if took := time.Since(start); err == nil || took > 10*time.Second || domain.WithoutDetails(err.Error()) != noCustomServer {
				t.Errorf("after %s: %v", took, err)
			}
		})
	}
}

// Unlike any other end of the context, the loss of the certificate's lock stops an order at every moment, even after
// its time limit.
func TestIssuer_lostLockStopsFinalizing(t *testing.T) {
	for _, late := range []bool{false, true} {
		ca := acmetest.New(t)
		lock, lose := context.WithCancelCause(t.Context())
		ctx, cancel := context.WithCancel(port.WithLock(lock))
		answer(ca, "/finalize", func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if late {
				cancel()
			}
			lose(port.ErrLockLost)
			<-r.Context().Done()
		})
		start := time.Now()
		_, err := newTestIssuer(&recorder{}).Issue(ctx, ca.Request("example.com"))
		if took := time.Since(start); err == nil || took > 10*time.Second || !late && !errors.Is(err, port.ErrLockLost) {
			t.Errorf("late %v: after %s: %v", late, took, err)
		}
		cancel()
	}
}
