package acme

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme/acmetest"
)

func TestIssuer_RenewalWindow(t *testing.T) {
	start := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	window := func(end time.Time, retryAfter string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/renewal-info/AQID.AIdlQyE" {
				t.Errorf("asked for %s", r.URL.Path)
			}
			w.Header().Set("Retry-After", retryAfter)
			_, _ = fmt.Fprintf(w, `{"suggestedWindow":{"start":%q,"end":%q}}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
		}
	}
	for name, tc := range map[string]struct {
		answer  http.HandlerFunc
		checkIn time.Duration // zero expects an error
	}{
		"plain":           {window(start.Add(time.Hour), "7200"), 2 * time.Hour},
		"no Retry-After":  {window(start.Add(time.Hour), ""), defaultCheckInterval},
		"bad Retry-After": {window(start.Add(time.Hour), "soon"), defaultCheckInterval},
		"too soon":        {window(start.Add(time.Hour), "0"), time.Minute},
		"too late":        {window(start.Add(time.Hour), "99999999"), 24 * time.Hour},
		"empty window":    {window(start, "60"), 0},
		"not found":       {http.NotFound, 0},
		"unavailable": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1800")
			w.WriteHeader(http.StatusServiceUnavailable)
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			ca := acmetest.New(t)
			ca.RenewalInfo = tc.answer
			leaf := ca.Sign([]string{"example.com"}, ca.Key.Public())
			got, err := (&Issuer{}).RenewalWindow(t.Context(), port.Directory{URL: ca.URL + "/dir"}, leaf, nil)
			if tc.checkIn == 0 {
				if err == nil || got != nil {
					t.Fatalf("got %+v %v", got, err)
				}
				want := map[string]time.Duration{"empty window": time.Minute, "not found": defaultCheckInterval, "unavailable": 30 * time.Minute}[name]
				var failed *RenewalInfoError
				if !errors.As(err, &failed) {
					t.Fatalf("no retry time in %v", err)
				}
				if d := time.Until(failed.RetryAt) - want; d > 0 || d < -time.Minute {
					t.Errorf("retry at %s, want in %s", failed.RetryAt, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !got.Start.Equal(start) || !got.End.Equal(start.Add(time.Hour)) {
				t.Errorf("window %+v", got)
			}
			if d := time.Until(got.CheckAgainAt) - tc.checkIn; d > 0 || d < -time.Minute {
				t.Errorf("check again at %s, want in %s", got.CheckAgainAt, tc.checkIn)
			}
		})
	}
}

func TestIssuer_RenewalWindow_notOffered(t *testing.T) {
	ca := acmetest.New(t)
	ca.NoRenewalInfo = true
	leaf := ca.Sign([]string{"example.com"}, ca.Key.Public())
	got, err := (&Issuer{}).RenewalWindow(t.Context(), port.Directory{URL: ca.URL + "/dir"}, leaf, nil)
	if got != nil || err != nil {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := (&Issuer{}).RenewalWindow(t.Context(), port.Directory{URL: ca.URL + "/dir"}, []byte("junk"), nil); err == nil {
		t.Error("junk certificate accepted")
	}
	ca.Hang = "/dir"
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := (&Issuer{}).RenewalWindow(ctx, port.Directory{URL: ca.URL + "/dir"}, leaf, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

func TestIssuer_RenewalWindow_refusesRedirectToHTTP(t *testing.T) {
	asked := false
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked = true
		_, _ = fmt.Fprint(w, `{"suggestedWindow":{"start":"2027-01-01T00:00:00Z","end":"2027-01-02T00:00:00Z"}}`)
	}))
	defer plain.Close()
	ca := acmetest.New(t)
	ca.RenewalInfo = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) }
	got, err := (&Issuer{}).RenewalWindow(t.Context(), port.Directory{URL: ca.URL + "/dir"}, ca.Sign([]string{"example.com"}, ca.Key.Public()), nil)
	if err == nil || asked || !strings.Contains(err.Error(), "HTTPS is required") {
		t.Fatalf("got %+v %v, plain server asked: %v", got, err, asked)
	}
}

func TestRenewalMoment(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	w := port.RenewalWindow{Start: start, End: start.Add(48 * time.Hour)}
	firstHalf := 0
	for i := range 1000 {
		leaf := fmt.Appendf(nil, "certificate %d", i)
		at := RenewalMoment(w, leaf)
		if at.Before(w.Start) || !at.Before(w.End) {
			t.Fatalf("%s is outside the window", at)
		}
		if !at.Equal(RenewalMoment(w, leaf)) {
			t.Fatal("not stable")
		}
		if at.Before(start.Add(24 * time.Hour)) {
			firstHalf++
		}
	}
	if firstHalf < 400 || firstHalf > 600 {
		t.Errorf("%d of 1000 in the first half", firstHalf)
	}
	if at := RenewalMoment(port.RenewalWindow{Start: start, End: start}, nil); !at.Equal(start) {
		t.Errorf("empty window: %s", at)
	}
}
