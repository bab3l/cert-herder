package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/apiauth"
	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/service/delivery"
)

// Every place that stores an error has one with details here, and no route may show them to anybody but administrators.
func TestAPI_onlyAdministratorsSeeDetails(t *testing.T) {
	for name, stored := range map[string]string{
		"marked":         "cannot be reached\nDetails: dial tcp 10.0.0.1:1: hidden",
		"before upgrade": `vault request: Get "https://10.0.0.1:1/v1/x": dial tcp 10.0.0.1:1: hidden`,
	} {
		t.Run(name, func(t *testing.T) {
			c, st := newClient(t)
			store := st.Tenant(domain.DefaultTenant)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dest := uuid.MustParse(c.create("/destinations", testVault))
			consumer := uuid.MustParse(c.create("/consumers", `{"name":"c","name_patterns":["**"]}`))
			cert := uuid.MustParse(c.create("/certificates", manualCert("a", `,"consumer_id":"`+consumer.String()+`","destination_ids":["`+dest.String()+`"]`)))
			now := time.Now()
			v := &domain.CertificateVersion{CertificateID: cert, ProviderKind: domain.ProviderKindManual, NotBefore: now, NotAfter: now.Add(time.Hour), LeafPEM: []byte("x")}
			must(store.InsertCertificateVersion(t.Context(), v))
			d, err := store.GetDestination(t.Context(), dest)
			must(err)
			targets, err := store.ListDeliveryTargets(t.Context(), cert)
			must(err)
			must(store.SaveDelivery(t.Context(), &domain.Delivery{
				VersionID: v.ID, DestinationID: dest, State: domain.DeliveryPending, Path: targets[0].Path, DestinationRevision: d.Revision, LastError: stored,
			}))
			must(store.EnqueueJob(t.Context(), &domain.Job{Kind: domain.JobCertIssue, SubjectID: cert, MaxAttempts: 9, RunAt: now, RequestedBy: "x"}))
			must(store.EnqueueJob(t.Context(), &domain.Job{
				Kind: domain.JobDestinationLogin, SubjectID: dest, MaxAttempts: 9, RunAt: now, RequestedBy: "x", Baseline: strconv.FormatInt(d.Revision, 10),
			}))
			var job string
			for claimed, delivery := 0, false; claimed < 2; delivery = !delivery {
				j, err := st.ClaimJob(t.Context(), port.JobClaim{Delivery: delivery, Now: now.Add(time.Second), Until: now.Add(time.Minute), LockedBy: uuid.NewString(), Skip: func(domain.TenantID) bool { return false }})
				must(err)
				if j == nil {
					t.Fatalf("%d jobs claimed", claimed)
				}
				claimed++
				if j.Kind == domain.JobCertIssue {
					job = j.ID.String()
				}
				j.State, j.LastError, j.RunAt = domain.JobQueued, stored, now.Add(time.Hour)
				_, err = st.ReleaseJob(t.Context(), j)
				must(err)
			}

			h := (&Handlers{Stores: st, Tenants: st, Audit: &audit.Logger{Repo: st}, Delivery: delivery.New(st, nil, clock.Real{}, true)}).Routes()
			seen := map[domain.Role][]string{}
			must(chi.Walk(h, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				if method != http.MethodGet && !strings.HasSuffix(route, "/deliver") {
					return nil
				}
				for _, role := range []domain.Role{domain.RoleAdmin, domain.RoleOperator, domain.RoleViewer, domain.RoleConsumer} {
					for _, id := range []string{cert.String(), dest.String(), job} {
						path := strings.NewReplacer("{id}", id, "{version_id}", v.ID.String()).Replace(route)
						p := domain.Principal{TenantID: domain.DefaultTenant, Role: role, Actor: "x"}
						if role == domain.RoleConsumer {
							p.ConsumerID = &consumer
						}
						w := httptest.NewRecorder()
						h.ServeHTTP(w, httptest.NewRequest(method, path, nil).WithContext(auth.WithPrincipal(t.Context(), p)))
						if strings.Contains(w.Body.String(), "hidden") && !slices.Contains(seen[role], route) {
							seen[role] = append(seen[role], route)
						}
					}
				}
				return nil
			}))
			for _, route := range []string{"/certificates/{id}/jobs", "/certificates/{id}/deliveries", "/jobs/{id}", "/destinations", "/destinations/{id}"} {
				if !slices.Contains(seen[domain.RoleAdmin], route) {
					t.Errorf("%s does not show the details to an administrator", route)
				}
			}
			delete(seen, domain.RoleAdmin)
			if len(seen) != 0 {
				t.Errorf("others see details: %v", seen)
			}
		})
	}
}

func TestAPI_errorsWithoutDetails(t *testing.T) {
	_, st := newClient(t)
	fail := (&Handlers{Stores: st}).serve(route{perm: apiauth.InventoryRead, handle: func(*call) error {
		return domain.InvalidError(domain.WithDetails("not reached", errors.New("hidden")).Error())
	}})
	for role, want := range map[domain.Role]bool{domain.RoleAdmin: true, domain.RoleViewer: false} {
		w := httptest.NewRecorder()
		p := domain.Principal{TenantID: domain.DefaultTenant, Role: role, Actor: "x"}
		fail(w, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(auth.WithPrincipal(t.Context(), p)))
		if got := w.Body.String(); !strings.Contains(got, "not reached") || strings.Contains(got, "hidden") != want {
			t.Errorf("%s: got %s", role, got)
		}
	}
}
