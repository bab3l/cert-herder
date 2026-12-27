package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/fairslots"
)

func TestUploadsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, ran := make(chan struct{}), make(chan error, maxUploads)
		slots := fairslots.New(maxUploads, maxUploadsTenant)
		slow := withSlot(slots, func(*call) error { <-release; return nil })
		quick := withSlot(slots, func(*call) error { return nil })
		newCall := func(tenant domain.TenantID) *call {
			c := &call{Request: httptest.NewRequest(http.MethodPost, "/", nil), w: httptest.NewRecorder()}
			c.caller.TenantID = tenant
			return c
		}
		busy := func(tenant domain.TenantID) {
			t.Helper()
			c := newCall(tenant)
			err := quick(c)
			var e *apierr.Error
			if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable || c.w.Header().Get("Retry-After") == "" {
				t.Errorf("one too many: %v", err)
			}
		}
		fill := func(tenant domain.TenantID) {
			for range maxUploadsTenant {
				go func() { ran <- slow(newCall(tenant)) }()
			}
			synctest.Wait()
		}
		fill("a")
		busy("a")
		if err := quick(newCall("b")); err != nil {
			t.Errorf("one tenant keeps another waiting: %v", err)
		}
		fill("b")
		busy("c")
		close(release)
		for range maxUploads {
			if err := <-ran; err != nil {
				t.Error(err)
			}
		}
		if err := quick(newCall("a")); err != nil {
			t.Errorf("after the others: %v", err)
		}
	})
}
