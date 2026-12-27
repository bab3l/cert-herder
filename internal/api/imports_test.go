package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
)

func TestUploadsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, ran := make(chan struct{}), make(chan error, maxUploads)
		slots := make(chan struct{}, maxUploads)
		slow := withSlot(slots, func(*call) error { <-release; return nil })
		newCall := func() *call {
			return &call{Request: httptest.NewRequest(http.MethodPost, "/", nil), w: httptest.NewRecorder()}
		}
		for range maxUploads {
			go func() { ran <- slow(newCall()) }()
		}
		synctest.Wait()
		c := newCall()
		err := slow(c)
		var e *apierr.Error
		if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable || c.w.Header().Get("Retry-After") == "" {
			t.Errorf("one too many: %v", err)
		}
		close(release)
		for range maxUploads {
			if err := <-ran; err != nil {
				t.Error(err)
			}
		}
		if err := slow(newCall()); err != nil {
			t.Errorf("after the others: %v", err)
		}
	})
}
