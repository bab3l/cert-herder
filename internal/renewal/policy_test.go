package renewal

import (
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/config"
)

func TestPolicy_StaleBefore(t *testing.T) {
	p := NewPolicy(config.ACMEConfig{RenewalStaleAfter: 45 * time.Minute})
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	got := p.StaleBefore(now)
	want := now.Add(-45 * time.Minute)
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
