package dns

import (
	"context"
	"errors"
	"testing"
)

func TestRoute53Solver_Present_NotConfigured(t *testing.T) {
	var s *Route53Solver
	err := s.Present(context.Background(), "_acme-challenge.example.com.", "token")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil solver: %v", err)
	}
	s = &Route53Solver{}
	err = s.Present(context.Background(), "x", "y")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty client: %v", err)
	}
}
