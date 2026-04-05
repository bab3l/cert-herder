package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/route53"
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

func TestRoute53Solver_Present_EmptyFQDN(t *testing.T) {
	s := &Route53Solver{
		API:        &route53.Client{},
		HostedZone: "Z123",
	}
	err := s.Present(context.Background(), "", "token")
	if err == nil || err.Error() != "empty fqdn" {
		t.Fatalf("got %v", err)
	}
}

func TestRoute53Solver_CleanUp_NotConfigured(t *testing.T) {
	var s *Route53Solver
	err := s.CleanUp(context.Background(), "_acme-challenge.example.com.", "token")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil solver: %v", err)
	}
	s = &Route53Solver{}
	err = s.CleanUp(context.Background(), "x", "y")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty client: %v", err)
	}
}
