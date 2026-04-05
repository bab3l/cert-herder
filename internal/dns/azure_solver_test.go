package dns

import (
	"context"
	"errors"
	"testing"
)

func TestAzureSolver_Present_NotConfigured(t *testing.T) {
	var a *AzureSolver
	err := a.Present(context.Background(), "_acme-challenge.example.com.", "v")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil: %v", err)
	}
	a = &AzureSolver{}
	err = a.Present(context.Background(), "x", "y")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty: %v", err)
	}
}

func TestAzureSolver_CleanUp_NotConfigured(t *testing.T) {
	var a *AzureSolver
	err := a.CleanUp(context.Background(), "_acme-challenge.example.com.", "v")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil: %v", err)
	}
	a = &AzureSolver{}
	err = a.CleanUp(context.Background(), "x", "y")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty client: %v", err)
	}
}
