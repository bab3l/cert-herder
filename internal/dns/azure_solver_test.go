package dns

import (
	"context"
	"errors"
	"testing"
)

func TestAzureSolver_Present_NotConfigured(t *testing.T) {
	var a *AzureSolver
	err := a.write(context.Background(), "_acme-challenge.example.com.", "v")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil: %v", err)
	}
	a = &AzureSolver{}
	err = a.write(context.Background(), "x", "y")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty: %v", err)
	}
}

func TestAzureSolver_CleanUp_NotConfigured(t *testing.T) {
	var a *AzureSolver
	err := a.remove(context.Background(), "_acme-challenge.example.com.")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil: %v", err)
	}
	a = &AzureSolver{}
	err = a.remove(context.Background(), "x")
	if err == nil || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty client: %v", err)
	}
}
