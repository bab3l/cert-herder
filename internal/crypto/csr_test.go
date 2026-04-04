package crypto

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestGenerateCSR(t *testing.T) {
	req := &domain.CertRequest{
		ID:      uuid.New(),
		Name:    "t",
		Domains: []string{"example.com"},
	}
	csr, key, err := GenerateCSR(req, "ec256")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("expected CSR PEM, got %q", string(csr[:40]))
	}
	if !strings.Contains(string(key), "PRIVATE KEY") {
		t.Fatalf("expected key PEM")
	}
}
