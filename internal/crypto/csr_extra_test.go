package crypto

import (
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestGenerateCSR_RSA2048(t *testing.T) {
	req := &domain.Certificate{
		ID:      uuid.New(),
		Domains: []string{"rsa.example.test"},
	}
	csr, key, err := GenerateCSR(req, "rsa2048")
	if err != nil {
		t.Fatal(err)
	}
	if len(csr) < 100 || len(key) < 100 {
		t.Fatal("short PEM")
	}
}

func TestGenerateCSR_EC384(t *testing.T) {
	req := &domain.Certificate{Domains: []string{"ec.example.test"}}
	_, _, err := GenerateCSR(req, "ec384")
	if err != nil {
		t.Fatal(err)
	}
}

func TestGenerateCSR_Errors(t *testing.T) {
	req := &domain.Certificate{Domains: []string{}}
	if _, _, err := GenerateCSR(req, "ec256"); err == nil {
		t.Fatal("empty domains")
	}
	if _, _, err := GenerateCSR(&domain.Certificate{Domains: []string{"x"}}, "nosuch"); err == nil {
		t.Fatal("bad key type")
	}
}
