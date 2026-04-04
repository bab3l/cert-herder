package storage

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

func TestVaultSink_Write_NoClient(t *testing.T) {
	v := &VaultSink{}
	err := v.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestAWSSecretsSink_Write_NoClient(t *testing.T) {
	s := &AWSSecretsSink{}
	err := s.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestAWSACMSink_Write_NoClient(t *testing.T) {
	s := &AWSACMSink{}
	err := s.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureKeyVaultSink_Write_NoClient(t *testing.T) {
	s := &AzureKeyVaultSink{}
	err := s.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestNewVaultSink_Name(t *testing.T) {
	v := NewVaultSink(nil, "secret", "certs", "pw")
	if v.Name() != "vault" {
		t.Fatal(v.Name())
	}
}
