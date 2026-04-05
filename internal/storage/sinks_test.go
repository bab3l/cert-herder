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

func TestSinkNames(t *testing.T) {
	if (&AWSSecretsSink{}).Name() != "aws_secrets_manager" {
		t.Fatal((&AWSSecretsSink{}).Name())
	}
	if (&AWSACMSink{}).Name() != "aws_acm" {
		t.Fatal((&AWSACMSink{}).Name())
	}
	if (&AzureKeyVaultSink{}).Name() != "azure_key_vault" {
		t.Fatal((&AzureKeyVaultSink{}).Name())
	}
}

func TestTrimPrefixSlash(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"foo", "foo"},
		{"/a/b", "a/b"},
		{"a/b/", "a/b"},
		{"//x//", "x"},
	}
	for _, tc := range tests {
		if got := trimPrefixSlash(tc.in); got != tc.want {
			t.Fatalf("trimPrefixSlash(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
