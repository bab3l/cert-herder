package manual

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

type memStore struct{ csr, key []byte }

func (m *memStore) SaveCSR(_ context.Context, _ uuid.UUID, csr, key []byte) error {
	m.csr, m.key = csr, key
	return nil
}

func (m *memStore) GetCSRKey(context.Context, uuid.UUID) (csr, key []byte, err error) {
	return m.csr, m.key, nil
}

func TestService_GenerateCSR_WrongKind(t *testing.T) {
	_, err := New(&memStore{}).GenerateCSR(t.Context(), &domain.Certificate{
		ID: uuid.New(), ProviderKind: domain.ProviderKindACME, Domains: []string{"x.com"},
	}, "ec256")
	if !errors.Is(err, ErrNotManual) {
		t.Fatalf("got %v", err)
	}
}

func TestService_GenerateCSR_OK(t *testing.T) {
	st := &memStore{}
	bundle, err := New(st).GenerateCSR(t.Context(), &domain.Certificate{
		ID: uuid.New(), ProviderKind: domain.ProviderKindManual, Domains: []string{"manual.example"},
	}, "ec256")
	if err != nil {
		t.Fatal(err)
	}
	if string(st.csr) != string(bundle.PEM) || len(st.key) == 0 {
		t.Fatal("csr+key not saved")
	}
}
