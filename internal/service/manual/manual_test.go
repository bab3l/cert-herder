package manual

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

type memStore struct {
	savedCSR [][]byte
	manual   map[uuid.UUID]domain.ManualCertArtifacts
}

func (m *memStore) SaveCSR(_ context.Context, _ uuid.UUID, csr, key []byte) error {
	m.savedCSR = append(m.savedCSR, csr, key)
	return nil
}

func (m *memStore) GetCSR(context.Context, uuid.UUID) ([]byte, error) {
	return nil, nil
}

func (m *memStore) SaveManualCert(_ context.Context, id uuid.UUID, art domain.ManualCertArtifacts) error {
	if m.manual == nil {
		m.manual = make(map[uuid.UUID]domain.ManualCertArtifacts)
	}
	m.manual[id] = art
	return nil
}

func (m *memStore) GetManualCert(_ context.Context, id uuid.UUID) (*domain.ManualCertArtifacts, error) {
	a, ok := m.manual[id]
	if !ok {
		return nil, nil
	}
	return &a, nil
}

func TestService_GenerateCSR_WrongKind(t *testing.T) {
	s := NewSQLBacked(&memStore{})
	_, err := s.GenerateCSR(context.Background(), &domain.CertRequest{
		ID:           uuid.New(),
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"x.com"},
	}, "ec256")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestService_GenerateCSR_OK(t *testing.T) {
	st := &memStore{}
	s := NewSQLBacked(st)
	id := uuid.New()
	_, err := s.GenerateCSR(context.Background(), &domain.CertRequest{
		ID:           id,
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"manual.example"},
	}, "ec256")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.savedCSR) != 2 {
		t.Fatal("csr+key not saved")
	}
}

func TestService_StoreUploaded_GetArtifacts(t *testing.T) {
	st := &memStore{}
	s := NewSQLBacked(st)
	id := uuid.New()
	art := domain.ManualCertArtifacts{
		CertificatePEM: []byte("CERT"),
		ChainPEM:       []byte("CHAIN"),
		PrivateKeyPEM:  []byte("KEY"),
	}
	if err := s.StoreUploaded(context.Background(), id, art); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetArtifacts(context.Background(), id)
	if err != nil || got == nil || string(got.CertificatePEM) != "CERT" {
		t.Fatalf("%v %+v", err, got)
	}
}
