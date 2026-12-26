package audit

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

type memAuditRepo struct {
	mu   sync.Mutex
	last *domain.AuditEvent
}

func (m *memAuditRepo) Append(_ context.Context, _ domain.TenantID, ev *domain.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last = ev
	return nil
}

func (m *memAuditRepo) ListRecent(context.Context, domain.TenantID, int) ([]domain.AuditEvent, error) {
	return nil, nil
}

func TestLogger_Log_Nil(t *testing.T) {
	var l *Logger
	if err := l.Log(context.Background(), domain.DefaultTenant, domain.AuditEvent{}); err != nil {
		t.Fatal(err)
	}
	l = &Logger{}
	if err := l.Log(context.Background(), domain.DefaultTenant, domain.AuditEvent{}); err != nil {
		t.Fatal(err)
	}
}

func TestLogger_Log_Appends(t *testing.T) {
	repo := &memAuditRepo{}
	l := &Logger{Repo: repo}
	ev := domain.AuditEvent{
		Actor:        "alice",
		Action:       domain.AuditCertCreate,
		ResourceType: "certificate",
		ResourceID:   uuid.NewString(),
	}
	if err := l.Log(context.Background(), domain.DefaultTenant, ev); err != nil {
		t.Fatal(err)
	}
	repo.mu.Lock()
	got := repo.last
	repo.mu.Unlock()
	if got == nil || got.Actor != "alice" {
		t.Fatalf("%+v", got)
	}
}
