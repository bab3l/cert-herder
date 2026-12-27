package acme

import (
	"context"
	"sync"

	"github.com/google/uuid"
)

type memAccounts struct {
	mu   sync.Mutex
	rows map[string][]byte
}

func (m *memAccounts) GetACMEAccountKeyEnc(ctx context.Context, dir, kid string) (uuid.UUID, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uuid.Nil, m.rows[dir+kid], ctx.Err()
}

func (m *memAccounts) SaveACMEAccountKeyEnc(ctx context.Context, dir, kid string, enc []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string][]byte{}
	}
	m.rows[dir+kid] = enc
	return ctx.Err()
}
