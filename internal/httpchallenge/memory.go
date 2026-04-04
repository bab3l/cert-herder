package httpchallenge

import (
	"context"
	"sync"

	"github.com/cert-herder/cert-herder/internal/port"
)

// MemoryStore is an in-process http-01 token backing store (swap for Redis in HA).
type MemoryStore struct {
	mu sync.RWMutex
	m  map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{m: make(map[string]string)}
}

var _ port.HTTP01TokenStore = (*MemoryStore)(nil)

func (s *MemoryStore) Put(_ context.Context, token, keyAuth string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[token] = keyAuth
	return nil
}

func (s *MemoryStore) Get(_ context.Context, token string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[token]
	return v, ok
}

func (s *MemoryStore) Delete(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, token)
	return nil
}
