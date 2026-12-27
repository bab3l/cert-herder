package auth

import (
	"sync"
	"time"

	"github.com/alexedwards/scs/redisstore"
	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/gomodule/redigo/redis"
)

// idleStore ends sessions that are not used for sessionIdle. The session manager could do that too, but it then
// stores the whole session again after every request, which brings back one that ended in the meantime. Here a
// session is stored only when it changes, which is at login, and using it only moves the time at which it ends.
type idleStore struct {
	scs.Store
	// extend sets when a session ends, in one step with checking that it still exists.
	extend func(token string, end time.Time) (exists bool, err error)
}

func (s idleStore) Commit(token string, b []byte, deadline time.Time) error {
	return s.Store.Commit(token, b, idleEnd(deadline))
}

func (s idleStore) Find(token string) ([]byte, bool, error) {
	b, found, err := s.Store.Find(token)
	if err != nil || !found {
		return nil, false, err
	}
	deadline, _, err := scs.GobCodec{}.Decode(b)
	if err != nil {
		return nil, false, err
	}
	if !time.Now().Before(deadline) {
		return nil, false, nil
	}
	found, err = s.extend(token, idleEnd(deadline))
	if err != nil || !found {
		return nil, false, err
	}
	return b, true, nil
}

func idleEnd(deadline time.Time) time.Time {
	if end := time.Now().Add(sessionIdle); end.Before(deadline) {
		return end
	}
	return deadline
}

// lockedStore keeps a session from being deleted while it is extended.
type lockedStore struct {
	*memstore.MemStore
	mu sync.Mutex
}

func (s *lockedStore) Delete(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.MemStore.Delete(token)
}

func (s *lockedStore) extend(token string, end time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, found, err := s.Find(token)
	if err != nil || !found {
		return false, err
	}
	return true, s.Commit(token, b, end)
}

func newMemoryStore(m *memstore.MemStore) scs.Store {
	s := &lockedStore{MemStore: m}
	return idleStore{s, s.extend}
}

const redisPrefix = "scs:session:"

func newRedisStore(pool *redis.Pool) scs.Store {
	return idleStore{redisstore.NewWithPrefix(pool, redisPrefix), func(token string, end time.Time) (bool, error) {
		conn := pool.Get()
		defer func() { _ = conn.Close() }()
		// Redis answers 0 if the key does not exist, and never creates it.
		return redis.Bool(conn.Do("PEXPIREAT", redisPrefix+token, end.UnixMilli()))
	}}
}
