package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/instrument"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

const (
	// clientIdle is how long an unused client keeps its login.
	clientIdle = time.Hour
	// A server that is down, or a destination that fails, is left alone for a while. Otherwise each of its
	// certificates would hold a worker until its request times out. The pause doubles each time.
	minPause = 30 * time.Second
	maxPause = 5 * time.Minute
	// serverSlots is how many of a tenant's certificates use one server at a time. It is half of what a
	// tenant can have, so that a slow server leaves room for the others.
	serverSlots = 2
	// serverPatience is how long the work in progress at a server may take before nothing waits for it.
	serverPatience = 3 * time.Second
	// maxTurn limits how long a job is put off because of others, in case the server recovers.
	maxTurn = time.Minute
)

type clientKey struct {
	tenant domain.TenantID
	login  login
}

type serverKey struct {
	tenant domain.TenantID
	host   string
}

// connection is a login to a server. It returns the destination for one of its mounts.
type connection func(mount string) (port.Destination, error)

// clients holds one connection for each login, shared by all of a tenant's destinations that use it.
type clients struct {
	open func(domain.TenantID, login) (connection, error)
	now  func() time.Time

	mu      sync.Mutex
	list    map[clientKey]*shared
	servers map[serverKey]*server
}

type shared struct {
	connect connection
	mounts  map[string]port.Destination
	used    time.Time
}

// get returns the client for the destination as it is configured in d.
func (c *clients) get(tenant domain.TenantID, d *domain.Destination) (*client, error) {
	l, mount, err := loginOf(d)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.list == nil {
		c.list, c.servers = map[clientKey]*shared{}, map[serverKey]*server{}
	}
	key := clientKey{tenant, l}
	s := c.list[key]
	if s == nil {
		connect, err := c.open(tenant, l)
		if err != nil {
			return nil, err
		}
		s = &shared{connect: connect, mounts: map[string]port.Destination{}}
		c.list[key] = s
	}
	s.used = c.now()
	dest := s.mounts[mount]
	if dest == nil {
		if dest, err = s.connect(mount); err != nil {
			return nil, err
		}
		s.mounts[mount] = dest
	}
	host := l.address
	if u, err := url.Parse(l.address); err == nil {
		host = u.Host
	}
	srv := c.servers[serverKey{tenant, host}]
	if srv == nil {
		srv = &server{now: c.now, slots: make(chan struct{}, serverSlots), running: map[int]time.Time{}, pauses: map[uuid.UUID]*pause{}}
		c.servers[serverKey{tenant, host}] = srv
	}
	srv.used = s.used
	return &client{destination: d, dest: dest, server: srv}, nil
}

// prune drops what nobody has used for a while, such as the clients of deleted destinations.
func (c *clients) prune() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for key, s := range c.list {
		if now.Sub(s.used) > clientIdle {
			delete(c.list, key)
		}
	}
	for key, s := range c.servers {
		if now.Sub(s.used) > clientIdle {
			delete(c.servers, key)
		}
	}
}

// server is what a tenant's destinations at one host have in common.
type server struct {
	now   func() time.Time
	used  time.Time     // guarded by clients.mu
	slots chan struct{} // holds one item for each slot in use

	mu      sync.Mutex
	next    int
	running map[int]time.Time // when the work in each slot began
	took    time.Duration     // the last work that ended
	turn    time.Time         // of the job that was put off last
	pauses  map[uuid.UUID]*pause
}

// pause keeps deliveries away from a destination, or with the ID [wholeHost] from all at the host.
type pause struct {
	since  time.Time // when the request that failed last began
	until  time.Time
	length time.Duration
}

var wholeHost = uuid.Nil

// notNow says when a job should come back. It says nothing about the job's own delivery.
type notNow struct {
	reason string
	at     time.Time
}

func (e *notNow) Error() string { return e.reason }

// enter waits for a slot, unless there is a pause or the server is slow. The caller must call leave, or put
// the job off.
func (s *server) enter(ctx context.Context, d *domain.Destination) (leave func(), wait *notNow) {
	if wait := s.paused(d); wait != nil {
		return nil, wait
	}
	select {
	case s.slots <- struct{}{}:
	default:
		timer := time.NewTimer(s.patience())
		defer timer.Stop()
		select {
		case s.slots <- struct{}{}:
		case <-timer.C:
			return nil, s.nextTurn()
		case <-ctx.Done():
			return nil, s.nextTurn()
		}
	}
	if wait := s.paused(d); wait != nil { // found out while we waited
		<-s.slots
		return nil, wait
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.next
	s.next++
	s.running[id] = s.now()
	return func() {
		s.mu.Lock()
		s.took = s.now().Sub(s.running[id])
		delete(s.running, id)
		s.mu.Unlock()
		<-s.slots
	}, nil
}

// patience is how much longer to wait for the work in progress.
func (s *server) patience() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(serverPatience-s.longest(), 0)
}

// longest returns the age of the oldest work in progress.
func (s *server) longest() time.Duration {
	var d time.Duration
	for _, start := range s.running {
		d = max(d, s.now().Sub(start))
	}
	return d
}

// nextTurn spreads the jobs that are put off, so that one comes back about when a slot is free. It is a
// little early, because an idle slot costs more than a job that has to wait again.
func (s *server) nextTurn() *notNow {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.turn.Before(now) {
		s.turn = now
	}
	s.turn = s.turn.Add(max(s.took, s.longest()) / (serverSlots + 1))
	if last := now.Add(maxTurn); s.turn.After(last) {
		s.turn = last
	}
	return &notNow{"waiting for earlier deliveries to the same server, which is slow", s.turn}
}

// paused tells d to wait if there is a pause. A failure says nothing about settings that were changed after
// the request began, even if they look the same: whoever changed them may have repaired the server.
func (s *server) paused(d *domain.Destination) *notNow {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range []uuid.UUID{wholeHost, d.ID} {
		if p := s.pauses[id]; p != nil && s.now().Before(p.until) && !d.UpdatedAt.After(p.since) {
			return &notNow{"waiting because other deliveries to the same server failed a moment ago", p.until}
		}
	}
	return nil
}

// note learns from the result of a request to d that began at start.
func (s *server) note(d *domain.Destination, start time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	down := vaultclient.Down(err)
	if !down {
		s.end(wholeHost, start)
	}
	switch {
	case down:
		s.pause(wholeHost, start)
	case vaultclient.Unavailable(err):
		s.pause(d.ID, start)
	default:
		s.end(d.ID, start)
	}
}

// pause starts one, or makes it longer if an attempt after the last one failed again.
func (s *server) pause(id uuid.UUID, start time.Time) {
	p := s.pauses[id]
	if p == nil {
		p = &pause{length: minPause / 2}
		s.pauses[id] = p
	}
	if !start.Before(p.until) {
		p.length = min(2*p.length, maxPause)
	}
	if start.After(p.since) {
		p.since = start
	}
	p.until = s.now().Add(p.length)
}

// end removes a pause unless it is due to a later request.
func (s *server) end(id uuid.UUID, start time.Time) {
	if p := s.pauses[id]; p != nil && !start.Before(p.since) {
		delete(s.pauses, id)
	}
}

// client is one destination. Use it only between server.enter and leave.
type client struct {
	destination *domain.Destination
	dest        port.Destination
	server      *server
}

func (c *client) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	start := c.server.now()
	st, err := c.dest.Deliver(ctx, req)
	c.server.note(c.destination, start, err)
	return st, err
}

func (c *client) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	start := c.server.now()
	st, err := c.dest.Inspect(ctx, path)
	c.server.note(c.destination, start, err)
	return st, err
}

// login is everything that decides which login a destination uses. It is comparable.
type login struct {
	method, address, namespace, mount, roleID, secret, ca string
}

// loginOf returns the destination's login and its KV mount.
func loginOf(d *domain.Destination) (login, string, error) {
	if d.Type != domain.DestinationVaultKV {
		return login{}, "", fmt.Errorf("destination type %q is not supported", d.Type)
	}
	var c domain.VaultKVConfig
	if err := json.Unmarshal(d.Config, &c); err != nil {
		return login{}, "", errors.New("the destination's settings cannot be read")
	}
	l := login{
		method: c.Auth.Method, address: serverAddress(c.Address), namespace: strings.Trim(strings.TrimSpace(c.Namespace), "/"),
		secret: strings.TrimSpace(d.Secrets[domain.SecretVaultToken]), ca: c.CAPEM,
	}
	if c.Auth.Method == "approle" {
		l.mount, l.roleID = strings.Trim(strings.TrimSpace(c.Auth.Mount), "/"), strings.TrimSpace(c.Auth.RoleID)
		l.secret = strings.TrimSpace(d.Secrets[domain.SecretVaultSecretID])
		if l.mount == "" {
			l.mount = "approle"
		}
	}
	return l, c.Mount, nil
}

// serverAddress writes equal addresses in the same way.
func serverAddress(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return s
	}
	u.Scheme, u.Host, u.Path = strings.ToLower(u.Scheme), strings.ToLower(u.Host), strings.TrimRight(u.Path, "/")
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		u.Host = strings.TrimSuffix(u.Host, ":"+port)
	}
	return u.String()
}

func openVault(l login, allowHTTP bool, gate loginGate) (connection, error) {
	cfg := vaultclient.Config{Address: l.address, Namespace: l.namespace, CACertPEM: []byte(l.ca), AllowHTTP: allowHTTP}
	if l.method == "approle" {
		cfg.AppRole = &vaultclient.AppRole{Mount: l.mount, RoleID: l.roleID, SecretID: l.secret}
		cfg.LoginGate = gate
	} else {
		cfg.Token = l.secret
	}
	vc, err := vaultclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return func(mount string) (port.Destination, error) {
		kv, err := storage.NewVaultKV(vc, mount)
		if err != nil {
			return nil, err
		}
		return instrument.Destination(domain.DestinationVaultKV, kv), nil
	}, nil
}
