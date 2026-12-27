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

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

const (
	// clientIdle is how long an unused client keeps its login.
	clientIdle = time.Hour
	// downPause is how long a server that could not serve us is left alone. Otherwise each of its
	// certificates would hold a worker until the request times out.
	downPause = 30 * time.Second
	// serverSlots is how many of a tenant's certificates use one server at a time. It is half of what a
	// tenant can have, so that a slow server leaves room for the others.
	serverSlots = 2
	// serverPatience is how long the work in progress at a server may take before nothing waits for it.
	serverPatience = 3 * time.Second
)

// errBusy means that a server is slow and has enough to do.
var errBusy = errors.New("waiting for earlier deliveries to the same server, which is slow")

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
		srv = &server{now: c.now, slots: make(chan struct{}, serverSlots), running: map[int]time.Time{}}
		c.servers[serverKey{tenant, host}] = srv
	}
	srv.used = s.used
	return &client{dest: dest, server: srv}, nil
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

// resume ends the pauses of servers that could not serve us.
func (c *clients) resume() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.servers {
		s.mu.Lock()
		s.downUntil = time.Time{}
		s.mu.Unlock()
	}
}

// server is what a tenant's destinations at one address have in common.
type server struct {
	now   func() time.Time
	used  time.Time     // guarded by clients.mu
	slots chan struct{} // holds one item for each slot in use

	mu        sync.Mutex
	next      int
	running   map[int]time.Time // when the work in each slot began
	downUntil time.Time
	downErr   error
}

// enter waits for a slot, unless the server is slow or down. The caller must call leave.
func (s *server) enter(ctx context.Context) (leave func(), err error) {
	if err := s.down(); err != nil {
		return nil, err
	}
	timer := time.NewTimer(s.patience())
	defer timer.Stop()
	select {
	case s.slots <- struct{}{}:
	default:
		select {
		case s.slots <- struct{}{}:
		case <-timer.C:
			return nil, errBusy
		case <-ctx.Done():
			return nil, errBusy
		}
	}
	if err := s.down(); err != nil { // found out while we waited
		<-s.slots
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.next
	s.next++
	s.running[id] = s.now()
	return func() {
		s.mu.Lock()
		delete(s.running, id)
		s.mu.Unlock()
		<-s.slots
	}, nil
}

// patience is how much longer to wait for the work in progress.
func (s *server) patience() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, now := serverPatience, s.now()
	for _, start := range s.running {
		d = min(d, serverPatience-now.Sub(start))
	}
	return max(d, 0)
}

func (s *server) down() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().Before(s.downUntil) {
		return s.downErr
	}
	return nil
}

// note starts a pause if err is one that other requests would get too.
func (s *server) note(err error) {
	if !vaultclient.Unavailable(err) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.downUntil, s.downErr = s.now().Add(downPause), err
}

// client is one destination. Use it only between server.enter and leave.
type client struct {
	dest   port.Destination
	server *server
}

func (c *client) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	st, err := c.dest.Deliver(ctx, req)
	c.server.note(err)
	return st, err
}

func (c *client) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	st, err := c.dest.Inspect(ctx, path)
	c.server.note(err)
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
	return func(mount string) (port.Destination, error) { return storage.NewVaultKV(vc, mount) }, nil
}
