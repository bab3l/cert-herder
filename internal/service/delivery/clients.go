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
)

type clientKey struct {
	tenant domain.TenantID
	login  login
}

type serverKey struct {
	tenant domain.TenantID
	host   string
}

// connection is a login to a server.
type connection interface {
	// Destination returns the destination for one of the server's mounts.
	Destination(mount string) (port.Destination, error)
	// Down asks whether the server as a whole does not work.
	Down(ctx context.Context) bool
}

// clients holds one connection for each login, shared by all of a tenant's destinations that use it, and
// knows which destinations have to wait.
type clients struct {
	open func(domain.TenantID, login) (connection, error)
	now  func() time.Time

	mu      sync.Mutex // guards everything below, and what it refers to
	list    map[clientKey]*shared
	servers map[serverKey]*server
	// seen has the latest client of each destination.
	seen map[uuid.UUID]*client
}

type shared struct {
	connection
	mounts map[string]port.Destination
	used   time.Time
}

// server is what a tenant's destinations at one host have in common. The keys are destinations, or
// [wholeHost] for all of them together.
type server struct {
	running map[uuid.UUID]int
	pauses  map[uuid.UUID]*pause
}

var wholeHost = uuid.Nil

// pause keeps deliveries away. When it is over, one of them may try, and it ends if that works.
type pause struct {
	since  time.Time // when the request that failed last began
	until  time.Time
	length time.Duration
}

// client is one destination. Use it only between enter and leave.
type client struct {
	*clients
	destination *domain.Destination
	dest        port.Destination
	connection  connection
	server      *server
	used        time.Time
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
		c.list, c.servers, c.seen = map[clientKey]*shared{}, map[serverKey]*server{}, map[uuid.UUID]*client{}
	}
	key := clientKey{tenant, l}
	s := c.list[key]
	if s == nil {
		conn, err := c.open(tenant, l)
		if err != nil {
			return nil, err
		}
		s = &shared{connection: conn, mounts: map[string]port.Destination{}}
		c.list[key] = s
	}
	s.used = c.now()
	dest := s.mounts[mount]
	if dest == nil {
		if dest, err = s.Destination(mount); err != nil {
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
		srv = &server{running: map[uuid.UUID]int{}, pauses: map[uuid.UUID]*pause{}}
		c.servers[serverKey{tenant, host}] = srv
	}
	cl := &client{clients: c, destination: d, dest: dest, connection: s, server: srv, used: s.used}
	c.seen[d.ID] = cl
	return cl, nil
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
	inUse := map[*server]bool{}
	for id, cl := range c.seen {
		if now.Sub(cl.used) > clientIdle {
			delete(c.seen, id)
		} else {
			inUse[cl.server] = true
		}
	}
	for key, s := range c.servers {
		if !inUse[s] {
			delete(c.servers, key)
		}
	}
}

// held returns the destinations that have to wait, as they were configured when they were last used.
func (c *clients) held() []port.HeldDestination {
	c.mu.Lock()
	defer c.mu.Unlock()
	var list []port.HeldDestination
	for id, cl := range c.seen {
		if cl.wait() != nil {
			list = append(list, port.HeldDestination{ID: id, Revision: cl.destination.Revision})
		}
	}
	return list
}

var (
	errPaused = errors.New("waiting because other deliveries to the same server failed a moment ago")
	errBusy   = errors.New("waiting for other deliveries to the same server")
)

// wait says why the destination has to wait, if it does. The caller holds the lock.
func (c *client) wait() error {
	for _, id := range []uuid.UUID{wholeHost, c.destination.ID} {
		limit := serverSlots
		// A failure says nothing about settings that were changed after the request began, even if they look
		// the same: whoever changed them may have repaired the server.
		if p := c.server.pauses[id]; p != nil && !c.destination.UpdatedAt.After(p.since) {
			if c.now().Before(p.until) {
				return errPaused
			}
			limit = 1
		}
		if c.server.running[id] >= limit {
			return errBusy
		}
	}
	return nil
}

// enter takes a slot at the server, or says why there is none now. The caller must call leave.
func (c *client) enter() (leave func(), err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.wait(); err != nil {
		return nil, err
	}
	count := func(n int) {
		c.server.running[wholeHost] += n
		c.server.running[c.destination.ID] += n
	}
	count(1)
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		count(-1)
	}, nil
}

// note learns from the result of a request that began at start.
func (c *client) note(ctx context.Context, start time.Time, err error) {
	// One mount can fail in the same way as the whole server. An error that came as an answer costs little time, so
	// it need not keep others away, even if the server is sealed.
	var answer *vaultclient.Error
	down := vaultclient.Down(err) && !errors.As(err, &answer) && c.connection.Down(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case down:
		c.pause(wholeHost, start)
		return
	case vaultclient.Unavailable(err):
		c.pause(c.destination.ID, start)
	default:
		c.end(c.destination.ID, start)
	}
	c.end(wholeHost, start)
}

// pause starts one, or makes it longer if an attempt after the last one failed again.
func (c *client) pause(id uuid.UUID, start time.Time) {
	p := c.server.pauses[id]
	if p == nil {
		p = &pause{length: minPause / 2}
		c.server.pauses[id] = p
	}
	if !start.Before(p.until) {
		p.length = min(2*p.length, maxPause)
	}
	if start.After(p.since) {
		p.since = start
	}
	p.until = c.now().Add(p.length)
}

// end removes a pause unless it is due to a later request.
func (c *client) end(id uuid.UUID, start time.Time) {
	if p := c.server.pauses[id]; p != nil && !start.Before(p.since) {
		delete(c.server.pauses, id)
	}
}

func (c *client) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	start := c.now()
	st, err := c.dest.Deliver(ctx, req)
	c.note(ctx, start, err)
	return st, err
}

func (c *client) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	start := c.now()
	st, err := c.dest.Inspect(ctx, path)
	c.note(ctx, start, err)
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
	return vault{vc}, nil
}

type vault struct{ *vaultclient.Client }

func (v vault) Destination(mount string) (port.Destination, error) {
	kv, err := storage.NewVaultKV(v.Client, mount)
	if err != nil {
		return nil, err
	}
	return instrument.Destination(domain.DestinationVaultKV, kv), nil
}
