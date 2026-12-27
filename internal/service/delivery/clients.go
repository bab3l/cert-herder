package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

const (
	// clientIdle is how long an unused client keeps its login.
	clientIdle = time.Hour
	// downPause is how long a server that could not be reached is left alone. Otherwise each of its
	// certificates would hold a worker until the connection times out.
	downPause = 30 * time.Second
)

type clientKey struct {
	tenant      domain.TenantID
	destination uuid.UUID
}

// clients holds one client per destination, so that all deliveries there share one login.
type clients struct {
	open func(*domain.Destination) (port.Destination, error)
	now  func() time.Time
	mu   sync.Mutex
	list map[clientKey]*client
}

// get returns the client for the destination as it is configured in d.
func (c *clients) get(tenant domain.TenantID, d *domain.Destination) (*client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, now := clientKey{tenant, d.ID}, c.now()
	if cl := c.list[key]; cl != nil && cl.revision == d.Revision {
		cl.used = now
		return cl, nil
	}
	dest, err := c.open(d)
	if err != nil {
		return nil, err
	}
	if c.list == nil {
		c.list = map[clientKey]*client{}
	}
	cl := &client{dest: dest, now: c.now, revision: d.Revision, used: now}
	c.list[key] = cl
	return cl, nil
}

// prune drops the clients that nobody has used for a while, such as those of deleted destinations.
func (c *clients) prune() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for key, cl := range c.list {
		if now.Sub(cl.used) > clientIdle {
			delete(c.list, key)
		}
	}
}

type client struct {
	dest     port.Destination
	now      func() time.Time
	revision int64
	used     time.Time // guarded by clients.mu

	mu        sync.Mutex
	downUntil time.Time
	downErr   error
}

func (c *client) Deliver(ctx context.Context, req port.DeliveryRequest) (st port.DeliveryState, err error) {
	err = c.call(func() error { st, err = c.dest.Deliver(ctx, req); return err })
	return st, err
}

func (c *client) Inspect(ctx context.Context, path string) (st port.DeliveryState, err error) {
	err = c.call(func() error { st, err = c.dest.Inspect(ctx, path); return err })
	return st, err
}

func (c *client) call(f func() error) error {
	c.mu.Lock()
	down, err := c.now().Before(c.downUntil), c.downErr
	c.mu.Unlock()
	if down {
		return err
	}
	err = f()
	var unreachable *url.Error
	if errors.As(err, &unreachable) {
		c.mu.Lock()
		c.downUntil, c.downErr = c.now().Add(downPause), err
		c.mu.Unlock()
	}
	return err
}

func openVault(d *domain.Destination, allowHTTP bool) (port.Destination, error) {
	if d.Type != domain.DestinationVaultKV {
		return nil, fmt.Errorf("destination type %q is not supported", d.Type)
	}
	var c domain.VaultKVConfig
	if err := json.Unmarshal(d.Config, &c); err != nil {
		return nil, errors.New("the destination's settings cannot be read")
	}
	cfg := vaultclient.Config{Address: c.Address, Namespace: c.Namespace, CACertPEM: []byte(c.CAPEM), AllowHTTP: allowHTTP}
	if c.Auth.Method == "approle" {
		cfg.AppRole = &vaultclient.AppRole{Mount: c.Auth.Mount, RoleID: c.Auth.RoleID, SecretID: d.Secrets[domain.SecretVaultSecretID]}
	} else {
		cfg.Token = d.Secrets[domain.SecretVaultToken]
	}
	vc, err := vaultclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return storage.NewVaultKV(vc, c.Mount)
}
