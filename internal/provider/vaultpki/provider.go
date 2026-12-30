// Package vaultpki signs certificates with the PKI secrets engine of HashiCorp Vault or OpenBao. cert-herder
// never holds the CA key.
package vaultpki

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/vaultclient"
	"github.com/bab3l/cert-herder/internal/vaultlogin"
)

const (
	// clientIdle is how long an unused client keeps its login.
	clientIdle = time.Hour
	// downPause is how long a server that does not answer is left alone, so that its certificates do not each hold
	// a worker until the request times out. Then one request may try.
	downPause = 30 * time.Second
)

var errPaused = errors.New("waiting because the Vault server did not answer a moment ago")

// Provider makes signers for Vault PKI issuers, and keeps the login of each.
type Provider struct {
	// Outgoing limits the addresses of servers. Set it before using the provider.
	Outgoing outgoing.Policy

	allowHTTP bool
	gate      vaultlogin.Gate

	mu      sync.Mutex // guards the maps and what they refer to
	clients map[clientKey]*shared
	down    map[serverKey]*pause
}

// clientKey is by issuer, which also keeps tenants apart.
type clientKey struct {
	issuer uuid.UUID
	login  vaultlogin.Login
}

// serverKey is what a tenant's issuers at one address have in common: if it does not answer, none of them can use it.
type serverKey struct {
	tenant domain.TenantID
	host   string
}

type shared struct {
	client *vaultclient.Client
	used   time.Time
}

type pause struct{ since, until time.Time }

// New returns a provider. wake, if set, is called after a login, because deliveries may have waited for it.
// allowHTTP permits servers without TLS, for development.
func New(now func() time.Time, wake func(), allowHTTP bool) *Provider {
	return &Provider{
		allowHTTP: allowHTTP, gate: vaultlogin.Gate{Now: now, Wake: wake},
		clients: map[clientKey]*shared{}, down: map[serverKey]*pause{},
	}
}

// Signer returns the signer for the issuer as it is configured now. store is that of the issuer's tenant, where
// logins are counted together with those of deliveries.
func (p *Provider) Signer(_ context.Context, store port.TenantStore, issuer *domain.Issuer) (port.Signer, error) {
	l, c, err := vaultlogin.OfIssuer(issuer)
	if err != nil {
		return nil, domain.InvalidError(err.Error())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.gate.Now()
	for key, s := range p.clients {
		if now.Sub(s.used) > clientIdle {
			delete(p.clients, key)
		}
	}
	key := clientKey{issuer.ID, l}
	s := p.clients[key]
	if s == nil {
		client, err := l.Client(p.allowHTTP, p.Outgoing, p.gate.For(store, slog.With("issuer_id", issuer.ID), l))
		if err != nil {
			return nil, domain.InvalidError(err.Error())
		}
		s = &shared{client: client}
		p.clients[key] = s
	}
	s.used = now
	// Pauses that ended long ago are forgotten, so that removed servers leave nothing behind.
	for k, d := range p.down {
		if now.Sub(d.until) > clientIdle {
			delete(p.down, k)
		}
	}
	host := l.Address
	if u, err := url.Parse(l.Address); err == nil {
		host = u.Host + strings.TrimSuffix(u.Path, "/") // a proxy may have several servers behind it
	}
	return &signer{provider: p, client: s.client, server: serverKey{store.TenantID(), host}, changed: issuer.UpdatedAt, mount: c.Mount, role: c.Role}, nil
}

// do is [vaultclient.Client.Do], but fails at once while the server is known not to answer.
func (s *signer) do(ctx context.Context, method, path string, body, out any) error {
	p := s.provider
	start := p.gate.Now()
	p.mu.Lock()
	// Whoever changed the issuer since may have repaired the server.
	if d := p.down[s.server]; d != nil && !s.changed.After(d.since) {
		if start.Before(d.until) {
			p.mu.Unlock()
			return errPaused
		}
		d.until = start.Add(downPause) // only this request tries
	}
	p.mu.Unlock()

	err := s.client.Do(ctx, method, path, body, out)

	// An answer, even that the server is sealed, costs little time.
	var answer *vaultclient.Error
	down := vaultclient.Down(err) && !errors.As(err, &answer) && s.client.Down(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if down {
		p.down[s.server] = &pause{since: start, until: p.gate.Now().Add(downPause)}
	} else if d := p.down[s.server]; d != nil && !start.Before(d.since) {
		delete(p.down, s.server)
	}
	return err
}
