package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	"github.com/cert-herder/cert-herder/internal/storage"
)

// resource serves create, list, get, update and delete for one kind of object T. In is the JSON form
// of what callers may set.
type resource[T, In any] struct {
	kind   string // as used in the audit log
	list   func(port.TenantStore, context.Context) ([]T, error)
	get    func(port.TenantStore, context.Context, uuid.UUID) (*T, error)
	create func(port.TenantStore, context.Context, *T) error
	update func(port.TenantStore, context.Context, *T) error
	remove func(port.TenantStore, context.Context, uuid.UUID) error
	// destroy, if set, is remove for ?force=true.
	destroy func(port.TenantStore, context.Context, uuid.UUID) error
	// input returns the object's current settings, over which an update is decoded.
	input func(*T) (In, error)
	// apply validates the settings and copies them to the object.
	apply func(In, *T, bool) error
	// meta returns the fields that every object has.
	meta func(*T) (id uuid.UUID, name string, created, updated time.Time)
	// setID gives a new object its ID.
	setID func(*T, uuid.UUID)
	// nameParam is the query parameter that filters by name, or empty for "name".
	nameParam string
	// revisions returns the one sent with an update, and the object's; see checkRevision.
	revisions func(In, *T) (sent, read int64)
	// secrets is nil if the object has none.
	secrets func(*T) domain.Secrets
	// mayWrite, if set, can refuse to create or change an object.
	mayWrite func(*call) error
	// param is the path parameter with the object's ID, or empty for "id".
	param string
	// updated, if set, runs after an update was stored.
	updated func(*Handlers)
	// loginErrors, if set, returns a function that says why an object's credentials were refused, or "".
	loginErrors func(context.Context, port.TenantStore) (func(*T) string, error)
}

type inventoryDTO[In any] struct {
	ID       string `json:"id"`
	Settings In     `json:"-"`
	// SecretsSet says which secrets are stored; their values are never returned.
	SecretsSet map[string]bool `json:"secrets_set,omitempty"`
	LoginError string          `json:"login_error,omitempty"`
	CreatedAt  string          `json:"created_at"`
	UpdatedAt  string          `json:"updated_at"`
}

// MarshalJSON puts the settings next to the other fields.
func (d inventoryDTO[In]) MarshalJSON() ([]byte, error) {
	type plain inventoryDTO[In]
	out := map[string]json.RawMessage{}
	for _, v := range []any{d.Settings, plain(d)} {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, err
		}
	}
	return json.Marshal(out)
}

func (rs *resource[T, In]) routes(h *Handlers, path string) []route {
	return []route{
		{"GET", path, apiauth.InventoryRead, rs.handleList},
		{"POST", path, apiauth.InventoryWrite, h.once(func(c *call) error { return rs.handleCreate(h, c) })},
		{"GET", path + "/{id}", apiauth.InventoryRead, rs.handleGet},
		{"PATCH", path + "/{id}", apiauth.InventoryWrite, func(c *call) error { return rs.handleUpdate(h, c) }},
		{"DELETE", path + "/{id}", apiauth.InventoryWrite, func(c *call) error { return rs.handleDelete(h, c) }},
	}
}

func (rs *resource[T, In]) dto(v *T) (inventoryDTO[In], error) {
	id, _, created, updated := rs.meta(v)
	in, err := rs.input(v)
	d := inventoryDTO[In]{ID: id.String(), Settings: in, CreatedAt: formatTime(created), UpdatedAt: formatTime(updated)}
	if rs.secrets != nil {
		d.SecretsSet = map[string]bool{}
		for k := range rs.secrets(v) {
			d.SecretsSet[k] = true
		}
	}
	return d, err
}

// dtos is for all objects of a response, so that what they share is loaded once.
func (rs *resource[T, In]) dtos(c *call, list []T) ([]inventoryDTO[In], error) {
	loginError := func(*T) string { return "" }
	if rs.loginErrors != nil && len(list) > 0 {
		var err error
		if loginError, err = rs.loginErrors(c.Context(), c.store); err != nil {
			return nil, err
		}
	}
	out := make([]inventoryDTO[In], len(list))
	for i := range list {
		var err error
		if out[i], err = rs.dto(&list[i]); err != nil {
			return nil, err
		}
		out[i].LoginError = loginError(&list[i])
	}
	return out, nil
}

func (rs *resource[T, In]) send(c *call, status int, v *T) error {
	d, err := rs.dtos(c, []T{*v})
	if err != nil {
		return err
	}
	return c.json(status, d[0])
}

func (rs *resource[T, In]) find(c *call) (*T, error) {
	id, err := c.id(cmp.Or(rs.param, "id"))
	if err != nil {
		return nil, err
	}
	v, err := rs.get(c.store, c.Context(), id)
	if err == nil && v == nil {
		err = apierr.ErrNotFound
	}
	return v, err
}

func (rs *resource[T, In]) log(h *Handlers, c *call, action string, v *T) {
	id, name, _, _ := rs.meta(v)
	details := map[string]string{"name": name}
	if c.onBehalfOf != "" {
		_ = h.Audit.Log(c.Context(), c.onBehalfOf, domain.AuditEvent{
			Actor: c.caller.Actor, Action: domain.AuditAction(rs.kind + "." + action), ResourceType: rs.kind, ResourceID: id.String(), Details: details,
		})
		if c.onBehalfOf == c.caller.TenantID {
			return
		}
		details = map[string]string{"name": name, "tenant_id": string(c.onBehalfOf)}
	}
	_ = h.audit(c, domain.AuditAction(rs.kind+"."+action), rs.kind, id.String(), details)
}

func (rs *resource[T, In]) handleList(c *call) error {
	list, err := rs.list(c.store, c.Context())
	if err != nil {
		return err
	}
	list = only(c, cmp.Or(rs.nameParam, "name"), list, func(v *T) string {
		_, name, _, _ := rs.meta(v)
		return name
	})
	if list, err = paged(c, list, func(v *T) string {
		id, name, _, _ := rs.meta(v)
		return byName(name, id)
	}); err != nil {
		return err
	}
	out, err := rs.dtos(c, list)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, out)
}

func (rs *resource[T, In]) handleGet(c *call) error {
	v, err := rs.find(c)
	if err != nil {
		return err
	}
	return rs.send(c, http.StatusOK, v)
}

func (rs *resource[T, In]) handleCreate(h *Handlers, c *call) error {
	var in In
	var v T
	if rs.mayWrite != nil {
		if err := rs.mayWrite(c); err != nil {
			return err
		}
	}
	if v, err := before(c, func(id uuid.UUID) (*T, error) { return rs.get(c.store, c.Context(), id) }); err != nil {
		return err
	} else if v != nil {
		return rs.send(c, http.StatusCreated, v)
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := rs.apply(in, &v, h.DevMode); err != nil {
		return err
	}
	rs.setID(&v, c.newID())
	if err := rs.create(c.store, c.Context(), &v); err != nil {
		return err
	}
	c.created()
	rs.log(h, c, "create", &v)
	return rs.send(c, http.StatusCreated, &v)
}

func (rs *resource[T, In]) handleUpdate(h *Handlers, c *call) error {
	v, err := rs.find(c)
	if err == nil && rs.mayWrite != nil {
		err = rs.mayWrite(c)
	}
	if err != nil {
		return err
	}
	in, err := rs.input(v)
	if err != nil {
		return err
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := checkRevision(rs.revisions(in, v)); err != nil {
		return err
	}
	if err := rs.apply(in, v, h.DevMode); err != nil {
		return err
	}
	if err := rs.update(c.store, c.Context(), v); err != nil {
		return err
	}
	rs.log(h, c, "update", v)
	if rs.updated != nil {
		rs.updated(h)
	}
	return rs.send(c, http.StatusOK, v)
}

func (rs *resource[T, In]) handleDelete(h *Handlers, c *call) error {
	v, err := rs.find(c)
	if err != nil {
		return err
	}
	id, _, _, _ := rs.meta(v)
	remove := rs.remove
	if rs.destroy != nil {
		force, err := c.force()
		if err != nil {
			return err
		}
		if force {
			remove = rs.destroy
		}
	}
	if err := remove(c.store, c.Context(), id); errors.Is(err, port.ErrNeedsForce) {
		return forceHint(err)
	} else if err != nil {
		return err
	}
	rs.log(h, c, "delete", v)
	return c.noContent()
}

// noNil makes an empty list appear as [] in JSON, and copies it.
func noNil[T any](s []T) []T { return append([]T{}, s...) }

func uniqueIDs(ids []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	return slices.DeleteFunc(ids, func(id uuid.UUID) bool {
		dup := seen[id]
		seen[id] = true
		return dup
	})
}

type consumerInput struct {
	Name         string      `json:"name"`
	NamePatterns []string    `json:"name_patterns"`
	ProfileIDs   []uuid.UUID `json:"profile_ids"`
	IssuerIDs    []uuid.UUID `json:"issuer_ids"`
	Revision     int64       `json:"revision"`
}

var consumers = &resource[domain.Consumer, consumerInput]{
	kind: "consumer",
	list: port.TenantStore.ListConsumers, get: port.TenantStore.GetConsumer,
	create: port.TenantStore.CreateConsumer, update: port.TenantStore.UpdateConsumer, remove: port.TenantStore.DeleteConsumer,
	input: func(c *domain.Consumer) (consumerInput, error) {
		return consumerInput{c.Name, noNil(c.NamePatterns), noNil(c.ProfileIDs), noNil(c.IssuerIDs), c.Revision}, nil
	},
	apply: func(in consumerInput, c *domain.Consumer, _ bool) error {
		c.Name, c.NamePatterns = in.Name, in.NamePatterns
		c.ProfileIDs, c.IssuerIDs = uniqueIDs(in.ProfileIDs), uniqueIDs(in.IssuerIDs)
		return c.Validate()
	},
	revisions: func(in consumerInput, c *domain.Consumer) (int64, int64) { return in.Revision, c.Revision },
	setID:     func(c *domain.Consumer, id uuid.UUID) { c.ID = id },
	meta: func(c *domain.Consumer) (uuid.UUID, string, time.Time, time.Time) {
		return c.ID, c.Name, c.CreatedAt, c.UpdatedAt
	},
}

type profileInput struct {
	Name               string       `json:"name"`
	Usage              domain.Usage `json:"usage"`
	KeyType            string       `json:"key_type"`
	LifetimeSeconds    *int         `json:"lifetime_seconds,omitempty"`
	RenewalLeadSeconds *int         `json:"renewal_lead_seconds,omitempty"`
	ReuseKey           bool         `json:"reuse_key"`
	NamePatterns       []string     `json:"name_patterns"`
	Revision           int64        `json:"revision"`
}

var profiles = &resource[domain.Profile, profileInput]{
	kind: "profile",
	list: port.TenantStore.ListProfiles, get: port.TenantStore.GetProfile,
	create: port.TenantStore.CreateProfile, update: port.TenantStore.UpdateProfile, remove: port.TenantStore.DeleteProfile,
	input: func(p *domain.Profile) (profileInput, error) {
		return profileInput{
			p.Name, p.Usage, p.KeyType, clonePtr(p.LifetimeSeconds), clonePtr(p.RenewalLeadSeconds), p.ReuseKey, noNil(p.NamePatterns), p.Revision,
		}, nil
	},
	apply: func(in profileInput, p *domain.Profile, _ bool) error {
		p.Name, p.Usage, p.KeyType, p.ReuseKey, p.NamePatterns = in.Name, in.Usage, in.KeyType, in.ReuseKey, in.NamePatterns
		p.LifetimeSeconds, p.RenewalLeadSeconds = in.LifetimeSeconds, in.RenewalLeadSeconds
		return p.Validate()
	},
	revisions: func(in profileInput, p *domain.Profile) (int64, int64) { return in.Revision, p.Revision },
	setID:     func(p *domain.Profile, id uuid.UUID) { p.ID = id },
	meta: func(p *domain.Profile) (uuid.UUID, string, time.Time, time.Time) {
		return p.ID, p.Name, p.CreatedAt, p.UpdatedAt
	},
}

// secretsInput is write-only: null or "" removes a secret, and those not sent are kept.
type secretsInput map[string]*string

func (in secretsInput) merge(old domain.Secrets) domain.Secrets {
	out := maps.Clone(old)
	if out == nil {
		out = domain.Secrets{}
	}
	for k, v := range in {
		if v == nil || *v == "" {
			delete(out, k)
		} else {
			out[k] = *v
		}
	}
	return out
}

type issuerInput struct {
	Name     string            `json:"name"`
	Type     domain.IssuerType `json:"type"`
	Config   json.RawMessage   `json:"config"` // see issuerTypes
	Secrets  secretsInput      `json:"secrets,omitempty"`
	Revision int64             `json:"revision"`
}

var issuers = &resource[domain.Issuer, issuerInput]{
	kind: "issuer",
	list: port.TenantStore.ListIssuers, get: port.TenantStore.GetIssuer,
	create: port.TenantStore.CreateIssuer, update: port.TenantStore.UpdateIssuer,
	remove: func(st port.TenantStore, ctx context.Context, id uuid.UUID) error {
		return st.DeleteIssuer(ctx, id, false)
	},
	destroy: func(st port.TenantStore, ctx context.Context, id uuid.UUID) error {
		return st.DeleteIssuer(ctx, id, true)
	},
	input: func(i *domain.Issuer) (issuerInput, error) {
		// Cloned, because decoding a patch over it would otherwise overwrite the stored configuration.
		return issuerInput{Name: i.Name, Type: i.Type, Config: bytes.Clone(i.Config), Revision: i.Revision}, nil
	},
	apply: func(in issuerInput, i *domain.Issuer, dev bool) error {
		if i.ID != uuid.Nil && in.Type != i.Type {
			return domain.InvalidError("type cannot be changed")
		}
		apply := issuerTypes[in.Type]
		if apply == nil {
			return domain.InvalidError("type must be one of " + strings.Join(issuerTypeNames(), ", "))
		}
		i.Name, i.Type = in.Name, in.Type
		return apply(i, in.Config, in.Secrets, dev)
	},
	revisions: func(in issuerInput, i *domain.Issuer) (int64, int64) { return in.Revision, i.Revision },
	setID:     func(i *domain.Issuer, id uuid.UUID) { i.ID = id },
	meta: func(i *domain.Issuer) (uuid.UUID, string, time.Time, time.Time) {
		return i.ID, i.Name, i.CreatedAt, i.UpdatedAt
	},
	secrets: func(i *domain.Issuer) domain.Secrets { return i.Secrets },
}

type destinationInput struct {
	Name     string                 `json:"name"`
	Type     domain.DestinationType `json:"type"`
	Config   domain.VaultKVConfig   `json:"config"`
	Secrets  secretsInput           `json:"secrets,omitempty"`
	Revision int64                  `json:"revision"`
}

func destinationSettings(d *domain.Destination) (destinationInput, error) {
	in := destinationInput{Name: d.Name, Type: d.Type, Revision: d.Revision}
	if len(d.Config) == 0 {
		return in, nil
	}
	return in, json.Unmarshal(d.Config, &in.Config)
}

var destinations = &resource[domain.Destination, destinationInput]{
	kind: "destination",
	list: port.TenantStore.ListDestinations, get: port.TenantStore.GetDestination,
	create: port.TenantStore.CreateDestination, update: port.TenantStore.UpdateDestination, remove: port.TenantStore.DeleteDestination,
	input: destinationSettings,
	apply: func(in destinationInput, d *domain.Destination, dev bool) error {
		old, err := destinationSettings(d)
		if err != nil {
			return err
		}
		if d.ID != uuid.Nil && in.Type != d.Type {
			return domain.InvalidError("type cannot be changed")
		}
		if err := storage.ValidatePathTemplate(in.Config.PathTemplate); err != nil {
			return domain.InvalidError(err.Error())
		}
		if in.Config.Address != old.Config.Address || in.Config.Auth.Method != old.Config.Auth.Method {
			// Otherwise pointing the destination elsewhere would reveal the stored secret there.
			d.Secrets = nil
		}
		d.Name, d.Type, d.Secrets = in.Name, in.Type, in.Secrets.merge(d.Secrets)
		return d.ValidateVaultKV(in.Config, dev)
	},
	revisions: func(in destinationInput, d *domain.Destination) (int64, int64) { return in.Revision, d.Revision },
	setID:     func(d *domain.Destination, id uuid.UUID) { d.ID = id },
	meta: func(d *domain.Destination) (uuid.UUID, string, time.Time, time.Time) {
		return d.ID, d.Name, d.CreatedAt, d.UpdatedAt
	},
	secrets:     func(d *domain.Destination) domain.Secrets { return d.Secrets },
	updated:     func(h *Handlers) { h.Delivery.DestinationChanged() },
	loginErrors: delivery.LoginErrors,
}

type zoneInput struct {
	Provider     string `json:"provider"`
	Domain       string `json:"domain"`
	HostedZoneID string `json:"hosted_zone_id"`
	Region       string `json:"region,omitempty"`
	RoleARN      string `json:"role_arn,omitempty"`
	Revision     int64  `json:"revision"`
}

var zones = &resource[domain.DNSZone, zoneInput]{
	kind: "dns_zone", mayWrite: ownZonesOnly, nameParam: "domain",
	list: port.TenantStore.ListDNSZones, get: port.TenantStore.GetDNSZone,
	create: port.TenantStore.CreateDNSZone, update: port.TenantStore.UpdateDNSZone, remove: port.TenantStore.DeleteDNSZone,
	input: func(z *domain.DNSZone) (zoneInput, error) {
		return zoneInput{z.Provider, z.Domain, z.HostedZoneID, z.Region, z.RoleARN, z.Revision}, nil
	},
	apply: func(in zoneInput, z *domain.DNSZone, _ bool) error {
		z.Provider, z.Domain, z.HostedZoneID, z.Region, z.RoleARN = in.Provider, in.Domain, in.HostedZoneID, in.Region, in.RoleARN
		return z.Validate()
	},
	revisions: func(in zoneInput, z *domain.DNSZone) (int64, int64) { return in.Revision, z.Revision },
	setID:     func(z *domain.DNSZone, id uuid.UUID) { z.ID = id },
	meta: func(z *domain.DNSZone) (uuid.UUID, string, time.Time, time.Time) {
		return z.ID, z.Domain, z.CreatedAt, z.UpdatedAt
	},
}
