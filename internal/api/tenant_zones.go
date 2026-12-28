package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// The service's own AWS identity may be able to change zones and assume roles that belong to somebody
// else. So only administrators of the default tenant choose them, for every tenant.

// ownZonesOnly permits creating and changing zones at /dns-zones only in the default tenant.
func ownZonesOnly(c *call) error {
	if c.caller.TenantID == domain.DefaultTenant {
		return nil
	}
	return apierr.New(http.StatusForbidden, "forbidden",
		"DNS zones are created and changed by an administrator of the default tenant, at /tenants/{id}/dns-zones")
}

// tenantZones is zones for the paths below /tenants/{id}.
var tenantZones = func() *resource[domain.DNSZone, zoneInput] {
	z := *zones
	z.param, z.mayWrite = "zone_id", nil
	return &z
}()

func (h *Handlers) tenantZoneRoutes() []route {
	const list, one = "/tenants/{id}/dns-zones", "/tenants/{id}/dns-zones/{zone_id}"
	return []route{
		{"GET", list, apiauth.TenantsManage, h.inTenant(tenantZones.handleList)},
		{"POST", list, apiauth.TenantsManage, h.inTenant(h.once(func(c *call) error { return tenantZones.handleCreate(h, c) }))},
		{"GET", one, apiauth.TenantsManage, h.inTenant(tenantZones.handleGet)},
		{"PATCH", one, apiauth.TenantsManage, h.inTenant(func(c *call) error { return tenantZones.handleUpdate(h, c) })},
		{"DELETE", one, apiauth.TenantsManage, h.inTenant(func(c *call) error { return tenantZones.handleDelete(h, c) })},
	}
}

// inTenant runs a handler on the data of the tenant in the path. Use it only with
// [apiauth.TenantsManage], which only administrators of the default tenant have.
func (h *Handlers) inTenant(handle func(*call) error) func(*call) error {
	return func(c *call) error {
		t, err := h.Tenants.GetTenant(c.Context(), domain.TenantID(chi.URLParam(c.Request, "id")))
		if err != nil {
			return err
		}
		if t == nil {
			return apierr.ErrNotFound
		}
		in := *c
		in.store, in.onBehalfOf = h.Stores.Tenant(t.ID), t.ID
		return handle(&in)
	}
}
