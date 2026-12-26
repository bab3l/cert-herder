package domain

import "time"

// TenantID identifies an isolation boundary. It always comes from the authenticated caller or from
// stored data, never from request data.
type TenantID string

// DefaultTenant always exists. It owns everything stored before there were tenants, and its
// administrators manage the other tenants.
const DefaultTenant TenantID = "default"

// Tenant is a separate set of data with its own encryption key.
type Tenant struct {
	ID        TenantID
	Name      string
	CreatedAt time.Time // zero for the default tenant
}
