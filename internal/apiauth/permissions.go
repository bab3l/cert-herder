package apiauth

import (
	"context"
	"slices"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// Permission is something a role may do. The zero value is granted to nobody, so a route that names
// no permission is closed.
type Permission int

const (
	_ Permission = iota
	// VersionRead is what every key may do.
	VersionRead
	// CertificatesRead covers certificates, their versions, deliveries and jobs, without private keys.
	CertificatesRead
	PrivateKeysRead
	CertificatesWrite
	// InventoryRead covers statistics, consumers, issuers, profiles, zones and destinations.
	InventoryRead
	InventoryWrite
	CredentialsManage
	// AuditRead covers the audit log, which names everyone who did something.
	AuditRead
	// CAManage covers the CAs of built-in issuers and their keys.
	CAManage
	// CSRSign is for having a CSR signed. CAs sign only for the certificate's own names.
	CSRSign
	// TenantsManage applies only in the default tenant.
	TenantsManage
)

// granted is the only place that says what each role may do. A consumer is further limited to its own
// certificates.
var granted = map[domain.Role][]Permission{
	domain.RoleAdmin: {
		VersionRead, CertificatesRead, PrivateKeysRead, CertificatesWrite, InventoryRead, InventoryWrite, CredentialsManage, AuditRead, TenantsManage,
		CAManage, CSRSign,
	},
	domain.RoleOperator: {VersionRead, CertificatesRead, CertificatesWrite, InventoryRead, CSRSign},
	domain.RoleViewer:   {VersionRead, CertificatesRead, InventoryRead},
	domain.RoleConsumer: {VersionRead, CertificatesRead, PrivateKeysRead, CSRSign},
}

// Authorize returns the caller if it has the permission.
func Authorize(ctx context.Context, perm Permission) (domain.Principal, error) {
	p, ok := auth.Principal(ctx)
	if !ok {
		return p, apierr.ErrUnauthenticated
	}
	if !slices.Contains(granted[p.Role], perm) {
		return p, apierr.ErrForbidden
	}
	if perm == TenantsManage && p.TenantID != domain.DefaultTenant {
		return p, apierr.ErrNotFound
	}
	return p, nil
}
