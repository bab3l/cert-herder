package port

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
)

var (
	// ErrNotFound means the tenant has no such object. Reads of one object return nil instead.
	ErrNotFound = errors.New("not found")
	// ErrExists means another object already has the name, or another unique value.
	ErrExists = errors.New("already exists")
	// ErrInUse means other objects still depend on the one being deleted or changed.
	ErrInUse = errors.New("still in use")
	// ErrNeedsForce is an [ErrInUse] that force overrides.
	ErrNeedsForce = fmt.Errorf("%w", ErrInUse)
	// ErrChanged means an object was changed or deleted after it was read, so an update based on the
	// old state was refused.
	ErrChanged = errors.New("changed by someone else in the meantime; read it again and retry")
	// ErrBadReference means an object refers to one that the tenant does not have.
	ErrBadReference = errors.New("refers to an object that does not exist")
	// ErrRevoked means the certificate was revoked, and nobody has asked for a new one since.
	ErrRevoked = errors.New("the certificate is revoked")
	// ErrLockLost means the work took too long to renew the certificate's issuance lock, so that another worker may do it now.
	ErrLockLost = errors.New("lost the certificate's issuance lock; another worker may have taken over")
	// ErrCompromisedKey means others may have the private key.
	ErrCompromisedKey = errors.New("others may have this private key; make a new one")
	// ErrInvalidCredential means the key is malformed, unknown, expired or revoked.
	ErrInvalidCredential = errors.New("invalid API key")
	// ErrRequestRunning means another attempt at a request has not ended.
	ErrRequestRunning = errors.New("the first request with this Idempotency-Key is still running; repeat it in a moment")
	// ErrOtherRequest means that the idempotency key belongs to another request.
	ErrOtherRequest = errors.New("this Idempotency-Key was used for a different request")
)

// Stores gives access to data one tenant at a time.
type Stores interface {
	// Tenant returns the data of one tenant. Take the ID from the authenticated caller or from
	// stored data, never from request data.
	Tenant(id domain.TenantID) TenantStore
}

// TenantStore is all data belonging to one tenant. Its methods cannot see or change other tenants'.
//
// Methods that get one object return nil without an error if there is none. Create methods fill in
// the ID, times and revision. Update methods return [ErrChanged] unless the object still has the
// revision given.
type TenantStore interface {
	// TenantID says which tenant the store is for.
	TenantID() domain.TenantID
	CertificateRepository
	JobQueue
	ACMEAccountRepository
	CSRStore
	ImportRepository
	CredentialRepository
	RequestRepository
	InventoryRepository
	DeliveryRepository
	CARepository
	// HTTP01Tokens returns the token store to give to this tenant's issuers.
	HTTP01Tokens() HTTP01TokenStore
}

// RevocationRequest names a certificate's version, or a certificate that a built-in CA signed.
type RevocationRequest struct {
	CertificateID uuid.UUID
	VersionID     *uuid.UUID                // nil for the newest
	Issued        *domain.IssuedCertificate // in place of the two above
	Reason        domain.RevocationReason
	At            time.Time
	RequestedBy   string // for the jobs that repeat it
	// Check may refuse, before anything has changed. sameKey is whether the newest version is revoked too. It must
	// not use the store. It is not called for Issued.
	Check func(version, newest *domain.CertificateVersion, sameKey bool) error
}

// CertificateRepository persists certificates and their versions.
type CertificateRepository interface {
	ListCertificates(ctx context.Context) ([]domain.Certificate, error)
	GetCertificate(ctx context.Context, id uuid.UUID) (*domain.Certificate, error)
	CreateCertificate(ctx context.Context, c *domain.Certificate) error
	// UpdateCertificate stores everything except the status, source and renewal state.
	UpdateCertificate(ctx context.Context, c *domain.Certificate) error
	// DeleteCertificate also deletes versions, keys, deliveries and waiting jobs. It returns
	// [ErrJobRunning] while a job is working on the certificate.
	DeleteCertificate(ctx context.Context, id uuid.UUID) error
	CertificateStats(ctx context.Context) (domain.CertificateStatsSnapshot, error)
	// CertificateOverviews returns all certificates by name, or only the one with the given ID.
	CertificateOverviews(ctx context.Context, id *uuid.UUID) ([]domain.CertificateOverview, error)

	// InsertCertificateVersion also sets the status issued. It returns [ErrRevoked] if the certificate is revoked,
	// unless v says to reopen it, or if a built-in CA revoked the new one already, [ErrCompromisedKey] for a key
	// that KeyCompromised reports, [ErrChanged] if the certificate's names are not the ordered ones any more, and
	// [ErrLockLost] if v names a lock that is not held any more.
	InsertCertificateVersion(ctx context.Context, v *domain.CertificateVersion) error
	// ListVersions returns the newest first.
	ListVersions(ctx context.Context, certificateID uuid.UUID) ([]domain.CertificateVersion, error)
	GetVersion(ctx context.Context, certificateID, versionID uuid.UUID) (*domain.CertificateVersion, error)
	GetLatestVersion(ctx context.Context, certificateID uuid.UUID) (*domain.CertificateVersion, error)
	// GetVersionKey decrypts a version's private key. It returns nil if there is none.
	GetVersionKey(ctx context.Context, certificateID, versionID uuid.UUID) ([]byte, error)
	// StartRevocation decides in one step what to revoke, before any CA is told: it marks the versions as pending,
	// records the key after key_compromise, and gives certificates whose newest version is concerned the status
	// revoked, without their waiting jobs. Versions that are stored before are in the result, and later ones are
	// refused by InsertCertificateVersion. It also queues a [domain.JobCertRevoke] for each version to revoke, for the
	// case that whoever asked cannot tell the CA; MarkVersionRevoked deletes it. It returns [ErrNotFound], or [ErrNotSupported] if no CA can be told.
	StartRevocation(ctx context.Context, r RevocationRequest) (*domain.Revocation, error)
	// PendingRevocation returns a version whose CA has not confirmed that it is revoked, or nil if there is none.
	PendingRevocation(ctx context.Context, versionID uuid.UUID) (*domain.CertificateVersion, error)
	// MarkVersionRevoked is for versions whose CA was told to revoke them. [CARepository.RevokeIssued] does it too.
	// A certificate whose newest version this is gets the status revoked, and its waiting jobs are deleted. After
	// key_compromise the key counts as exposed for all certificates. The time and reason of a version that was
	// marked before stay.
	MarkVersionRevoked(ctx context.Context, fingerprint string, reason domain.RevocationReason, at time.Time) error
	// KeyCompromised reports whether a certificate with the key was revoked for key_compromise.
	KeyCompromised(ctx context.Context, publicKeyHash string) (bool, error)
	// RecordKeyRead remembers that the key of a version was given out.
	RecordKeyRead(ctx context.Context, certificateID, versionID uuid.UUID, at time.Time) error
	// Collections returns that of each certificate with a version, or only of the one with the given ID.
	Collections(ctx context.Context, id *uuid.UUID) (map[uuid.UUID]domain.Collection, error)
	// SetVersionRenewAfter stores the CA's advice, or nil for none, and when to ask again.
	SetVersionRenewAfter(ctx context.Context, versionID uuid.UUID, at, checkAgainAt *time.Time) error

	// ClaimRenewal takes the certificate's issuance lock; false means another worker holds it. The lock's value is
	// startedAt, and it is free once that is before the staleBefore of whoever wants it. The holder is known by the
	// fraction of a second in the value, so each must choose another at random, and keep it when extending the lock.
	// The methods below accept any value that the holder has used.
	ClaimRenewal(ctx context.Context, id uuid.UUID, startedAt, staleBefore time.Time) (bool, error)
	// ExtendRenewal gives a held lock a later value; false means it was lost.
	ExtendRenewal(ctx context.Context, id uuid.UUID, lock time.Time, to time.Time) (bool, error)
	// StartRenewal sets the status renewing, and the retry state that applies if the work never finishes. It
	// returns [ErrRevoked] instead of ending the status revoked, and [ErrLockLost].
	StartRenewal(ctx context.Context, id uuid.UUID, lock time.Time, failures int, nextAttempt *time.Time) error
	// UncountRenewal corrects what StartRenewal stored, if the work was interrupted on purpose: it may be repeated at once.
	UncountRenewal(ctx context.Context, id uuid.UUID, lock time.Time, failures int) error
	// FinishRenewal releases the lock and stores retry state and, unless it is empty, the status. It does nothing if
	// the lock was lost, and never ends the status revoked.
	FinishRenewal(ctx context.Context, id uuid.UUID, lock time.Time, status domain.CertificateStatus, failures int, nextAttempt *time.Time) error
}

// InventoryRepository persists what certificates are made from and delivered to. Deleting an object
// that others refer to returns [ErrInUse], and so does changing a consumer's name or a destination's
// path template while certificates have delivery paths made from it.
type InventoryRepository interface {
	ListConsumers(ctx context.Context) ([]domain.Consumer, error)
	GetConsumer(ctx context.Context, id uuid.UUID) (*domain.Consumer, error)
	CreateConsumer(ctx context.Context, c *domain.Consumer) error
	UpdateConsumer(ctx context.Context, c *domain.Consumer) error
	DeleteConsumer(ctx context.Context, id uuid.UUID) error

	ListProfiles(ctx context.Context) ([]domain.Profile, error)
	GetProfile(ctx context.Context, id uuid.UUID) (*domain.Profile, error)
	CreateProfile(ctx context.Context, p *domain.Profile) error
	UpdateProfile(ctx context.Context, p *domain.Profile) error
	DeleteProfile(ctx context.Context, id uuid.UUID) error

	// Issuers and destinations are returned with their secrets decrypted.
	ListIssuers(ctx context.Context) ([]domain.Issuer, error)
	GetIssuer(ctx context.Context, id uuid.UUID) (*domain.Issuer, error)
	CreateIssuer(ctx context.Context, i *domain.Issuer) error
	UpdateIssuer(ctx context.Context, i *domain.Issuer) error
	// DeleteIssuer returns [ErrNeedsForce], unless forced, if versions from an internal CA could not be revoked any more.
	DeleteIssuer(ctx context.Context, id uuid.UUID, force bool) error

	ListDestinations(ctx context.Context) ([]domain.Destination, error)
	GetDestination(ctx context.Context, id uuid.UUID) (*domain.Destination, error)
	CreateDestination(ctx context.Context, d *domain.Destination) error
	UpdateDestination(ctx context.Context, d *domain.Destination) error
	DeleteDestination(ctx context.Context, id uuid.UUID) error

	ListDNSZones(ctx context.Context) ([]domain.DNSZone, error)
	GetDNSZone(ctx context.Context, id uuid.UUID) (*domain.DNSZone, error)
	CreateDNSZone(ctx context.Context, z *domain.DNSZone) error
	UpdateDNSZone(ctx context.Context, z *domain.DNSZone) error
	DeleteDNSZone(ctx context.Context, id uuid.UUID) error
}

// DeliveryRepository persists the state of certificate versions at destinations.
type DeliveryRepository interface {
	// SaveDelivery creates or replaces the delivery of d.VersionID to d.DestinationID. Those of older
	// versions become superseded, except that one still in place stays delivered until a newer one is.
	SaveDelivery(ctx context.Context, d *domain.Delivery) error
	// ListDeliveries returns those of every version of a certificate, newest first.
	ListDeliveries(ctx context.Context, certificateID uuid.UUID) ([]domain.Delivery, error)
	// ListDeliveryTargets returns every place where the certificate should be.
	ListDeliveryTargets(ctx context.Context, certificateID uuid.UUID) ([]domain.DeliveryTarget, error)
	// DeliverySummaries returns one entry for each certificate and destination, or only those of one
	// certificate. What has not been attempted is pending.
	DeliverySummaries(ctx context.Context, certificateID *uuid.UUID) ([]domain.DeliverySummary, error)
	// DestinationPath returns the path of any certificate at the destination, or "" if there is none.
	DestinationPath(ctx context.Context, destinationID uuid.UUID) (string, error)
	// ReserveLogin stores a, unless allow objects to it. allow gets the earlier attempts at a.Role, newest
	// first, and must not use the store. Only one reservation of a tenant runs at a time.
	ReserveLogin(ctx context.Context, a *domain.LoginAttempt, allow func(earlier []domain.LoginAttempt) error) error
	// ListLoginAttempts returns those of all roles, newest first.
	ListLoginAttempts(ctx context.Context) ([]domain.LoginAttempt, error)
	// ListLoginJobs returns the unfinished jobs that wait for a login to work again.
	ListLoginJobs(ctx context.Context) ([]domain.Job, error)
	// LoginRefused completes a reserved attempt.
	LoginRefused(ctx context.Context, id uuid.UUID, reason string, at time.Time) error
	// LoginEnded removes an attempt that was not refused. If it was accepted, refused and unanswered attempts with
	// credentials that share a part with it go too, others at the role are forgiven, and
	// its destinations' jobs that wait to log in run at once.
	LoginEnded(ctx context.Context, a *domain.LoginAttempt, accepted bool) error
}

// ACMEAccountRepository stores encrypted ACME account private keys per CA directory (+ optional EAB kid).
type ACMEAccountRepository interface {
	GetACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string) (id uuid.UUID, enc []byte, err error)
	SaveACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string, enc []byte) error
}

// CredentialRepository persists a tenant's API credentials.
type CredentialRepository interface {
	// CreateCredential fills in the ID, key ID and creation time, and returns the key, which cannot
	// be read again.
	CreateCredential(ctx context.Context, c *domain.Credential) (key string, err error)
	// CreateCredentialWithKey is the same for a key from package apikey.
	CreateCredentialWithKey(ctx context.Context, c *domain.Credential, key string) error
	ListCredentials(ctx context.Context) ([]domain.Credential, error)
	// RevokeCredential returns [ErrNotFound] if the credential is already revoked.
	RevokeCredential(ctx context.Context, id uuid.UUID) error
	DeleteCredential(ctx context.Context, id uuid.UUID) error
}

// RequestRepository remembers the requests that have an idempotency key. What it stores is encrypted.
type RequestRepository interface {
	// ClaimRequest returns the answer if the request has one, and otherwise the right to work on it for
	// [domain.RequestLease]. It returns [ErrRequestRunning] while another attempt has that right, and
	// [ErrOtherRequest] if the key was used with another digest. A new key is refused with a [domain.InvalidError]
	// if the credential has [domain.RequestsKept] already.
	ClaimRequest(ctx context.Context, r domain.IdempotentRequest, now time.Time) (*domain.RequestClaim, error)
	// SetRequestObject stores the claim's ObjectID, which the caller has changed.
	SetRequestObject(ctx context.Context, c *domain.RequestClaim) error
	// AnswerRequest stores the answer for repeats. It returns [ErrNotFound] if another attempt took over.
	AnswerRequest(ctx context.Context, c *domain.RequestClaim, a domain.StoredAnswer) error
	// ReleaseRequest lets a repeat resume the request at once.
	ReleaseRequest(ctx context.Context, c *domain.RequestClaim) error
	// ForgetRequest is for a request that changed nothing.
	ForgetRequest(ctx context.Context, c *domain.RequestClaim) error
}

// CredentialValidator finds out who is calling.
type CredentialValidator interface {
	// ValidateCredential returns [ErrInvalidCredential] unless the key may be used now, or [bcryptgate.ErrBusy] if it
	// could not be checked.
	ValidateCredential(ctx context.Context, rawKey string) (*domain.Principal, error)
}

// TenantRepository manages tenants themselves.
type TenantRepository interface {
	GetTenant(ctx context.Context, id domain.TenantID) (*domain.Tenant, error)
	ListTenants(ctx context.Context) ([]domain.Tenant, error)
	// CreateTenant fills in the time, and the ID if there is none.
	CreateTenant(ctx context.Context, t *domain.Tenant) error
}

// AuditRepository records auditable events.
type AuditRepository interface {
	// Append does nothing if the tenant has an event with the ID already.
	Append(ctx context.Context, tenant domain.TenantID, ev *domain.AuditEvent) error
	// ListRecent returns the newest events first. Refused logins and API keys take up at most a quarter of them.
	ListRecent(ctx context.Context, tenant domain.TenantID, limit int) ([]domain.AuditEvent, error)
}

// SystemRepository reads across all tenants, for the scheduler and metrics.
type SystemRepository interface {
	// RepairAbandonedRenewals releases issuance locks taken before staleBefore. A certificate left in the
	// status "renewing" becomes issued if it has a version, and failed if not.
	RepairAbandonedRenewals(ctx context.Context, staleBefore time.Time) (int64, error)
	// ListRenewalCandidates leaves out, and logs, a certificate whose data cannot be read.
	ListRenewalCandidates(ctx context.Context) ([]domain.RenewalCandidate, error)
	// DeleteExpiredRequests deletes what [RequestRepository] need not remember any more.
	DeleteExpiredRequests(ctx context.Context, now time.Time) (int64, error)
	AllCertificateStats(ctx context.Context) (domain.CertificateStatsSnapshot, error)
	// CountDeliveries covers the current versions of certificates that have one.
	CountDeliveries(ctx context.Context) ([]domain.DeliveryCount, error)
}

// DueDeliveries finds work for the delivery service across all tenants.
type DueDeliveries interface {
	// ListDueDeliveries returns up to limit certificates and destinations where the current version is not
	// delivered with the present settings or was last looked at before checkedBefore. It leaves out those
	// that have a job, whose last job failed after failedBefore, whose destination refuses the login, that
	// were rejected, or that drifted from what was delivered after repairBefore. It logs, and leaves out,
	// what cannot be read.
	ListDueDeliveries(ctx context.Context, checkedBefore, failedBefore, repairBefore time.Time, limit int) ([]domain.DueDelivery, error)
	// DeleteDeliveryChecks deletes the jobs of checks that succeeded before the given time.
	DeleteDeliveryChecks(ctx context.Context, before time.Time) error
}
