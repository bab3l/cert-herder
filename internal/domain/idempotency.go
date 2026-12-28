package domain

import (
	"time"

	"github.com/google/uuid"
)

const (
	// RequestKept is how long an idempotency key is remembered.
	RequestKept = 24 * time.Hour
	// RequestsKept is the most that is kept for one credential, in bytes of encrypted text.
	RequestsKept = 32 << 20
	// RequestLease is how long one attempt has the request to itself. Few take longer, but signing a CSR can, if the CA
	// is slow. If a repeat takes over then, the ObjectID keeps it from making a second object, and the certificate's
	// lock from having a second certificate signed.
	RequestLease = 2 * time.Minute
)

// IdempotentRequest is a request that its sender may repeat, and that then has the same effect as one.
type IdempotentRequest struct {
	CredentialID uuid.UUID // of the sender
	Key          string    // chosen by the sender
	Digest       []byte    // of everything that makes the request what it is
	// APIKey is for the case that the request creates one.
	APIKey string
}

// RequestClaim says what to do about an [IdempotentRequest]: return the answer it has, or else create the object.
type RequestClaim struct {
	ID     uuid.UUID
	Holder string // this attempt
	Digest []byte
	// ObjectID is for the object to create. All attempts have the same, so the database refuses a second object. If
	// the request turns out to be about an object that was there already, it is that one's.
	ObjectID uuid.UUID
	// APIKey is that of the first attempt.
	APIKey string
	// Resumed means that an earlier attempt did not get to the end, so the object may exist.
	Resumed bool
	Answer  *StoredAnswer
}

// StoredAnswer is an HTTP response.
type StoredAnswer struct {
	Status int                 `json:"status"`
	Header map[string][]string `json:"header"`
	Body   []byte              `json:"body"`
}
