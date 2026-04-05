package domain

import (
	"time"

	"github.com/google/uuid"
)

// APIKey is stored metadata for an API credential (never includes the secret).
type APIKey struct {
	ID        uuid.UUID
	Name      string
	KeyID     string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// APIKeyPrincipal identifies a caller authenticated with an API key.
type APIKeyPrincipal struct {
	ID   uuid.UUID
	Name string
}
