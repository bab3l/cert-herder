package domain

import (
	"time"

	"github.com/google/uuid"
)

// Role says what a caller may do. The permissions of each role are listed in package apiauth.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
	// RoleConsumer sees only the certificates of the consumer it is bound to.
	RoleConsumer Role = "consumer"
)

// Credential is a stored API key (never including the secret).
type Credential struct {
	ID         uuid.UUID
	Name       string
	KeyID      string
	Role       Role
	ConsumerID *uuid.UUID // set only for RoleConsumer
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	CreatedAt  time.Time
}

// Validate checks a credential that is about to be created.
func (c *Credential) Validate(now time.Time) error {
	if err := checkLabel("name", c.Name); err != nil {
		return err
	}
	switch c.Role {
	case RoleAdmin, RoleOperator, RoleViewer:
		if c.ConsumerID != nil {
			return invalidf("consumer_id is only for the consumer role")
		}
	case RoleConsumer:
		if c.ConsumerID == nil {
			return invalidf("consumer_id is required for the consumer role")
		}
	default:
		return invalidf("role must be admin, operator, viewer or consumer")
	}
	if err := CheckTime("expires_at", &c.ExpiresAt); err != nil {
		return err
	}
	if !c.ExpiresAt.After(now) {
		return invalidf("expires_at must be in the future")
	}
	return nil
}

// Principal is an authenticated caller.
type Principal struct {
	TenantID     TenantID
	CredentialID uuid.UUID // the zero UUID for someone who logged in to the web interface
	Role         Role
	ConsumerID   *uuid.UUID // set only for RoleConsumer
	Actor        string     // name used in the audit log
}
