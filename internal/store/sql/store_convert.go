package sqlstore

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Parse(time.RFC3339, s)
	}
	return t, nil
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func certFromSQLite(r sqlitec.CertRequest) (domain.CertRequest, error) {
	return certFromSQLRow(r.ID, r.Name, r.ProviderKind, r.AcmeProvider, r.CustomAcmeUrl, r.ChallengeType,
		r.Status, r.DomainsJson, r.MetadataJson, r.CreatedAt, r.UpdatedAt)
}

func certFromPG(r pgc.CertRequest) (domain.CertRequest, error) {
	return certFromSQLRow(r.ID, r.Name, r.ProviderKind, r.AcmeProvider, r.CustomAcmeUrl, r.ChallengeType,
		r.Status, r.DomainsJson, r.MetadataJson, r.CreatedAt, r.UpdatedAt)
}

func certFromSQLRow(idStr, name, pk string, acme, custom, chal sql.NullString, status, domainsJSON string, metaJSON sql.NullString, createdStr, updatedStr string) (domain.CertRequest, error) {
	var r domain.CertRequest
	id, err := uuid.Parse(idStr)
	if err != nil {
		return r, err
	}
	r.ID = id
	r.Name = name
	r.ProviderKind = domain.ProviderKind(pk)
	if acme.Valid {
		r.ACMEProvider = domain.ACMEProviderName(acme.String)
	}
	if custom.Valid {
		r.CustomACMEURL = custom.String
	}
	if chal.Valid {
		r.ChallengeType = domain.ChallengeType(chal.String)
	}
	r.Status = domain.CertRequestStatus(status)
	if err := json.Unmarshal([]byte(domainsJSON), &r.Domains); err != nil {
		return r, err
	}
	if metaJSON.Valid && metaJSON.String != "" {
		r.Metadata = map[string]string{}
		if err := json.Unmarshal([]byte(metaJSON.String), &r.Metadata); err != nil {
			return r, err
		}
	}
	r.CreatedAt, err = parseTime(createdStr)
	if err != nil {
		return r, err
	}
	r.UpdatedAt, err = parseTime(updatedStr)
	return r, err
}

func auditFromSQLite(e sqlitec.AuditEvent) (domain.AuditEvent, error) {
	return auditFromSQL(e.ID, e.Actor, e.Action, e.ResourceType, e.ResourceID, e.DetailsJson, e.CreatedAt)
}

func auditFromPG(e pgc.AuditEvent) (domain.AuditEvent, error) {
	return auditFromSQL(e.ID, e.Actor, e.Action, e.ResourceType, e.ResourceID, e.DetailsJson, e.CreatedAt)
}

func auditFromSQL(idStr, actor, act, resType, resID string, details sql.NullString, createdStr string) (domain.AuditEvent, error) {
	var ev domain.AuditEvent
	id, err := uuid.Parse(idStr)
	if err != nil {
		return ev, err
	}
	ev.ID = id
	ev.Actor = actor
	ev.Action = domain.AuditAction(act)
	ev.ResourceType = resType
	ev.ResourceID = resID
	if details.Valid && details.String != "" {
		ev.Details = map[string]string{}
		if err := json.Unmarshal([]byte(details.String), &ev.Details); err != nil {
			return ev, err
		}
	}
	ev.CreatedAt, err = parseTime(createdStr)
	return ev, err
}

func domainAPIKeyFromList(id, name, kid, exp string, rev sql.NullString, created string) (domain.APIKey, error) {
	var k domain.APIKey
	uid, err := uuid.Parse(id)
	if err != nil {
		return k, err
	}
	k.ID = uid
	k.Name = name
	k.KeyID = kid
	k.ExpiresAt, err = parseTime(exp)
	if err != nil {
		return k, err
	}
	k.CreatedAt, err = parseTime(created)
	if err != nil {
		return k, err
	}
	if rev.Valid && rev.String != "" {
		t, err := parseTime(rev.String)
		if err != nil {
			return k, err
		}
		k.RevokedAt = &t
	}
	return k, nil
}
