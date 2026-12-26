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
		r.Status, r.DomainsJson, r.MetadataJson, r.CreatedAt, r.UpdatedAt,
		r.RenewalEnabled, r.SunsetAt, r.RenewalLeadSeconds, r.RenewalStartedAt, int(r.RenewalFailures), r.RenewalNextAttemptAt)
}

func certFromPG(r pgc.CertRequest) (domain.CertRequest, error) {
	return certFromSQLRow(r.ID, r.Name, r.ProviderKind, r.AcmeProvider, r.CustomAcmeUrl, r.ChallengeType,
		r.Status, r.DomainsJson, r.MetadataJson, r.CreatedAt, r.UpdatedAt,
		r.RenewalEnabled, r.SunsetAt, r.RenewalLeadSeconds, r.RenewalStartedAt, int(r.RenewalFailures), r.RenewalNextAttemptAt)
}

func certFromSQLRow(idStr, name, pk string, acme, custom, chal sql.NullString, status, domainsJSON string, metaJSON sql.NullString, createdStr, updatedStr string,
	renewalEnabled int64, sunset sql.NullString, lead sql.NullInt64, renewalStarted sql.NullString,
	failures int, nextAttempt sql.NullString,
) (domain.CertRequest, error) {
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
	r.RenewalEnabled = renewalEnabled != 0
	if sunset.Valid && sunset.String != "" {
		t, err := parseTime(sunset.String)
		if err != nil {
			return r, err
		}
		r.SunsetAt = &t
	}
	if lead.Valid {
		v := int(lead.Int64)
		r.RenewalLeadSeconds = &v
	}
	if renewalStarted.Valid && renewalStarted.String != "" {
		t, err := parseTime(renewalStarted.String)
		if err != nil {
			return r, err
		}
		r.RenewalStartedAt = &t
	}
	r.RenewalFailures = failures
	if nextAttempt.Valid && nextAttempt.String != "" {
		t, err := parseTime(nextAttempt.String)
		if err != nil {
			return r, err
		}
		r.RenewalNextAttemptAt = &t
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

func issuanceFromSQLite(i sqlitec.CertRequestIssuance) (domain.CertificateIssuance, error) {
	return issuanceFromRow(i.ID, i.RequestID, i.NotBefore, i.NotAfter,
		i.LeafPem, i.ChainPem, i.ProviderKind, i.AcmeProvider, i.CustomAcmeUrl, i.ChallengeType, i.CreatedAt)
}

func issuanceFromPG(i pgc.CertRequestIssuance) (domain.CertificateIssuance, error) {
	return issuanceFromRow(i.ID, i.RequestID, i.NotBefore, i.NotAfter,
		i.LeafPem, i.ChainPem, i.ProviderKind, i.AcmeProvider, i.CustomAcmeUrl, i.ChallengeType, i.CreatedAt)
}

// issuanceFromRow leaves PrivateKeyPEM empty; the store decrypts it separately.
func issuanceFromRow(idStr, reqID, nb, na, leaf, chain, pk string, acme, custom, chal sql.NullString, created string) (domain.CertificateIssuance, error) {
	var out domain.CertificateIssuance
	var err error
	out.ID, err = uuid.Parse(idStr)
	if err != nil {
		return out, err
	}
	out.RequestID, err = uuid.Parse(reqID)
	if err != nil {
		return out, err
	}
	out.NotBefore, err = parseTime(nb)
	if err != nil {
		return out, err
	}
	out.NotAfter, err = parseTime(na)
	if err != nil {
		return out, err
	}
	out.LeafPEM = []byte(leaf)
	out.ChainPEM = []byte(chain)
	out.ProviderKind = domain.ProviderKind(pk)
	if acme.Valid {
		out.ACMEProvider = domain.ACMEProviderName(acme.String)
	}
	if custom.Valid {
		out.CustomACMEURL = custom.String
	}
	if chal.Valid {
		out.ChallengeType = domain.ChallengeType(chal.String)
	}
	out.CreatedAt, err = parseTime(created)
	return out, err
}
