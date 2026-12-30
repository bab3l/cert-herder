package vaultlogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/vaultclient"
)

// maxErrorLen is how much of a refusal is kept.
const maxErrorLen = 1000

// Login is everything that decides which login is used. It is comparable.
type Login struct {
	Method, Address, Namespace, Mount, RoleID, Secret, CA string
}

// New writes settings that mean the same in the same way.
func New(address, namespace, caPEM string, auth domain.VaultAuth, secrets domain.Secrets) Login {
	l := Login{
		Method: auth.Method, Address: serverAddress(address), Namespace: strings.Trim(strings.TrimSpace(namespace), "/"),
		Secret: strings.TrimSpace(secrets[domain.SecretVaultToken]), CA: caPEM,
	}
	if auth.Method == "approle" {
		l.Mount, l.RoleID = strings.Trim(strings.TrimSpace(auth.Mount), "/"), strings.TrimSpace(auth.RoleID)
		l.Secret = strings.TrimSpace(secrets[domain.SecretVaultSecretID])
		if l.Mount == "" {
			l.Mount = "approle"
		}
	}
	return l
}

// OfDestination returns the destination's login and its KV mount.
func OfDestination(d *domain.Destination) (Login, string, error) {
	if d.Type != domain.DestinationVaultKV {
		return Login{}, "", fmt.Errorf("destination type %q is not supported", d.Type)
	}
	var c domain.VaultKVConfig
	if err := json.Unmarshal(d.Config, &c); err != nil {
		return Login{}, "", errors.New("the destination's settings cannot be read")
	}
	return New(c.Address, c.Namespace, c.CAPEM, c.Auth, d.Secrets), c.Mount, nil
}

// OfIssuer returns the login of a Vault PKI issuer and its configuration.
func OfIssuer(i *domain.Issuer) (Login, domain.VaultPKIConfig, error) {
	if i.Type != domain.IssuerVaultPKI {
		return Login{}, domain.VaultPKIConfig{}, fmt.Errorf("issuer type %q is not supported", i.Type)
	}
	c, err := i.VaultPKIConfig()
	if err != nil {
		return Login{}, c, errors.New("the issuer's settings cannot be read")
	}
	if c.Mount == "" {
		c.Mount = domain.DefaultVaultPKIMount
	}
	return New(c.Address, c.Namespace, c.CAPEM, c.Auth, i.Secrets), c, nil
}

// serverAddress writes equal addresses in the same way.
func serverAddress(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return s
	}
	u.Scheme, u.Host, u.Path = strings.ToLower(u.Scheme), strings.ToLower(u.Host), strings.TrimRight(u.Path, "/")
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		u.Host = strings.TrimSuffix(u.Host, ":"+port)
	}
	return u.String()
}

// Client returns a client that logs in with l. The gate is used for AppRole logins only, which Vault counts.
func (l Login) Client(allowHTTP bool, policy outgoing.Policy, gate Func) (*vaultclient.Client, error) {
	cfg := vaultclient.Config{Address: l.Address, Namespace: l.Namespace, CACertPEM: []byte(l.CA), AllowHTTP: allowHTTP, Outgoing: policy}
	if l.Method == "approle" {
		cfg.AppRole = &vaultclient.AppRole{Mount: l.Mount, RoleID: l.RoleID, SecretID: l.Secret}
		cfg.LoginGate = gate
	} else {
		cfg.Token = l.Secret
	}
	return vaultclient.New(cfg)
}

// Role identifies the role that Vault would lock.
func (l Login) Role() uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(strings.Join([]string{l.Address, l.Namespace, l.Mount, l.RoleID}, "\n")))
}

// Use stands for one destination or issuer at one revision.
func Use(id uuid.UUID, revision int64) string {
	return id.String() + ":" + strconv.FormatInt(revision, 10)
}

// Credential returns the revisions of the destinations and issuers that use exactly this login, and one of
// their IDs. The revisions stand for the secret: when it is replaced, or someone asks for another attempt, they
// change.
func Credential(ctx context.Context, st port.TenantStore, l Login) (credential string, id uuid.UUID, err error) {
	destinations, err := st.ListDestinations(ctx)
	if err != nil {
		return "", uuid.Nil, err
	}
	issuers, err := st.ListIssuers(ctx)
	if err != nil {
		return "", uuid.Nil, err
	}
	var uses []string
	add := func(other Login, err error, used uuid.UUID, revision int64) {
		if err == nil && other.Role() == l.Role() && other.Secret == l.Secret {
			uses, id = append(uses, Use(used, revision)), used
		}
	}
	for i := range destinations {
		other, _, err := OfDestination(&destinations[i])
		add(other, err, destinations[i].ID, destinations[i].Revision)
	}
	for i := range issuers {
		other, _, err := OfIssuer(&issuers[i])
		add(other, err, issuers[i].ID, issuers[i].Revision)
	}
	slices.Sort(uses)
	return strings.Join(uses, ","), id, nil
}

// Covers reports whether the attempt used what everything in credential still has.
func Covers(attempt, credential string) bool {
	uses := strings.Split(attempt, ",")
	return !slices.ContainsFunc(strings.Split(credential, ","), func(u string) bool { return !slices.Contains(uses, u) })
}

// ErrorText makes an error from a server fit to store and show. Clients already keep secrets out of errors.
func ErrorText(err error) string {
	s := strings.TrimSuffix(err.Error(), ": "+port.ErrRejected.Error())
	if strings.Contains(s, "-----BEGIN") {
		return "the destination gave an error that cannot be shown"
	}
	if len(s) > maxErrorLen {
		s = s[:maxErrorLen]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}
