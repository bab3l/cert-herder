package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/registration"

	cryptox "github.com/bab3l/cert-herder/internal/crypto"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/port"
)

const accountDoesNotExist = "urn:ietf:params:acme:error:accountDoesNotExist"

// accountID says which account to use.
type accountID struct {
	tenant    domain.TenantID
	directory string
	eabKeyID  string // empty without external account binding
}

// registering holds a lock for each account: a channel with one item while it is being registered. An EAB key
// may work only once, so of two first orders one must wait and use the other's account. Replicas do not wait
// for each other. There, the order that loses fails, and finds the stored account when it is tried again.
var registering sync.Map

func lockAccount(ctx context.Context, id accountID) (unlock func(), err error) {
	v, _ := registering.LoadOrStore(id, make(chan struct{}, 1))
	lock := v.(chan struct{})
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// connect returns a client for the stored account and the account's URL. It registers one if there is none,
// or only the one at the URL unknown, which the CA does not know.
func (i *Issuer) connect(ctx context.Context, client *http.Client, id accountID, unknown string) (*api.Core, string, error) {
	usable := func(u *legoUser) bool {
		return u != nil && u.registration != nil && u.registration.URI != "" && u.registration.URI != unknown
	}
	user, err := i.loadUser(ctx, id)
	if err != nil {
		return nil, "", ownError{err}
	}
	if !usable(user) {
		unlock, err := lockAccount(ctx, id)
		if err != nil {
			return nil, "", ownError{err}
		}
		defer unlock()
		if user, err = i.loadUser(ctx, id); err != nil {
			return nil, "", ownError{err}
		}
	}
	if usable(user) {
		core, err := api.New(client, i.UserAgent, id.directory, user.registration.URI, user.key)
		return core, user.registration.URI, err
	}
	if user == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		user = &legoUser{email: i.Email, key: key}
	}
	user.registration = nil
	core, err := api.New(client, i.UserAgent, id.directory, "", user.key)
	if err != nil {
		return nil, "", err
	}
	if err := i.register(ctx, core, user, id); err != nil {
		return nil, "", err
	}
	return core, user.registration.URI, nil
}

// loadUser returns nil if no usable account is stored.
func (i *Issuer) loadUser(ctx context.Context, id accountID) (*legoUser, error) {
	_, enc, err := i.Accounts.GetACMEAccountKeyEnc(ctx, id.directory, id.eabKeyID)
	if err != nil || len(enc) == 0 {
		return nil, err
	}
	blob, err := cryptox.UnmarshalACMEAccountBlob(enc)
	if err != nil {
		return nil, err
	}
	key, err := certcrypto.ParsePEMPrivateKey([]byte(blob.PrivateKeyPEM))
	if err != nil {
		// Older versions could encrypt the key with a passphrase, which is no longer supported.
		slog.WarnContext(ctx, "stored ACME account key is unreadable; registering a new account", "directory", id.directory)
		return nil, nil //nolint:nilerr // no account means that a new one is registered
	}
	u := &legoUser{email: i.Email, key: key}
	if blob.RegistrationURI != "" {
		u.registration = &registration.Resource{URI: blob.RegistrationURI}
	}
	return u, nil
}

// register creates the account at the CA and stores it.
func (i *Issuer) register(ctx context.Context, core *api.Core, user *legoUser, id accountID) error {
	registrar := registration.NewRegistrar(core, user)
	var err error
	switch eab := i.eabForDirectory(id.directory); {
	case eab != nil:
		user.registration, err = registrar.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  eab.Kid,
			HmacEncoded:          eab.HMACKeyBase64,
		})
	case core.GetDirectory().Meta.ExternalAccountRequired:
		return jobs.Permanent(ownError{fmt.Errorf("%w: %s requires external account binding; set eab_key_id and the secret eab_hmac of a configured issuer",
			ErrNotConfigured, id.directory)})
	default:
		user.registration, err = registrar.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return fmt.Errorf("acme register: %w", err)
	}
	blob, err := cryptox.MarshalACMEAccountBlob(string(certcrypto.PEMEncode(user.key)), user.registration.URI)
	if err != nil {
		return err
	}
	// The CA has the account now, so keep its key even if ctx has just ended.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	err = i.Accounts.SaveACMEAccountKeyEnc(sctx, id.directory, id.eabKeyID, blob)
	if errors.Is(err, port.ErrExists) {
		return nil // another replica has just stored an account; ours still works for this order
	}
	if err != nil {
		return ownError{err}
	}
	return nil
}
