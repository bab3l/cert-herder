package acme

import (
	"context"
	"crypto"
	"testing"

	"github.com/google/uuid"
)

type oneAccount struct{ blob []byte }

func (a *oneAccount) GetACMEAccountKeyEnc(context.Context, string, string) (uuid.UUID, []byte, error) {
	return uuid.New(), a.blob, nil
}

func (a *oneAccount) SaveACMEAccountKeyEnc(_ context.Context, _, _ string, blob []byte) error {
	a.blob = blob
	return nil
}

func TestAccountKey_reusedOrReplacedIfUnreadable(t *testing.T) {
	ctx := t.Context()
	store := &oneAccount{blob: []byte("\x01\x02 encrypted by an older version")}
	i := &Issuer{Accounts: store}

	first, err := i.loadOrCreateUser(ctx, "https://ca.test/dir", "")
	if err != nil {
		t.Fatal(err)
	}
	if first.key == nil || first.registration != nil {
		t.Fatalf("want a new unregistered account, got %+v", first.registration)
	}
	if err := i.persistUser(ctx, "https://ca.test/dir", "", first); err != nil {
		t.Fatal(err)
	}
	second, err := i.loadOrCreateUser(ctx, "https://ca.test/dir", "")
	if err != nil {
		t.Fatal(err)
	}
	if !first.key.(interface{ Equal(crypto.PrivateKey) bool }).Equal(second.key) {
		t.Fatal("a readable account key must be reused")
	}
}
