package acme

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme/acmetest"
)

// hookAccounts can change what the account store does.
type hookAccounts struct {
	memAccounts
	beforeGet func()
	saveErr   error
}

func (a *hookAccounts) GetACMEAccountKeyEnc(ctx context.Context, dir, kid string) (uuid.UUID, []byte, error) {
	id, enc, err := a.memAccounts.GetACMEAccountKeyEnc(ctx, dir, kid)
	if a.beforeGet != nil {
		a.beforeGet()
	}
	return id, enc, err
}

func (a *hookAccounts) SaveACMEAccountKeyEnc(ctx context.Context, dir, kid string, enc []byte) error {
	if a.saveErr != nil {
		return a.saveErr
	}
	return a.memAccounts.SaveACMEAccountKeyEnc(ctx, dir, kid, enc)
}

func issueWith(t *testing.T, ca *acmetest.CA, accounts port.ACMEAccountRepository, eab map[string]config.EABCredentials) error {
	i := newTestIssuer(&recorder{})
	i.Accounts, i.EABByDir = accounts, eab
	_, err := i.Issue(t.Context(), ca.Request("example.com"))
	return err
}

func TestAccount_reusedOrReplaced(t *testing.T) {
	ca := acmetest.New(t)
	dir := ca.URL + "/dir"
	accounts := &memAccounts{rows: map[string][]byte{dir: []byte("\x01\x02 encrypted by an older version")}}
	issue := func(registered int) {
		t.Helper()
		if err := issueWith(t, ca, accounts, nil); err != nil {
			t.Fatal(err)
		}
		if ca.Accounts != registered {
			t.Fatalf("%d accounts were registered, want %d", ca.Accounts, registered)
		}
	}
	issue(1) // the stored one is unreadable
	issue(1)
	stored := accounts.rows[dir]
	ca.ForgetAccounts()
	issue(2)
	if bytes.Equal(stored, accounts.rows[dir]) {
		t.Error("the account the CA forgot is still stored")
	}
	issue(2)
}

// The replaced certificate must still be named when the account is registered again.
func TestAccount_forgottenBeforeRenewal(t *testing.T) {
	ca := acmetest.New(t)
	i := newTestIssuer(&recorder{})
	first, err := i.Issue(t.Context(), ca.Request("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	ca.ForgetAccounts()
	if _, err := i.RenewReplacing(t.Context(), ca.Request("example.com"), first.CertificatePEM); err != nil {
		t.Fatal(err)
	}
	if last := ca.Replaces[len(ca.Replaces)-1]; last == "" {
		t.Error("the order did not name the certificate it replaces")
	}
}

func TestAccount_anotherReplicaStoredOneFirst(t *testing.T) {
	ca := acmetest.New(t)
	if err := issueWith(t, ca, &hookAccounts{saveErr: port.ErrExists}, nil); err != nil {
		t.Errorf("got %v", err)
	}
	if err := issueWith(t, ca, &hookAccounts{saveErr: context.DeadlineExceeded}, nil); err == nil {
		t.Error("an account that was not stored was ignored")
	}
}

func TestAccount_firstOrdersAtOnce(t *testing.T) {
	ca := acmetest.New(t)
	key := bytes.Repeat([]byte("k"), 32)
	ca.EAB, ca.EABOnce = map[string][]byte{"kid": key}, true
	eab := map[string]config.EABCredentials{ca.URL + "/dir": {Kid: "kid", HMACKeyBase64: "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s"}}
	// Both orders find no account before either registers one.
	var both sync.WaitGroup
	both.Add(2)
	var mu sync.Mutex
	gets := 0
	accounts := &hookAccounts{beforeGet: func() {
		mu.Lock()
		gets++
		first := gets <= 2
		mu.Unlock()
		if first {
			both.Done()
			both.Wait()
		}
	}}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := issueWith(t, ca, accounts, eab); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ca.Accounts != 1 {
		t.Errorf("%d accounts", ca.Accounts)
	}
}

func TestLockAccount_canBeCancelled(t *testing.T) {
	id := accountID{tenant: "t", directory: t.Name()}
	unlock, err := lockAccount(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := lockAccount(ctx, id); err == nil {
		t.Error("got a lock that is held")
	}
	other := id
	other.tenant = "other"
	unlockOther, err := lockAccount(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	unlockOther()
	unlock()
}
