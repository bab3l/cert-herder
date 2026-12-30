package bcryptgate

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestGate(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		g := newGate(2)
		var running []func()
		for range 2 {
			leave, err := g.enter(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			running = append(running, leave)
		}
		results := make(chan error, 100)
		check := func(ctx context.Context, what string) {
			go func() {
				ok, err := g.Matches(ctx, what, string(hash), "right")
				if !ok && err == nil {
					err = errors.New("does not match")
				}
				results <- err
			}()
			synctest.Wait()
		}
		want := func(when string, n int, want error) {
			t.Helper()
			synctest.Wait()
			if len(results) != n {
				t.Fatalf("%s: %d answers, want %d", when, len(results), n)
			}
			for range n {
				if err := <-results; !errors.Is(err, want) {
					t.Errorf("%s: %v, want %v", when, err, want)
				}
			}
		}

		for range maxEach + 3 {
			check(t.Context(), "same")
		}
		want("too many for one thing", 3, ErrBusy)
		ctx, leave := context.WithCancel(t.Context())
		for range maxWaiting - maxEach {
			check(ctx, "")
		}
		want("no place left yet", 0, nil)
		check(t.Context(), "")
		want("all places taken", 1, ErrBusy)
		if err := g.Pass(t.Context()); !errors.Is(err, ErrBusy) {
			t.Errorf("a name that does not exist: %v", err)
		}
		leave()
		want("clients left", maxWaiting-maxEach, context.Canceled)
		time.Sleep(MaxWait)
		want("waited too long", maxEach, ErrBusy)

		check(t.Context(), "same")
		want("still full", 0, nil)
		running[0]()
		want("after one ended", 1, nil)
		running[1]()
		if g.inside != 0 || len(g.each) != 0 || len(g.slots) != 0 {
			t.Errorf("not empty: %+v", g)
		}
	})
}
