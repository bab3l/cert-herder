package fairslots

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestOneOwnerCannotTakeAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(3, 2)
		acquire := func(name string) (func(), error) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			return s.Acquire(ctx, name)
		}
		must := func(name string) func() {
			t.Helper()
			release, err := acquire(name)
			if err != nil {
				t.Fatal(err)
			}
			return release
		}
		refused := func(name string) {
			t.Helper()
			if _, err := acquire(name); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s: got %v", name, err)
			}
		}
		a1, a2 := must("a"), must("a")
		refused("a")
		b := must("b")
		refused("c") // all are taken
		a1()
		must("a")()
		must("c")()
		a2()
		b()
		if len(s.owned) != 0 || len(s.all) != 0 {
			t.Errorf("left over: %v, %d", s.owned, len(s.all))
		}
	})
}
