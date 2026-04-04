package auth

import (
	"context"
	"testing"
)

func TestWithActor_Actor(t *testing.T) {
	ctx := context.Background()
	if Actor(ctx) != "anonymous" {
		t.Fatal(Actor(ctx))
	}
	ctx = WithActor(ctx, "bob")
	if Actor(ctx) != "bob" {
		t.Fatal(Actor(ctx))
	}
}
