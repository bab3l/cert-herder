package httpchallenge

import (
	"context"
	"testing"
)

func TestMemoryStore_PutGetDelete(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if err := s.Put(ctx, "tok", "keyauth"); err != nil {
		t.Fatal(err)
	}
	v, ok := s.Get(ctx, "tok")
	if !ok || v != "keyauth" {
		t.Fatalf("get: ok=%v v=%q", ok, v)
	}
	if _, ok := s.Get(ctx, "missing"); ok {
		t.Fatal("expected miss")
	}
	if err := s.Delete(ctx, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get(ctx, "tok"); ok {
		t.Fatal("expected deleted")
	}
}
