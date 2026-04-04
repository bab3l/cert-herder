package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

type recordSink struct {
	name  string
	err   error
	calls int
}

func (r *recordSink) Name() string { return r.name }

func (r *recordSink) Write(context.Context, uuid.UUID, port.StoredCertificate) error {
	r.calls++
	return r.err
}

func TestFanout_Name(t *testing.T) {
	var f Fanout
	if f.Name() != "fanout" {
		t.Fatal(f.Name())
	}
}

func TestFanout_Write_Success(t *testing.T) {
	a := &recordSink{name: "a"}
	b := &recordSink{name: "b"}
	f := Fanout{Sinks: []port.CertificateSink{a, b}}
	id := uuid.New()
	err := f.Write(context.Background(), id, port.StoredCertificate{})
	if err != nil {
		t.Fatal(err)
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls a=%d b=%d", a.calls, b.calls)
	}
}

func TestFanout_Write_SkipsNil(t *testing.T) {
	a := &recordSink{name: "a"}
	f := Fanout{Sinks: []port.CertificateSink{nil, a}}
	err := f.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err != nil {
		t.Fatal(err)
	}
	if a.calls != 1 {
		t.Fatal(a.calls)
	}
}

func TestFanout_Write_JoinsErrors(t *testing.T) {
	e1 := errors.New("e1")
	a := &recordSink{name: "a", err: e1}
	b := &recordSink{name: "b"}
	f := Fanout{Sinks: []port.CertificateSink{a, b}}
	err := f.Write(context.Background(), uuid.New(), port.StoredCertificate{})
	if err == nil {
		t.Fatal("expected error")
	}
}
