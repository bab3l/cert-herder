//go:build integration

package app

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// PostgreSQL cannot be reached for a while, and all connections to it are lost, as when it restarts.
func TestIntegration_Postgres_Outage(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	const server = "127.0.0.1:5433"
	integrationtests.RequireTCP(t, "tcp", server)
	cfg, _, cleanup := testAppDeps(t)
	defer cleanup()
	admin, err := sqlstore.Open("postgres", "postgres://cert:cert@"+server+"/certherder?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") }()

	p := &proxy{to: server}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close(); p.set(true) }()
	go p.serve(l)
	db, err := sqlstore.Open("postgres", "postgres://cert:cert@"+l.Addr().String()+"/certherder?sslmode=disable&search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := sqlstore.Migrate(t.Context(), db, "postgres"); err != nil {
		t.Fatal(err)
	}
	checkOutage(t, cfg, sqlstore.New(db, "postgres"), func() { p.set(true) }, func() { p.set(false) })
}

type proxy struct {
	to    string
	mu    sync.Mutex
	down  bool
	conns []net.Conn
}

func (p *proxy) set(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
	if down {
		for _, c := range p.conns {
			_ = c.Close()
		}
		p.conns = nil
	}
}

func (p *proxy) serve(l net.Listener) {
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", p.to)
		p.mu.Lock()
		if err != nil || p.down {
			_ = in.Close()
			if err == nil {
				_ = out.Close()
			}
		} else {
			p.conns = append(p.conns, in, out)
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
		p.mu.Unlock()
	}
}
