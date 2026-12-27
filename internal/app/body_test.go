package app

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/renewal"
)

// pipeListener hands out one connection.
type pipeListener struct {
	conns chan net.Conn
}

func (l pipeListener) Accept() (net.Conn, error) {
	if c, ok := <-l.conns; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l pipeListener) Close() error   { close(l.conns); return nil }
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestSlowBodies(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	cfg.Auth.Mode = "basic"
	hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(cfg, st, &audit.Logger{Repo: st}, nil, nil, renewal.NewPolicy(cfg.ACME),
		auth.WithBasicUserLoader(func(string) (map[string]string, error) { return map[string]string{"alice": string(hash)}, nil }))
	const form = "username=alice&password=right"
	for name, tc := range map[string]struct {
		path  string
		pause time.Duration // before the rest of the body
		want  string
	}{
		"login":               {"/web/login", 0, "HTTP/1.1 303"},
		"login, in time":      {"/web/login", bodyTime - time.Second, "HTTP/1.1 303"},
		"login, too slow":     {"/web/login", 140 * time.Second, "HTTP/1.1 400"},
		"logout, too slow":    {"/web/logout", 140 * time.Second, "HTTP/1.1 303"},
		"page, not signed in": {"/web/issuers", 140 * time.Second, "HTTP/1.1 303"},
		"API, without a key":  {"/api/v1/certificates/import", 140 * time.Second, "HTTP/1.1 401"},
		"no such page":        {"/nothing", 140 * time.Second, "HTTP/1.1 404"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := pipeListener{make(chan net.Conn, 1)}
				srv := &http.Server{Handler: h}
				go func() { _ = srv.Serve(l) }()
				client, server := net.Pipe()
				l.conns <- server
				start := time.Now()
				go func() {
					_, _ = io.WriteString(client, "POST "+tc.path+" HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\n"+form[:9])
					time.Sleep(tc.pause)
					_, _ = io.WriteString(client, form[9:])
				}()
				r := bufio.NewReader(client)
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, tc.want) {
					t.Errorf("%q %v, want %s", line, err, tc.want)
				}
				if tc.pause > bodyTime {
					_, err = io.Copy(io.Discard, r) // until the server closes the connection
					if took := time.Since(start); err != nil || took > bodyTime+time.Second {
						t.Errorf("closed after %s: %v", took, err)
					}
				}
				_ = client.Close()
				_ = srv.Close()
				time.Sleep(10 * time.Minute) // lets the writer and the server end
			})
		})
	}
}
