package auth

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/bab3l/cert-herder/internal/certtest"
	"github.com/bab3l/cert-herder/internal/config"
)

// The integration test uses a real Redis, but one without TLS.
func TestSession_redisTLS(t *testing.T) {
	ca := certtest.CA(t, nil, "Redis CA")
	server := certtest.Server(t, ca, "localhost")
	pair, err := tls.X509KeyPair(server.PEM(), server.KeyPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	received := make(chan []string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				var words []string
				for in := bufio.NewScanner(c); in.Scan(); { // each command ends with its last word
					if s := in.Text(); !strings.HasPrefix(s, "*") && !strings.HasPrefix(s, "$") {
						words = append(words, s)
					}
					if n := len(words); n > 0 && (words[0] == "AUTH" && n == 3 || words[0] == "SELECT" && n == 2 || words[0] == "GET" && n == 2) {
						answer := "+OK\r\n"
						if words[0] == "GET" {
							answer = "$-1\r\n"
						}
						received <- words
						words = nil
						if _, err := c.Write([]byte(answer)); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	find := func(host string, cas *x509.CertPool) error {
		sm := NewSessionManager(config.Config{
			Auth: config.AuthConfig{Mode: "basic"}, SessionRedisAddr: "rediss://herder:p%40ss@" + net.JoinHostPort(host, port) + "/2", SessionRedisCAs: cas,
		})
		_, _, err := sm.Store.Find("token")
		if err != nil && strings.Contains(err.Error(), "p@ss") {
			t.Errorf("the error has the password: %v", err)
		}
		return err
	}
	cas := x509.NewCertPool()
	cas.AppendCertsFromPEM(ca.PEM())
	if err := find("localhost", nil); err == nil {
		t.Error("connected to a server of an unknown CA")
	}
	if err := find("127.0.0.1", cas); err == nil {
		t.Error("connected to a server with another name")
	}
	if len(received) != 0 {
		t.Error("sent the password to a server that is not trusted")
	}
	if err := find("localhost", cas); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]string{{"AUTH", "herder", "p@ss"}, {"SELECT", "2"}, {"GET", redisPrefix + "token"}} {
		if got := <-received; !slices.Equal(got, want) {
			t.Errorf("received %q, want %q", got, want)
		}
	}
}
