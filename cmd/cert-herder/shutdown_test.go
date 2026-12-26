package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/config"
)

// The CA validates HTTP-01 through this server, so it must keep answering while jobs finish.
func TestHTTPServer_answersWhileDraining(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	get := func() error {
		res, err := http.Get("http://" + addr)
		if err != nil {
			return err
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			return fmt.Errorf("status %d", res.StatusCode)
		}
		return nil
	}
	drained := false
	done := make(chan error, 1)
	go func() {
		done <- defaultRunHTTPServer(config.Config{ListenAddr: addr},
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			func() {
				if err := get(); err != nil {
					t.Errorf("while draining: %v", err)
				}
				drained = true
			})
	}()
	for deadline := time.Now().Add(5 * time.Second); get() != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("server did not start")
		}
	}
	time.Sleep(50 * time.Millisecond) // the signal handler is installed right after the listener starts
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || !drained {
			t.Fatalf("err %v drained %v", err, drained)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not stop")
	}
}
