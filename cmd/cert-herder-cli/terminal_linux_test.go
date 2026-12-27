package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cert-herder/cert-herder/internal/certtest"
)

// terminal returns both ends of a new pseudo-terminal.
func terminal(t *testing.T) (keyboard, tty *os.File) {
	t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no terminals here:", err)
	}
	t.Cleanup(func() { _ = keyboard.Close() })
	fd := int(keyboard.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return keyboard, tty
}

func echoes(t *testing.T, tty *os.File) bool {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return state.Lflag&unix.ECHO != 0
}

func TestInterruptedPrompts(t *testing.T) {
	s := newService(t)
	r := &repository{dir: t.TempDir()}
	c := certtest.Server(t, nil, "a.test")
	r.write(t, "a.pem", c.PEM(), c.KeyPEM(t))
	for prompt, args := range map[string][]string{"Password of": {"--ask-password"}, "[y/N]": nil} {
		t.Run(prompt, func(t *testing.T) {
			keyboard, tty := terminal(t)
			cmd := exec.Command("/proc/self/exe", append([]string{"import", "--dir", r.dir}, args...)...) // #nosec G204 -- this program itself
			cmd.Env = append(os.Environ(), "CERT_HERDER_URL="+s.url, "CERT_HERDER_API_KEY="+s.key)
			cmd.Stdin = tty
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			stderr, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			stop := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
			defer stop.Stop()
			var seen strings.Builder
			for in := bufio.NewReader(stderr); !strings.Contains(seen.String(), prompt); {
				b, err := in.ReadByte()
				if err != nil {
					t.Fatalf("no prompt: %q %v", seen.String(), err)
				}
				seen.WriteByte(b)
			}
			// The password prompt appears before the echo is off.
			for args != nil && echoes(t, tty) {
				if !running(cmd) {
					t.Fatal("the echo was never off")
				}
				time.Sleep(5 * time.Millisecond)
			}
			start := time.Now()
			if _, err := keyboard.WriteString("\x03"); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			if d := time.Since(start); d > 5*time.Second || cmd.ProcessState.ExitCode() != exitUsage {
				t.Errorf("ended after %s: %s", d, cmd.ProcessState)
			}
			if !echoes(t, tty) {
				t.Error("the terminal no longer shows what is typed")
			}
		})
	}
	if len(s.certs()) != 0 {
		t.Error("something was imported")
	}
}

// running reports whether the program still runs.
func running(cmd *exec.Cmd) bool { return cmd.Process.Signal(syscall.Signal(0)) == nil }
