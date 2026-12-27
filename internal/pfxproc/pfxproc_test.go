package pfxproc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/certimport"
)

// Arguments that make this program something else than a test.
const (
	eatMemory = "eat-memory"
	shortLife = "short-life" // a child that may live only for a moment
	parent    = "parent"     // opens the hostile file
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case Command:
			Main()
		case shortLife:
			maxLife = 50 * time.Millisecond
			Main()
		case parent:
			file, err := os.ReadFile("testdata/hidden-iterations.p12")
			if err != nil {
				os.Exit(exitFailed)
			}
			_, _ = certimport.Parse(context.Background(), certimport.Options{PFXProcess: New(1, 1, time.Minute).For("")}, certimport.NewInput("x.pfx", file))
			os.Exit(0)
		case eatMemory:
			if err := limitMemory(64 << 20); err != nil {
				os.Exit(exitFailed)
			}
			b := bytes.Repeat([]byte{1}, 512<<20)
			fmt.Println(len(b)) // not reached
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func testCert(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pfx.example"}, DNSNames: []string{"pfx.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// hiddenIterations is a file whose private key is to be decrypted with a password hashed two billion times. The
// number is in an encrypted part, so nobody sees it beforehand. The file has no MAC and an empty password.
func hiddenIterations(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/hidden-iterations.p12")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(ctx context.Context, r *Runner, file []byte, passwords ...string) (*certimport.Report, error) {
	return certimport.Parse(ctx, certimport.Options{Passwords: certimport.NewPasswords(passwords...), PFXProcess: r.For("")}, certimport.NewInput("x.pfx", file))
}

func findings(r *certimport.Report) string { return fmt.Sprint(r.Files[0].Findings) }

func TestOpensFiles(t *testing.T) {
	key, cert := testCert(t)
	file, err := pkcs12.Modern2023.Encode(key, cert, nil, "secret-Pässword")
	if err != nil {
		t.Fatal(err)
	}
	r := New(1, 1, time.Minute)
	report, err := parse(t.Context(), r, file, "wrong", "secret-Pässword")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Certificates) != 1 || !report.Certificates[0].HasKey {
		t.Fatalf("%+v", report)
	}
	want, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := report.Certificates[0].PrivateKeyPEM()
	if err != nil || !bytes.Contains(got, []byte("PRIVATE KEY")) || len(got) < len(want) {
		t.Errorf("key: %v", err)
	}
	for name, tc := range map[string]struct {
		file []byte
		want string
	}{"wrong password": {file, "none of the passwords fits"}, "damaged": {[]byte{0x30, 5, 2, 1, 3, 0x30, 0}, "damaged"}} {
		report, err := parse(t.Context(), r, tc.file, "wrong")
		if err != nil || !strings.Contains(findings(report), tc.want) {
			t.Errorf("%s: %+v %v", name, report, err)
		}
	}
	// The limit on visible iterations covers all files together, as it does in one process.
	report, err = certimport.Parse(t.Context(), certimport.Options{PFXProcess: r.For(""), Passwords: certimport.NewPasswords("secret-Pässword"), Limits: certimport.Limits{KDFIterations: 15_000}},
		certimport.NewInput("a.pfx", file), certimport.NewInput("b.pfx", file))
	if err != nil || len(report.Files) != 2 || len(report.Files[0].Findings) != 0 || !strings.Contains(fmt.Sprint(report.Files[1].Findings), "iterations") {
		t.Errorf("%+v %v", report, err)
	}
}

// child returns the /proc directory of the only child of a process, or "".
func child(t *testing.T, of int) string {
	t.Helper()
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		status, _ := os.ReadFile(dir + "/status") // fails for a process that has just ended
		cmd, _ := os.ReadFile(dir + "/cmdline")
		if strings.Contains(string(status), fmt.Sprintf("\nPPid:\t%d\n", of)) && bytes.HasSuffix(cmd, []byte(Command+"\x00")) {
			return dir
		}
	}
	return ""
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

func waitForChild(t *testing.T, of int) (dir string) {
	t.Helper()
	eventually(t, "no child was started", func() bool { dir = child(t, of); return dir != "" })
	return dir
}

func TestStopsHostileFiles(t *testing.T) {
	file := hiddenIterations(t)
	r := New(1, 1, 2*time.Second)
	start := time.Now()
	report, err := parse(t.Context(), r, file)
	if err != nil || !strings.Contains(findings(report), "too much time") {
		t.Fatalf("%+v %v", report, err)
	}
	if d := time.Since(start); d < 2*time.Second || d > 20*time.Second {
		t.Errorf("stopped after %s", d)
	}
	if runtime.GOOS != "linux" {
		return
	}
	if dir := child(t, os.Getpid()); dir != "" {
		t.Fatalf("%s is still there", dir)
	}

	// When the request ends, so does the child. Meanwhile it knows nothing of this process's settings.
	t.Setenv("CERT_HERDER_MASTER_KEY", "master")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	r = New(1, 1, time.Minute)
	go func() {
		_, err := parse(ctx, r, file, "secret-password")
		done <- err
	}()
	dir := waitForChild(t, os.Getpid())
	env, err := os.ReadFile(dir + "/environ")
	if err != nil || len(env) != 0 {
		t.Errorf("environment %q, %v", env, err)
	}
	args, err := os.ReadFile(dir + "/cmdline")
	if err != nil || bytes.Count(args, []byte{0}) != 2 {
		t.Errorf("arguments %q, %v", args, err)
	}
	// The only place is taken.
	waiting, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if _, err := r.For("")(waiting, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second child: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the child is still there")
	}
}

func TestBadRequestIsAnError(t *testing.T) {
	_, err := New(1, 1, time.Minute).For("")(t.Context(), []byte(`{"Passwords":["c2VjcmV0"`))
	if err == nil || errors.Is(err, certimport.ErrPFXLimit) || strings.Contains(err.Error(), "c2Vj") {
		t.Errorf("got %v", err)
	}
	broken := func(context.Context, []byte) ([]byte, error) { return nil, errors.New("cannot fork") }
	report, err := certimport.Parse(t.Context(), certimport.Options{PFXProcess: broken}, certimport.NewInput("x.pfx", hiddenIterations(t)))
	if report != nil || err == nil || !strings.Contains(err.Error(), "cannot fork") {
		t.Errorf("got %+v, %v", report, err)
	}
}

func TestMemoryLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only on Linux")
	}
	// Repeated, because with the wrong kind of limit it fails only most of the time.
	for range 20 {
		out, err := exec.Command("/proc/self/exe", eatMemory).Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == exitFailed || len(out) != 0 {
			t.Fatalf("got %v, output %q", err, out)
		}
	}
}

// start runs this program with the argument until the test ends. Its input stays open.
func start(t *testing.T, arg string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/proc/self/exe", arg) // #nosec G204 -- this program itself
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func TestChildLimitsItself(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	if maxLife != 2*time.Minute {
		t.Errorf("a child may live for %s", maxLife)
	}
	late := start(t, shortLife)
	defer time.AfterFunc(20*time.Second, func() { _ = late.Process.Kill() }).Stop()
	var exit *exec.ExitError
	if err := late.Wait(); !errors.As(err, &exit) || exit.ExitCode() != exitLate {
		t.Errorf("got %v, want exit code %d", err, exitLate)
	}

	waiting := start(t, Command)
	eventually(t, "the child has no memory limit", func() bool {
		limits, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", waiting.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(limits)) {
			if rest, ok := strings.CutPrefix(line, "Max address space"); ok {
				return !strings.HasPrefix(strings.TrimSpace(rest), "unlimited")
			}
		}
		return false
	})
}

func TestChildDiesWithItsParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only on Linux")
	}
	p := start(t, parent)
	dir := waitForChild(t, p.Process.Pid)
	if err := p.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the child outlives its parent", func() bool {
		status, err := os.ReadFile(dir + "/status")
		return err != nil || strings.Contains(string(status), "State:\tZ")
	})
}
