package pfxproc

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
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

const eatMemory = "eat-memory"

func TestMain(m *testing.M) {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case Command:
			Main()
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

// hiddenIterations makes a file without a MAC whose key says inside an encrypted part that its password
// is to be hashed two billion times. RFC 7292 and RFC 8018 describe the structures.
func hiddenIterations(t *testing.T) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		t.Helper()
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	oid := func(s ...int) asn1.ObjectIdentifier { return s }
	explicit := func(der []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: der}
	}
	salt, iv := make([]byte, 8), make([]byte, aes.BlockSize)
	type kdf struct {
		Salt       []byte
		Iterations int
		PRF        pkix.AlgorithmIdentifier
	}
	type schemes struct{ KDF, Cipher pkix.AlgorithmIdentifier }
	pbes2 := func(iterations int) pkix.AlgorithmIdentifier {
		params := marshal(kdf{salt, iterations, pkix.AlgorithmIdentifier{Algorithm: oid(1, 2, 840, 113549, 2, 9)}})
		return pkix.AlgorithmIdentifier{Algorithm: oid(1, 2, 840, 113549, 1, 5, 13), Parameters: asn1.RawValue{FullBytes: marshal(schemes{
			pkix.AlgorithmIdentifier{Algorithm: oid(1, 2, 840, 113549, 1, 5, 12), Parameters: asn1.RawValue{FullBytes: params}},
			pkix.AlgorithmIdentifier{Algorithm: oid(2, 16, 840, 1, 101, 3, 4, 1, 42), Parameters: asn1.RawValue{FullBytes: marshal(iv)}},
		})}}
	}
	type content struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	type shroudedKey struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	plain := marshal([]content{{oid(1, 2, 840, 113549, 1, 12, 10, 1, 2), explicit(marshal(shroudedKey{pbes2(1<<31 - 1), make([]byte, 64)}))}})
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	key, err := pbkdf2.Key(sha256.New, "", salt, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(plain, plain)
	type encryptedInfo struct {
		Type      asn1.ObjectIdentifier
		Algorithm pkix.AlgorithmIdentifier
		Content   []byte `asn1:"tag:0"`
	}
	type encryptedData struct {
		Version int
		Info    encryptedInfo
	}
	data := oid(1, 2, 840, 113549, 1, 7, 1)
	safe := marshal([]content{{oid(1, 2, 840, 113549, 1, 7, 6), explicit(marshal(encryptedData{0, encryptedInfo{data, pbes2(1), plain}}))}})
	return marshal(struct {
		Version int
		Safe    content
	}{3, content{data, explicit(marshal(safe))}})
}

// TestFixture keeps the copy that other packages use up to date with the function above.
func TestFixture(t *testing.T) {
	const path = "testdata/hidden-iterations.p12"
	want := hiddenIterations(t)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		if err := errors.Join(os.MkdirAll("testdata", 0o755), os.WriteFile(path, want, 0o600)); err != nil {
			t.Fatal(err)
		}
		t.Errorf("%s was out of date and has been written again", path)
	}
}

func parse(ctx context.Context, r *Runner, file []byte, passwords ...string) (*certimport.Report, error) {
	return certimport.Parse(ctx, certimport.Options{Passwords: certimport.NewPasswords(passwords...), PFXProcess: r.Run}, certimport.NewInput("x.pfx", file))
}

func findings(r *certimport.Report) string { return fmt.Sprint(r.Files[0].Findings) }

func TestOpensFiles(t *testing.T) {
	key, cert := testCert(t)
	file, err := pkcs12.Modern2023.Encode(key, cert, nil, "secret-Pässword")
	if err != nil {
		t.Fatal(err)
	}
	r := New(1, time.Minute)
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
	report, err = certimport.Parse(t.Context(), certimport.Options{PFXProcess: r.Run, Passwords: certimport.NewPasswords("secret-Pässword"), Limits: certimport.Limits{KDFIterations: 15_000}},
		certimport.NewInput("a.pfx", file), certimport.NewInput("b.pfx", file))
	if err != nil || len(report.Files) != 2 || len(report.Files[0].Findings) != 0 || !strings.Contains(fmt.Sprint(report.Files[1].Findings), "iterations") {
		t.Errorf("%+v %v", report, err)
	}
}

// child returns the /proc directory of this process's only child, or "".
func child(t *testing.T) string {
	t.Helper()
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		status, _ := os.ReadFile(dir + "/status") // fails for a process that has just ended
		cmd, _ := os.ReadFile(dir + "/cmdline")
		if strings.Contains(string(status), fmt.Sprintf("\nPPid:\t%d\n", os.Getpid())) && bytes.HasSuffix(cmd, []byte(Command+"\x00")) {
			return dir
		}
	}
	return ""
}

func TestStopsHostileFiles(t *testing.T) {
	file := hiddenIterations(t)
	r := New(1, 2*time.Second)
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
	if dir := child(t); dir != "" {
		t.Fatalf("%s is still there", dir)
	}

	// When the request ends, so does the child. Meanwhile it knows nothing of this process's settings.
	t.Setenv("CERT_HERDER_MASTER_KEY", "master")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	r = New(1, time.Minute)
	go func() {
		_, err := parse(ctx, r, file, "secret-password")
		done <- err
	}()
	dir := ""
	for deadline := time.Now().Add(20 * time.Second); dir == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		dir = child(t)
	}
	if dir == "" {
		t.Fatal("no child was started")
	}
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
	if _, err := r.Run(waiting, nil); !errors.Is(err, context.DeadlineExceeded) {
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
	_, err := New(1, time.Minute).Run(t.Context(), []byte(`{"Passwords":["c2VjcmV0"`))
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
	out, err := exec.Command("/proc/self/exe", eatMemory).Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() == exitFailed || len(out) != 0 {
		t.Errorf("got %v, output %q", err, out)
	}
}
