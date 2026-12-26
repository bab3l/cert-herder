package certimport

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func scan(t testing.TB, fsys fs.FS, opts Options) *Report {
	t.Helper()
	opts.Now = testNow
	report, err := Scan(context.Background(), fsys, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// TestScanLegacyRepository is a directory such as people really have.
func TestScanLegacyRepository(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, parts ...[]byte) {
		t.Helper()
		path := filepath.Join(dir, "certs", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, slices.Concat(parts...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, ca := pki(t, "Corp")
	shop := leaf(t, &ca, "shop.example")
	shopOld := leaf(t, &ca, "shop.example", validity(testNow.AddDate(-2, 0, 0), testNow.AddDate(-1, 0, 0)))
	api := issue(t, &ca, "api.example", rsaKey(t, 2048), withDNS("api.example", "*.api.example"), validity(testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, 10)))
	monitored := leaf(t, &ca, "partner.example")
	printer := issue(t, nil, "printer.local", rsaKey(t, 1024), isCA)
	outside := leaf(t, &ca, "outside.example")

	export := samplePFX(t, pkcs12.LegacyRC2)
	locked, err := pkcs12.Modern2023.Encode(outside.key, outside.cert, nil, "forgotten")
	if err != nil {
		t.Fatal(err)
	}

	write("README.md", []byte("# Certificates\n"))
	write("deploy.sh", []byte("#!/bin/sh\n"))
	write("ca/corp-root.crt", root.certPEM())
	write("ca/issuing.cer", ca.cert.Raw)
	write("shop/2026/server.crt", []byte("subject: shop\r\n"), bytes.ReplaceAll(shop.certPEM(), []byte("\n"), []byte("\r\n")))
	write("shop/2026/fullchain.pem", ca.certPEM(), shop.certPEM())
	write("shop/2024/server.crt", shopOld.certPEM())
	write("shop/2024/server.key", shopOld.keyPEM(t))
	write("keys/unhelpful name.txt", shop.keyPEM(t))
	write("api/bundle.pem", api.keyPEM(t), api.certPEM(), ca.certPEM())
	write("api/request.csr", pemBlock("CERTIFICATE REQUEST", []byte("damaged")))
	write("partner.pem", monitored.certPEM())
	write("printer/combined.pem", printer.certPEM(), printer.keyPEM(t))
	write("lost/old.key", ecKeyPEM(t))
	write("windows/export.pfx", export)
	write("windows/export (1).pfx", export)
	write("windows/locked.pfx", locked)
	write("java/keystore.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2})
	write("broken/half.pem", shop.certPEM()[:300])
	write("broken/dump.pem", make([]byte, 2<<20))
	write("broken/video.mp4", make([]byte, 2<<20))
	write("broken/unreadable.pem", shop.certPEM())
	write(".git/objects/copy.pem", outside.certPEM())
	write("../outside/secret.pem", outside.certPEM())
	if err := os.Chmod(filepath.Join(dir, "certs/broken/unreadable.pem"), 0); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"escape.pem": "../outside/secret.pem", "escape-dir": "../outside", "current.pem": "partner.pem", "loop": ".", "dangling.crt": "nowhere",
	} {
		if err := os.Symlink(target, filepath.Join(dir, "certs", link)); err != nil {
			t.Fatal(err)
		}
	}

	tree, err := os.OpenRoot(filepath.Join(dir, "certs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tree.Close() }()
	opts := Options{Passwords: NewPasswords(fixturePassword)}
	report := scan(t, tree.FS(), opts)

	type summary struct {
		key    bool
		chain  ChainStatus
		old    bool
		issues []Code
	}
	got := map[string][]summary{}
	for _, c := range report.Certificates {
		s := summary{key: c.HasKey, chain: c.ChainStatus, old: c.SupersededBy != ""}
		for _, f := range c.Findings {
			s.issues = append(s.issues, f.Code)
		}
		slices.Sort(s.issues)
		got[c.SuggestedName] = append(got[c.SuggestedName], s)
		if c.HasKey {
			checkKey(t, &c)
		}
	}
	want := map[string][]summary{
		"shop.example": {
			{true, ChainComplete, false, []Code{CodeDuplicate}},
			{true, ChainComplete, true, []Code{CodeExpired}},
		},
		"api.example":     {{true, ChainComplete, false, []Code{CodeExpiresSoon}}},
		"partner.example": {{false, ChainComplete, false, []Code{CodeNoKey}}},
		"printer.local":   {{true, ChainSelfSigned, false, []Code{CodeSelfSigned, CodeWeakKey}}},
		"pfx.example":     {{true, ChainComplete, false, []Code{CodeDuplicate}}},
	}
	for name, w := range want {
		if !slices.EqualFunc(got[name], w, func(a, b summary) bool {
			return a.key == b.key && a.chain == b.chain && a.old == b.old && slices.Equal(a.issues, b.issues)
		}) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got[name], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d names, want %d: %v", len(got), len(want), got)
	}
	if len(report.Keys) != 1 || report.Keys[0].Files[0] != "lost/old.key" || len(report.CAs) != 3 {
		t.Errorf("keys %+v, authorities %d", report.Keys, len(report.CAs))
	}

	files := map[string]findings{}
	for _, f := range report.Files {
		files[f.Path] = f.Findings
	}
	for path, code := range map[string]Code{
		"api/request.csr": CodeUnparsable, "java/keystore.jks": CodeUnsupported, "broken/half.pem": CodeUnparsable, "windows/locked.pfx": CodeEncrypted,
		"broken/dump.pem": CodeTooLarge, "escape.pem": CodeSymlink, "current.pem": CodeSymlink, "dangling.crt": CodeSymlink,
	} {
		if find(files[path], code) == nil {
			t.Errorf("%s: want %s, got %+v", path, code, files[path])
		}
	}
	if os.Getuid() != 0 {
		wantFinding(t, files["broken/unreadable.pem"], CodeUnreadable, Error)
	}
	// README.md, deploy.sh, video.mp4 and the two links to directories.
	if report.IgnoredFiles != 5 || report.Truncated {
		t.Errorf("%d files ignored, truncated %v", report.IgnoredFiles, report.Truncated)
	}
	if again := scan(t, tree.FS(), opts); !bytes.Equal(encode(t, again), encode(t, report)) {
		t.Error("a second scan gave another report")
	}
}

func TestScanLimitsAndErrors(t *testing.T) {
	c := leaf(t, nil, "s.example")
	tree := fstest.MapFS{"a.pem": {Data: c.certPEM()}, "b.pem": {Data: c.certPEM()}, "pipe.pem": {Mode: fs.ModeNamedPipe}}
	report := scan(t, tree, Options{Limits: Limits{Files: 1}})
	if !report.Truncated || len(report.Files) != 1 {
		t.Errorf("%+v", report)
	}
	wantFinding(t, report.Findings, CodeLimit, Error)

	if _, err := Scan(context.Background(), os.DirFS(filepath.Join(t.TempDir(), "missing")), Options{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing root: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, tree, Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}

	report = scan(t, brokenFS{tree, "a.pem"}, Options{})
	if onlyCertificate(t, report).Files[0] != "b.pem" {
		t.Errorf("%+v", report)
	}
	wantFinding(t, report.Files[0].Findings, CodeUnreadable, Error)
}

type brokenFS struct {
	fs.FS
	name string
}

func (b brokenFS) Open(name string) (fs.File, error) {
	if name == b.name {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("input/output error")}
	}
	return b.FS.Open(name)
}

// TestScanStopsDuringWork cancels between two files.
func TestScanStopsDuringWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tree := cancelFS{fstest.MapFS{"a.txt": {}, "b.txt": {}}, cancel}
	if _, err := Scan(ctx, tree, Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

type cancelFS struct {
	fs.FS
	cancel func()
}

func (c cancelFS) Open(name string) (fs.File, error) {
	if name == "a.txt" {
		c.cancel()
	}
	return c.FS.Open(name)
}
