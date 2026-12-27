package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// maxKVAttempts bounds how often a write is tried again because the entry changed under it.
const maxKVAttempts = 5

// ErrSuperseded means that the destination already holds a newer version of the certificate.
var ErrSuperseded = fmt.Errorf("a newer version of the certificate is already there: %w", port.ErrRejected)

// VaultKV delivers certificates to a KV version 2 secrets engine.
//
// It replaces an entry only if cert-herder wrote that entry for the same certificate. Anything
// else at the path is left alone and the delivery is rejected.
type VaultKV struct {
	client *vaultclient.Client
	mount  string
	// mountChecked is set once the mount is known to be KV version 2.
	mountChecked atomic.Bool
}

var _ port.Destination = (*VaultKV)(nil)

func NewVaultKV(client *vaultclient.Client, mount string) (*VaultKV, error) {
	mount = strings.Trim(mount, "/")
	if err := checkPath(mount); err != nil {
		return nil, fmt.Errorf("vault KV mount %q: %w", mount, err)
	}
	return &VaultKV{client: client, mount: mount}, nil
}

// kvEntry is what consumers read. docs/vault.md describes it.
type kvEntry struct {
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Fullchain   string `json:"fullchain"`
	// PrivateKey is empty if cert-herder does not have the key, and nil if the field is missing.
	PrivateKey    *string  `json:"private_key"`
	Names         []string `json:"names"`
	NotAfter      string   `json:"not_after"`
	Fingerprint   string   `json:"fingerprint"`
	CertificateID string   `json:"certificate_id"`
	VersionID     string   `json:"version_id"`
	// Sequence is 0 if the field is missing or not a whole number.
	Sequence int64 `json:"sequence"`
}

// kvSecret is the current state of a path. Version is 0 if it was never written.
type kvSecret struct {
	version int
	present bool // false also if the current version was deleted or destroyed
	entry   kvEntry
}

func (v *VaultKV) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	state, err := v.deliver(ctx, req)
	if err != nil {
		return state, fmt.Errorf("deliver to vault KV %s/%s: %w", v.mount, req.Path, err)
	}
	return state, nil
}

func (v *VaultKV) deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	want, err := newKVEntry(req)
	if err != nil {
		return port.DeliveryState{}, fmt.Errorf("%w: %w", err, port.ErrRejected)
	}
	for range maxKVAttempts {
		held, err := v.read(ctx, req.Path)
		if err != nil {
			return port.DeliveryState{}, err
		}
		if held.present {
			if reflect.DeepEqual(held.entry, want) {
				return held.state(), nil
			}
			if err := mayReplace(held.entry, want); err != nil {
				return held.state(), err
			}
		}

		var written struct {
			Version int `json:"version"`
		}
		err = v.client.Do(ctx, http.MethodPost, v.mount+"/data/"+req.Path, map[string]any{
			"options": map[string]int{"cas": held.version},
			"data":    want,
		}, &written)
		var ve *vaultclient.Error
		if errors.As(err, &ve) && ve.Status == http.StatusBadRequest && ve.Has("check-and-set") {
			continue
		}
		if err != nil {
			return port.DeliveryState{}, err
		}
		if written.Version == 0 {
			return port.DeliveryState{}, errors.New("unexpected response to the write")
		}
		return port.DeliveryState{Fingerprint: req.Fingerprint, Revision: strconv.Itoa(written.Version), Written: true}, nil
	}
	return port.DeliveryState{}, errors.New("the entry kept changing during the delivery")
}

// Inspect reports the fingerprint of the certificate that is really stored. It is empty, with a
// revision, if there is an entry that consumers could not use as delivered: the certificate is
// unreadable, the key or full chain does not belong to it, or the sequence is unreadable.
func (v *VaultKV) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	held, err := v.read(ctx, path)
	if err != nil {
		return port.DeliveryState{}, fmt.Errorf("inspect vault KV %s/%s: %w", v.mount, path, err)
	}
	if !held.present {
		return port.DeliveryState{}, nil
	}
	return held.state(), nil
}

func (v *VaultKV) read(ctx context.Context, path string) (kvSecret, error) {
	if err := checkPath(path); err != nil {
		return kvSecret{}, fmt.Errorf("path: %w: %w", err, port.ErrRejected)
	}
	if err := v.checkMount(ctx, path); err != nil {
		return kvSecret{}, err
	}
	var out struct {
		Data     json.RawMessage `json:"data"`
		Metadata struct {
			Version int `json:"version"`
		} `json:"metadata"`
	}
	err := v.client.Do(ctx, http.MethodGet, v.mount+"/data/"+path, nil, &out)
	var ve *vaultclient.Error
	if errors.As(err, &ve) && ve.Status == http.StatusNotFound {
		// A deleted entry still has a version, which the next write must name.
		return kvSecret{version: out.Metadata.Version}, nil
	}
	if err != nil {
		return kvSecret{}, err
	}
	if out.Metadata.Version == 0 {
		return kvSecret{}, errors.New("unexpected response to the read")
	}
	s := kvSecret{version: out.Metadata.Version, present: true}
	// Fields of another type mean that someone else wrote the entry. The rest is still decoded.
	_ = json.Unmarshal(out.Data, &s.entry)
	return s, nil
}

// checkMount makes sure that the mount is KV version 2. Version 1 would accept the same requests
// and store the certificate at a wrong path. Vault answers this for any token that can use path.
func (v *VaultKV) checkMount(ctx context.Context, path string) error {
	if v.mountChecked.Load() {
		return nil
	}
	var info struct {
		Path    string            `json:"path"`
		Type    string            `json:"type"`
		Options map[string]string `json:"options"`
	}
	if err := v.client.Do(ctx, http.MethodGet, "sys/internal/ui/mounts/"+v.mount+"/data/"+path, nil, &info); err != nil {
		return fmt.Errorf("look up mount: %w", err)
	}
	if info.Path != v.mount+"/" || info.Type != "kv" || info.Options["version"] != "2" {
		return fmt.Errorf("%q is not a KV version 2 mount: %w", v.mount, port.ErrRejected)
	}
	v.mountChecked.Store(true)
	return nil
}

func newKVEntry(req port.DeliveryRequest) (kvEntry, error) {
	if req.CertificateID == uuid.Nil || req.VersionID == uuid.Nil {
		return kvEntry{}, errors.New("certificate ID and version ID are required")
	}
	if req.Sequence < 1 {
		return kvEntry{}, fmt.Errorf("sequence %d is not positive", req.Sequence)
	}
	cert := req.Certificate
	key := endLine(cert.PrivateKeyPEM)
	e := kvEntry{
		Certificate:   endLine(cert.CertificatePEM),
		Chain:         endLine(cert.ChainPEM),
		Fullchain:     endLine(cert.CertificatePEM) + endLine(cert.ChainPEM),
		PrivateKey:    &key,
		Names:         append([]string{}, req.Names...),
		NotAfter:      req.NotAfter.UTC().Format(time.RFC3339),
		Fingerprint:   req.Fingerprint,
		CertificateID: req.CertificateID.String(),
		VersionID:     req.VersionID.String(),
		Sequence:      req.Sequence,
	}
	leaf := e.leaf()
	switch {
	case leaf == nil:
		return kvEntry{}, errors.New("the certificate is not valid PEM")
	case fingerprint(leaf) != req.Fingerprint:
		return kvEntry{}, errors.New("the fingerprint does not match the certificate")
	case !e.intact():
		return kvEntry{}, errors.New("the private key does not match the certificate")
	}
	return e, nil
}

func mayReplace(held, want kvEntry) error {
	_, idErr := uuid.Parse(held.CertificateID)
	_, versionErr := uuid.Parse(held.VersionID)
	if idErr != nil || versionErr != nil {
		return fmt.Errorf("the path holds an entry that cert-herder did not write; delete it or choose another path: %w", port.ErrRejected)
	}
	if held.CertificateID != want.CertificateID {
		return fmt.Errorf("the path belongs to certificate %s; delete the entry or choose another path: %w", held.CertificateID, port.ErrRejected)
	}
	if held.VersionID == want.VersionID {
		return nil // someone changed it: repair
	}
	switch {
	case held.Sequence < 1:
		// It could be newer. Redelivering the version it names repairs it.
		return fmt.Errorf("the entry has no readable sequence, so its age is unknown; redeliver version %s or delete the entry: %w", held.VersionID, port.ErrRejected)
	case held.Sequence == want.Sequence:
		return fmt.Errorf("the entry is another version, %s, with the same sequence %d: %w", held.VersionID, held.Sequence, port.ErrRejected)
	case held.Sequence > want.Sequence:
		return fmt.Errorf("sequence %d, delivering %d: %w", held.Sequence, want.Sequence, ErrSuperseded)
	case held.PrivateKey != nil && *held.PrivateKey != "" && *want.PrivateKey == "":
		// Consumers that load the pair would break, while the old one still works.
		return fmt.Errorf("this version has no private key and would replace one that has; delete the entry to deliver it without: %w", port.ErrRejected)
	}
	return nil
}

func (s kvSecret) state() port.DeliveryState {
	st := port.DeliveryState{Revision: strconv.Itoa(s.version)}
	if s.entry.intact() {
		st.Fingerprint = fingerprint(s.entry.leaf())
	}
	return st
}

func (e kvEntry) leaf() *x509.Certificate {
	block, _ := pem.Decode([]byte(e.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// intact reports whether the certificate, full chain and private key belong together and the
// sequence is readable.
func (e kvEntry) intact() bool {
	if e.leaf() == nil || e.PrivateKey == nil || e.Sequence < 1 ||
		!slices.EqualFunc(pemBlocks(e.Fullchain), append(pemBlocks(e.Certificate), pemBlocks(e.Chain)...), bytes.Equal) {
		return false
	}
	if *e.PrivateKey == "" {
		return true
	}
	_, err := tls.X509KeyPair([]byte(e.Certificate), []byte(*e.PrivateKey))
	return err == nil
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// endLine makes PEM text end in exactly one newline, so that consumers can join fields.
func endLine(text []byte) string {
	s := strings.TrimSpace(string(text))
	if s == "" {
		return ""
	}
	return s + "\n"
}

// pemBlocks returns the content of each block. Comparing it ignores differences in white space.
func pemBlocks(text string) [][]byte {
	var blocks [][]byte
	for rest := []byte(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return blocks
		}
		blocks = append(blocks, block.Bytes)
	}
}
