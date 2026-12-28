package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/storage"
)

// The routes here give out private keys. All of them do so only through key.

// minPasswordLength is for PFX files. Their encoding makes guessing a password only slightly slower.
const (
	minPasswordLength = 12
	maxPasswordLength = 256
)

func (dto *certificateDTO) setCollection(c domain.Collection) {
	dto.CollectedAt, dto.UncollectedSince = formatTimePtr(c.CollectedAt), formatTimePtr(c.UncollectedSince)
}

// key returns the version's private key. The caller must have the permission to read keys, and must call
// release before it sends the key.
func (h *Handlers) key(c *call, v *domain.CertificateVersion) ([]byte, error) {
	key, err := c.store.GetVersionKey(c.Context(), v.CertificateID, v.ID)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, apierr.New(http.StatusNotFound, "no_private_key", "this version has no private key")
	}
	return key, nil
}

// release records that a key is about to leave. No key leaves without a record of it.
func (h *Handlers) release(c *call, v *domain.CertificateVersion, format string) error {
	details := map[string]string{"version_id": v.ID.String()}
	if format != "" {
		details["format"] = format
	}
	if err := h.audit(c, domain.AuditKeyRead, resourceCertificate, v.CertificateID.String(), details); err != nil {
		return err
	}
	if err := c.store.RecordKeyRead(c.Context(), v.CertificateID, v.ID, time.Now()); err != nil {
		return err
	}
	// The current version can change between two requests. This says to which one the key belongs.
	c.w.Header().Set("X-Certificate-Version", v.ID.String())
	return nil
}

func (h *Handlers) getPrivateKey(c *call) error {
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	key, err := h.key(c, v)
	if err != nil {
		return err
	}
	if err := h.release(c, v, ""); err != nil {
		return err
	}
	return c.pem(key)
}

// getBundle serves the certificate and its chain, and with ?key=true the private key, as one PEM document.
func (h *Handlers) getBundle(c *call) error {
	withKey := false
	if s := c.URL.Query().Get("key"); s != "" {
		var err error
		if withKey, err = strconv.ParseBool(s); err != nil {
			return domain.InvalidError("key must be true or false")
		}
	}
	if withKey {
		if _, err := apiauth.Authorize(c.Context(), apiauth.PrivateKeysRead); err != nil {
			return err
		}
	}
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	parts := [][]byte{v.LeafPEM, v.ChainPEM}
	if withKey {
		key, err := h.key(c, v)
		if err != nil {
			return err
		}
		if err := h.release(c, v, "pem"); err != nil {
			return err
		}
		parts = append(parts, key)
	}
	c.w.Header().Set("X-Certificate-Version", v.ID.String())
	var b strings.Builder
	for _, p := range parts {
		if len(p) > 0 {
			b.Write(p)
			if p[len(p)-1] != '\n' {
				b.WriteByte('\n')
			}
		}
	}
	return c.pem([]byte(b.String()))
}

type pfxRequest struct {
	Password string `json:"password"`
	// Format is modern, the default, or legacy.
	Format string `json:"format"`
}

func (r *pfxRequest) check() error {
	switch r.Format {
	case "":
		r.Format = "modern"
	case "modern", "legacy":
	default:
		return domain.InvalidError("format must be modern or legacy")
	}
	if n := utf8.RuneCountInString(r.Password); n < minPasswordLength || n > maxPasswordLength {
		return domain.InvalidError("password must have " + strconv.Itoa(minPasswordLength) + " to " + strconv.Itoa(maxPasswordLength) +
			" characters: it is all that protects the private key in the file, and short passwords are quickly guessed")
	}
	// PKCS#12 writes passwords in UCS-2.
	if strings.ContainsFunc(r.Password, func(c rune) bool { return c == 0 || c > 0xffff || c == utf8.RuneError }) {
		return domain.InvalidError("password has a character that PFX files do not support")
	}
	return nil
}

func (h *Handlers) getPFX(c *call) error {
	v, err := c.pathVersion()
	if err != nil {
		return err
	}
	var in pfxRequest
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	key, err := h.key(c, v)
	if err != nil {
		return err
	}
	file, err := storage.EncodePFX(v.LeafPEM, v.ChainPEM, key, in.Password, in.Format == "legacy")
	if err != nil {
		return err
	}
	if err := h.release(c, v, "pfx-"+in.Format); err != nil {
		return err
	}
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.Header().Set("Content-Type", "application/x-pkcs12")
	_, _ = c.w.Write(file) // #nosec G705 -- not shown by browsers
	return nil
}
