package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/fairslots"
	"github.com/cert-herder/cert-herder/internal/service/importer"
)

const (
	importPath = "/certificates/import"
	// maxImportBody is for base64, so it allows about 6 MiB of files.
	maxImportBody = 8 << 20

	maxUploads       = 4 // processed at a time, since each is held in memory
	maxUploadsTenant = 2
	uploadWait       = 10 * time.Second
	uploadTime       = 20 * time.Second // to receive one
)

func bodyLimit(path string) int64 {
	if path == importPath {
		return maxImportBody
	}
	return maxBody
}

func (h *Handlers) importRoutes() []route {
	slots := fairslots.New(maxUploads, maxUploadsTenant)
	return []route{
		{"POST", importPath, apiauth.CertificatesWrite, withSlot(slots, h.importCertificates)},
		{"POST", "/certificates/{id}/versions", apiauth.CertificatesWrite, withSlot(slots, h.uploadVersion)},
	}
}

// withSlot runs the handler when there is room for the tenant in slots, for which it waits a little.
func withSlot(slots *fairslots.Slots, handle func(*call) error) func(*call) error {
	return func(c *call) error {
		wait, cancel := context.WithTimeout(c.Context(), uploadWait)
		defer cancel()
		release, err := slots.Acquire(wait, string(c.caller.TenantID))
		if err != nil {
			if c.Context().Err() != nil {
				return c.Context().Err()
			}
			c.w.Header().Set("Retry-After", strconv.Itoa(int(uploadWait.Seconds())))
			return apierr.New(http.StatusServiceUnavailable, "busy", "too many uploads at the moment; try again later")
		}
		defer release()
		return handle(c)
	}
}

// decodeUpload is decode for clients that hold one of the few places while they send.
func (c *call) decodeUpload(v any) error {
	control := http.NewResponseController(c.w)
	// Not every ResponseWriter has deadlines; those of the server do.
	_ = control.SetReadDeadline(time.Now().Add(uploadTime))
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	err := c.decode(v)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return apierr.New(http.StatusRequestTimeout, "timeout", "the request body took too long to arrive")
	}
	return err
}

type fileInput struct {
	Name    string `json:"name"`
	Content []byte `json:"content"` // base64 in JSON
}

func toInputs(files []fileInput) ([]certimport.Input, error) {
	var out []certimport.Input
	for i, f := range files {
		if f.Name == "" || len(f.Name) > 1024 {
			return nil, domain.InvalidError("files[" + strconv.Itoa(i) + "].name must have 1 to 1024 characters")
		}
		out = append(out, certimport.NewInput(f.Name, f.Content))
	}
	return out, nil
}

type importInput struct {
	Files          []fileInput `json:"files"`
	Passwords      []string    `json:"passwords"`
	DryRun         bool        `json:"dry_run"`
	WithKey        []string    `json:"with_key"`
	Name           string      `json:"name"`
	ConsumerID     *uuid.UUID  `json:"consumer_id"`
	ProfileID      *uuid.UUID  `json:"profile_id"`
	DestinationIDs []uuid.UUID `json:"destination_ids"`
	KeyExposed     *bool       `json:"key_exposed"`
}

func (h *Handlers) importCertificates(c *call) error {
	var in importInput
	if err := c.decodeUpload(&in); err != nil {
		return err
	}
	if len(in.Files) == 0 {
		return domain.InvalidError("files must have at least one entry")
	}
	files, err := toInputs(in.Files)
	if err != nil {
		return err
	}
	req := importer.Request{
		Files:     files,
		Passwords: certimport.NewPasswords(in.Passwords...), DryRun: in.DryRun, Name: in.Name,
		ConsumerID: in.ConsumerID, ProfileID: in.ProfileID, KeyExposed: in.KeyExposed, WithKey: in.WithKey,
		SetDestinations: func(cert *domain.Certificate) error { return h.setDestinations(c, cert, uniqueIDs(in.DestinationIDs)) },
	}
	result, err := h.Import.Import(c.Context(), importer.Caller{Principal: c.caller, Store: c.store}, req)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, result)
}

type versionInput struct {
	Files          []fileInput `json:"files"`
	Passwords      []string    `json:"passwords"`
	CertificatePEM string      `json:"certificate_pem"`
	ChainPEM       string      `json:"chain_pem"`
	PrivateKeyPEM  string      `json:"private_key_pem"`
	KeyExposed     *bool       `json:"key_exposed"`
	Force          bool        `json:"force"`
}

type uploadedDTO struct {
	versionDTO
	Findings []certimport.Finding `json:"findings"`
}

func (h *Handlers) uploadVersion(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	var in versionInput
	if err := c.decodeUpload(&in); err != nil {
		return err
	}
	files, err := toInputs(in.Files)
	if err != nil {
		return err
	}
	up, err := h.Import.Upload(c.Context(), importer.Caller{Principal: c.caller, Store: c.store}, cert, importer.Upload{
		Files: files, Passwords: certimport.NewPasswords(in.Passwords...),
		Certificate: []byte(in.CertificatePEM), Chain: []byte(in.ChainPEM), PrivateKey: []byte(in.PrivateKeyPEM),
		KeyExposed: in.KeyExposed, Force: in.Force,
	})
	if err != nil {
		return err
	}
	status := http.StatusCreated
	if up.Existing {
		status = http.StatusOK
	}
	return c.json(status, uploadedDTO{toVersionDTO(up.Version), slices.Concat([]certimport.Finding{}, up.Findings)})
}
