package api

import (
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/service/delivery"
)

type deliveryDTO struct {
	DestinationID string `json:"destination_id"`
	Path          string `json:"path,omitempty"`
	// Current is false for older versions and former destinations.
	Current       bool    `json:"current"`
	State         string  `json:"state"`
	VersionID     string  `json:"version_id,omitempty"`
	Sequence      int64   `json:"sequence,omitempty"`
	HasPrivateKey bool    `json:"has_private_key"`
	Revision      string  `json:"revision,omitempty"`
	LastError     string  `json:"last_error,omitempty"`
	NextAttemptAt *string `json:"next_attempt_at,omitempty"`
	DeliveredAt   *string `json:"delivered_at,omitempty"`
	CheckedAt     *string `json:"checked_at,omitempty"`
}

func (c *call) deliveryDTO(s delivery.Status) deliveryDTO {
	d := deliveryDTO{
		DestinationID: s.DestinationID.String(), Path: s.Path, Current: s.Current, State: string(s.State), Sequence: s.Sequence,
		HasPrivateKey: s.HasPrivateKey, Revision: s.Revision, LastError: c.errorText(s.LastError), NextAttemptAt: formatTimePtr(s.NextAttemptAt),
		DeliveredAt: formatTimePtr(s.DeliveredAt), CheckedAt: formatTimePtr(s.CheckedAt),
	}
	if s.VersionID != uuid.Nil {
		d.VersionID = s.VersionID.String()
	}
	return d
}

func (c *call) deliveries(id uuid.UUID) ([]delivery.Status, error) {
	return delivery.List(c.Context(), c.store, id, time.Now())
}

func (h *Handlers) listDeliveries(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	list, err := c.deliveries(cert.ID)
	if err != nil {
		return err
	}
	if list, err = paged(c, list, func(s *delivery.Status) string {
		order := "1"
		if s.Current {
			order = "0"
		}
		return order + highestFirst(s.Sequence, s.DestinationID.String()+s.VersionID.String())
	}); err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, c.deliveryDTO))
}

func (h *Handlers) deliver(c *call) error {
	cert, err := c.pathCertificate()
	if err != nil {
		return err
	}
	if err := h.Delivery.DeliverNow(c.Context(), c.caller.TenantID, cert.ID); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditJobRequest, resourceCertificate, cert.ID.String(), map[string]string{"kind": string(domain.JobDeliver)})
	list, err := c.deliveries(cert.ID)
	if err != nil {
		return err
	}
	return c.json(http.StatusAccepted, mapSlice(list, c.deliveryDTO))
}

// hintDelivery makes a change to the certificate take effect soon. Without it, that happens a little later.
func (h *Handlers) hintDelivery(c *call, id uuid.UUID) {
	if err := h.Delivery.VersionStored(c.Context(), c.caller.TenantID, id); err != nil {
		slog.ErrorContext(c.Context(), "queue deliveries", "certificate_id", id, "error", err)
	}
}

// worstFirst orders the states a certificate can have at its destinations.
var worstFirst = []domain.DeliveryState{domain.DeliveryFailed, domain.DeliveryDrifted, domain.DeliveryPending, domain.DeliveryDelivered}

// deliveryStates returns the worst state of each certificate's current version, with a single query. Pass nil
// for all certificates. Those without destinations are left out.
func (c *call) deliveryStates(id *uuid.UUID) (map[uuid.UUID]string, error) {
	list, err := c.store.DeliverySummaries(c.Context(), id)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID]string{}
	for _, s := range list {
		old, seen := out[s.CertificateID]
		if !seen || slices.Index(worstFirst, s.State) < slices.Index(worstFirst, domain.DeliveryState(old)) {
			out[s.CertificateID] = string(s.State)
		}
	}
	return out, nil
}

func (c *call) certificateJSON(status int, cert domain.Certificate) error {
	states, err := c.deliveryStates(&cert.ID)
	if err != nil {
		return err
	}
	dto := toDTO(cert)
	dto.DeliveryState = states[cert.ID]
	collections, err := c.store.Collections(c.Context(), &cert.ID)
	if err != nil {
		return err
	}
	dto.setCollection(collections[cert.ID])
	return c.json(status, dto)
}
