package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/cert-herder/cert-herder/internal/port"
)

// CertRequestsDesc documents the primary inventory gauge.
var CertRequestsDesc = prometheus.NewDesc(
	"cert_herder_cert_requests",
	"Current number of certificate requests stored, labeled by provider kind, lifecycle status, ACME directory (if any), and challenge type (if any).",
	[]string{"provider_kind", "status", "acme_provider", "challenge_type"},
	nil,
)

type certStatsCollector struct {
	repo port.CertRequestRepository
}

// NewCertStatsCollector builds a Prometheus collector that reads the DB on each scrape.
func NewCertStatsCollector(repo port.CertRequestRepository) prometheus.Collector {
	return &certStatsCollector{repo: repo}
}

func (c *certStatsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- CertRequestsDesc
}

func (c *certStatsCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := c.repo.CertRequestStats(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(CertRequestsDesc, err)
		return
	}
	for _, b := range snap.Breakdowns {
		ch <- prometheus.MustNewConstMetric(
			CertRequestsDesc,
			prometheus.GaugeValue,
			float64(b.Count),
			b.ProviderKind,
			b.Status,
			b.ACMEProvider,
			b.ChallengeType,
		)
	}
}

// Handler serves Prometheus text exposition for Grafana or other scrapers.
func Handler(repo port.CertRequestRepository) http.Handler {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewCertStatsCollector(repo))
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}
