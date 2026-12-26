package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/renewal"
)

// CertRequestsDesc documents the primary inventory gauge.
var CertRequestsDesc = prometheus.NewDesc(
	"cert_herder_cert_requests",
	"Current number of certificate requests stored, labeled by provider kind, lifecycle status, ACME directory (if any), and challenge type (if any).",
	[]string{"provider_kind", "status", "acme_provider", "challenge_type"},
	nil,
)

// ACMERenewalWindowDesc counts ACME requests whose latest cert is in the renewal window (same rule as the scheduler).
var ACMERenewalWindowDesc = prometheus.NewDesc(
	"cert_herder_acme_in_renewal_window",
	"ACME certificate requests whose latest not_after is within the configured renewal lead (excluding in-flight renewals).",
	nil,
	nil,
)

// JobsDesc counts background jobs. Finished jobs are kept for 30 days.
var JobsDesc = prometheus.NewDesc(
	"cert_herder_jobs",
	"Background jobs stored, by kind and state. Jobs waiting for a retry are queued.",
	[]string{"kind", "state"},
	nil,
)

type certStatsCollector struct {
	jobs   port.JobRepository
	repo   port.CertRequestRepository
	policy renewal.Policy
}

// NewCertStatsCollector builds a Prometheus collector that reads the DB on each scrape.
func NewCertStatsCollector(repo port.CertRequestRepository, jobs port.JobRepository, policy renewal.Policy) prometheus.Collector {
	return &certStatsCollector{repo: repo, jobs: jobs, policy: policy}
}

func (c *certStatsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- CertRequestsDesc
	ch <- ACMERenewalWindowDesc
	ch <- JobsDesc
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
	rows, err := c.repo.ListACMERenewalScanRows(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(ACMERenewalWindowDesc, err)
		return
	}
	now := time.Now().UTC()
	stale := c.policy.StaleBefore(now)
	lead := c.policy.DefaultLead
	var n int
	for _, row := range rows {
		if domain.ShouldRenewACME(row, now, lead, stale) {
			n++
		}
	}
	ch <- prometheus.MustNewConstMetric(ACMERenewalWindowDesc, prometheus.GaugeValue, float64(n))

	counts, err := c.jobs.CountJobs(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(JobsDesc, err)
		return
	}
	for _, j := range counts {
		ch <- prometheus.MustNewConstMetric(JobsDesc, prometheus.GaugeValue, float64(j.Total), string(j.Kind), string(j.State))
	}
}

// Handler serves Prometheus text exposition for Grafana or other scrapers.
func Handler(repo port.CertRequestRepository, jobs port.JobRepository, policy renewal.Policy) http.Handler {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewCertStatsCollector(repo, jobs, policy))
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}
