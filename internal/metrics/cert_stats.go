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

// CertificatesDesc documents the primary inventory gauge.
var CertificatesDesc = prometheus.NewDesc(
	"cert_herder_certificates",
	"Current number of certificates stored, labeled by provider kind, lifecycle status, ACME directory (if any), and challenge type (if any).",
	[]string{"provider_kind", "status", "acme_provider", "challenge_type"},
	nil,
)

// ACMERenewalWindowDesc counts ACME certificates whose latest version is in the renewal window (same rule as the scheduler).
var ACMERenewalWindowDesc = prometheus.NewDesc(
	"cert_herder_acme_in_renewal_window",
	"ACME certificates whose latest not_after is within the configured renewal lead (excluding in-flight renewals).",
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

// DeliveriesDesc counts the places where a certificate's current version should be.
var DeliveriesDesc = prometheus.NewDesc(
	"cert_herder_deliveries",
	"Current certificate versions at their destinations, by state: delivered, pending, retrying after an error, failed or drifted.",
	[]string{"state"},
	nil,
)

type certStatsCollector struct {
	jobs   port.JobRunner
	repo   port.SystemRepository
	policy renewal.Policy
}

// NewCertStatsCollector builds a Prometheus collector that reads the DB on each scrape.
func NewCertStatsCollector(repo port.SystemRepository, jobs port.JobRunner, policy renewal.Policy) prometheus.Collector {
	return &certStatsCollector{repo: repo, jobs: jobs, policy: policy}
}

func (c *certStatsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- CertificatesDesc
	ch <- ACMERenewalWindowDesc
	ch <- JobsDesc
	ch <- DeliveriesDesc
}

func (c *certStatsCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := c.repo.AllCertificateStats(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(CertificatesDesc, err)
		return
	}
	for _, b := range snap.Breakdowns {
		ch <- prometheus.MustNewConstMetric(
			CertificatesDesc,
			prometheus.GaugeValue,
			float64(b.Count),
			b.ProviderKind,
			b.Status,
			b.ACMEProvider,
			b.ChallengeType,
		)
	}
	rows, err := c.repo.ListRenewalCandidates(ctx)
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

	deliveries, err := c.repo.CountDeliveries(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(DeliveriesDesc, err)
		return
	}
	for _, d := range deliveries {
		state := string(d.State)
		if d.Retrying {
			state = "retrying"
		}
		ch <- prometheus.MustNewConstMetric(DeliveriesDesc, prometheus.GaugeValue, float64(d.Total), state)
	}
}

// Handler serves Prometheus text exposition for Grafana or other scrapers.
func Handler(repo port.SystemRepository, jobs port.JobRunner, policy renewal.Policy) http.Handler {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewCertStatsCollector(repo, jobs, policy))
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}
