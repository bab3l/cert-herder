package web

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/a-h/templ"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestAssess(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	vault := uuid.New()
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	// Automatic, 90 days, issued 10 days ago.
	base := func() domain.CertificateOverview {
		return domain.CertificateOverview{
			RenewalEnabled: true,
			RenewalCandidate: domain.RenewalCandidate{
				ProviderKind: domain.ProviderKindACME, VersionID: uuid.New(), NotBefore: now.Add(-10 * day), NotAfter: now.Add(80 * day), VersionCreatedAt: now.Add(-10 * day), Status: domain.StatusIssued,
			},
		}
	}
	left := func(o *domain.CertificateOverview, d time.Duration) {
		o.NotAfter = now.Add(d)
		o.NotBefore = o.NotAfter.Add(-90 * day)
		o.VersionCreatedAt = o.NotBefore
	}
	for name, tc := range map[string]struct {
		change  func(*domain.CertificateOverview)
		label   string
		level   level
		kinds   string
		renewal string
	}{
		"fine":                    {func(*domain.CertificateOverview) {}, "Valid", good, "", "Renewal on 2026-07-21 12:00 UTC (in 50 days): 30 days before expiry, which is the default"},
		"own lead":                {func(o *domain.CertificateOverview) { n := 20 * daySeconds; o.RenewalLeadSeconds = &n }, "Valid", good, "", "20 days before expiry, because of the setting on the certificate"},
		"profile's lead":          {func(o *domain.CertificateOverview) { n := 20 * daySeconds; o.ProfileLeadSeconds = &n }, "Valid", good, "", "because of the setting on the profile"},
		"lead too long":           {func(o *domain.CertificateOverview) { n := 100 * daySeconds; o.ProfileLeadSeconds = &n }, "Valid", good, "", "30 days before expiry, because the time set on the profile is longer"},
		"due just now":            {func(o *domain.CertificateOverview) { left(o, 30*day-time.Minute) }, "Valid", good, "", "Renewal on"},
		"renewal stuck":           {func(o *domain.CertificateOverview) { left(o, 20*day) }, "Expires soon", warning, issueExpiring, "should have been renewed"},
		"being renewed":           {func(o *domain.CertificateOverview) { left(o, 20*day); o.JobState = domain.JobRunning }, "In progress", neutral, issueWaiting, "should have been renewed"},
		"renewal off":             {func(o *domain.CertificateOverview) { left(o, 5*day); o.RenewalEnabled = false }, "Expires soon", bad, issueExpiring, "turned off"},
		"off, long valid":         {func(o *domain.CertificateOverview) { o.RenewalEnabled = false }, "Valid", good, "", "turned off"},
		"manual":                  {func(o *domain.CertificateOverview) { left(o, 20*day); o.ProviderKind = domain.ProviderKindManual }, "Expires soon", warning, issueExpiring, "Upload a new version"},
		"expired":                 {func(o *domain.CertificateOverview) { left(o, -day); o.ProviderKind = domain.ProviderKindManual }, "Expired", bad, issueExpired, ""},
		"retired":                 {func(o *domain.CertificateOverview) { left(o, -day); o.SunsetAt = at(-3 * day); o.KeyExposed = true }, "Ended", neutral, issueEnded, "Renewal stopped on"},
		"ends before the renewal": {func(o *domain.CertificateOverview) { left(o, 20*day); o.SunsetAt = at(-20 * day) }, "Valid", good, "", "stopped"},
		"fails": {func(o *domain.CertificateOverview) {
			left(o, 20*day)
			o.Failures, o.JobError, o.NextAttemptAt = 2, "CA is down", at(3*time.Hour)
		}, "Issuing failed", bad, issueFailed + " " + issueExpiring, "after 2 failures"},
		"revoked": {func(o *domain.CertificateOverview) { o.Status = domain.StatusRevoked }, "Revoked", bad, issueRevoked, "revoked"},
		"revocation unfinished": {func(o *domain.CertificateOverview) {
			o.Status = domain.StatusRevoked
			o.RevocationPendingUntil = at(day)
		}, "Revocation not finished", bad, issueUnconfirmed, "revoked"},
		"of an older version": {func(o *domain.CertificateOverview) { o.RevocationPendingUntil = at(day) }, "Revocation not finished", bad, issueUnconfirmed, ""},
		"until it expired":    {func(o *domain.CertificateOverview) { o.RevocationPendingUntil = at(-day) }, "Valid", good, "", ""},
		"exposed":             {func(o *domain.CertificateOverview) { o.KeyExposed = true }, "Key exposed", warning, issueExposed, ""},
		"never":               {func(o *domain.CertificateOverview) { o.VersionID = uuid.Nil; o.NotAfter = time.Time{} }, "Not issued", neutral, issueWaiting, "once a certificate has been issued"},
		"undelivered": {func(o *domain.CertificateOverview) {
			o.Undelivered = []domain.Undelivered{{DestinationID: vault, State: domain.DeliveryPending}}
		}, "Being delivered", neutral, issueWaiting, ""},
		"refused": {func(o *domain.CertificateOverview) {
			o.Undelivered = []domain.Undelivered{{DestinationID: vault, State: domain.DeliveryFailed, LastError: "no"}}
		}, "Not delivered", bad, issueDelivery, ""},
	} {
		t.Run(name, func(t *testing.T) {
			o := base()
			tc.change(&o)
			h := assess(&o, map[uuid.UUID]string{vault: "vault"}, now, 30*day)
			var kinds []string
			for _, i := range h.issues {
				kinds = append(kinds, i.kind)
			}
			if h.label() != tc.label || h.level() != tc.level || strings.Join(kinds, " ") != tc.kinds || !strings.Contains(h.renewal, tc.renewal) {
				t.Errorf("%s, %s, %v, %q", h.label(), h.level().class(), h.issues, h.renewal)
			}
		})
	}
}

func TestOverview_technicalTexts(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	const answer = "<403> from https://vault.test/v1/kv: permission denied"
	d, err := s.data.GetDestination(t.Context(), uuid.MustParse(f.destination))
	s.must(err)
	s.must(s.data.SaveDelivery(t.Context(), &domain.Delivery{
		VersionID: uuid.MustParse(f.version), DestinationID: d.ID, State: domain.DeliveryFailed, LastError: answer, Path: "site", DestinationRevision: d.Revision,
	}))
	s.contains(s.get("/"), "<p>vault did not accept it.</p><details><summary>Technical details</summary><p class=\"error\">&lt;403&gt; from https://vault.test/v1/kv: permission denied.</p></details>")
	s.contains(s.get("/web/certificates/"+f.cert), "vault did not accept it.")
	// Long names break after dots, and are still escaped.
	if got := string(mustRender(t, dotted("<b>.example.com"))); got != "&lt;b&gt;.<wbr>example.<wbr>com" {
		t.Error(got)
	}
}

func mustRender(t *testing.T, c templ.Component) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := c.Render(t.Context(), &b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (s *site) manyCertificates(n int) {
	s.Helper()
	for i, name := range many(n) {
		c := &domain.Certificate{Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{name, "alias." + name}, Status: domain.StatusIssued}
		s.must(s.data.CreateCertificate(s.Context(), c))
		s.must(s.data.InsertCertificateVersion(s.Context(), &domain.CertificateVersion{
			CertificateID: c.ID, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Duration(200-i%150) * 24 * time.Hour),
		}))
	}
}

func TestOverview_filterAndPages(t *testing.T) {
	s := newSite(t)
	s.contains(s.get("/"), "There are no certificates yet")
	s.manyCertificates(120)
	first := s.get("/")
	s.contains(first, "120 certificates, page 1 of 3", "host-00000", "host-00049", `href="/?page=2#all"`, "Nothing needs attention")
	s.lacks(first, "host-00050")
	s.contains(s.get("/?page=3"), "host-00119", `rel="prev"`)
	s.contains(s.get("/?page=99"), "page 3 of 3")
	s.contains(s.get("/?page=x"), "page 1 of 3")
	s.contains(s.get("/?q=ALIAS.host-0011"), "10 certificates of 120", `value="ALIAS.host-0011"`)
	s.contains(s.get("/?q=nothing"), "No certificate fits")
	s.contains(s.get("/?state=expired"), "0 certificates of 120")
	soon := s.get("/?expires=90") // the one that expires first comes first
	if a, b := strings.Index(soon, "host-00119"), strings.Index(soon, "host-00118"); a < 0 || a > b {
		t.Error("not in order of expiry")
	}
	s.contains(s.get("/?expires=90&q=host&page=1"), "10 certificates of 120")
}

func TestOverview_attention(t *testing.T) {
	s := newSite(t)
	for i := range groupSize + 2 {
		name := fmt.Sprintf("old-%d", i)
		c := &domain.Certificate{Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{"a.test"}, Status: domain.StatusIssued}
		s.must(s.data.CreateCertificate(t.Context(), c))
		s.must(s.data.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
			CertificateID: c.ID, NotBefore: time.Now().AddDate(0, 0, -9), NotAfter: time.Now().AddDate(0, 0, -1),
		}))
	}
	page := s.get("/")
	s.contains(page, "Needs attention", "Show all 7", `href="/?state=expired#all"`)
	s.contains(s.get("/?state=expired"), "7 certificates of 7")
	s.contains(s.get("/?state=valid"), "0 certificates of 7")
}

func BenchmarkOverview(b *testing.B) {
	s := newSite(b)
	s.manyCertificates(10_000)
	for b.Loop() {
		s.get("/?q=host-09")
	}
}
