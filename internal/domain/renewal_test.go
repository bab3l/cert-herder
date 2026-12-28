package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestShouldRenewACME(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	lead := 30 * 24 * time.Hour
	stale := now.Add(-30 * time.Minute)
	rid := uuid.MustParse("00000000-0000-0000-0000-000000000001")

	t.Run("due", func(t *testing.T) {
		na := now.Add(20 * 24 * time.Hour) // expires in 20d < 30d lead
		r := RenewalCandidate{
			CertificateID: rid,
			NotAfter:      na,
		}
		if !ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected due")
		}
	})

	t.Run("not_due", func(t *testing.T) {
		na := now.Add(60 * 24 * time.Hour)
		r := RenewalCandidate{CertificateID: rid, NotAfter: na}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected not due")
		}
	})

	t.Run("sunset_past", func(t *testing.T) {
		sun := now.Add(-time.Hour)
		r := RenewalCandidate{CertificateID: rid, NotAfter: now, SunsetAt: &sun}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected blocked by sunset")
		}
	})

	t.Run("renewal_in_flight", func(t *testing.T) {
		started := now.Add(-5 * time.Minute)
		r := RenewalCandidate{
			CertificateID:    rid,
			NotAfter:         now,
			RenewalStartedAt: &started,
		}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected skip while renewing")
		}
	})
}

func TestShouldRenewACME_lifetimeAndBackoff(t *testing.T) {
	issued := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	tooLong := int((60 * day).Seconds())
	later := issued.Add(17 * time.Hour)
	for name, tc := range map[string]struct {
		life, age time.Duration
		lead      *int
		next      *time.Time
		want      bool
	}{
		"24h fresh":               {life: day, age: 0},
		"24h at two thirds":       {life: day, age: 16 * time.Hour, want: true},
		"24h waiting for backoff": {life: day, age: 16 * time.Hour, next: &later},
		"24h backoff over":        {life: day, age: 17 * time.Hour, next: &later, want: true},
		"45d fresh":               {life: 45 * day, age: 0},
		"45d at 31 days":          {life: 45 * day, age: 31 * day, want: true},
		"90d at 59 days":          {life: 90 * day, age: 59 * day},
		"90d at 60 days":          {life: 90 * day, age: 60 * day, want: true},
		"override over lifetime":  {life: 45 * day, age: 0, lead: &tooLong},
	} {
		t.Run(name, func(t *testing.T) {
			now := issued.Add(tc.age)
			r := RenewalCandidate{NotBefore: issued, NotAfter: issued.Add(tc.life), RenewalLeadSeconds: tc.lead, NextAttemptAt: tc.next}
			if got := ShouldRenewACME(r, now, 30*day, now.Add(-30*time.Minute)); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestShouldRenewACME_advice(t *testing.T) {
	issued := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	days := func(n int) *int { n *= 24 * 60 * 60; return &n }
	for name, tc := range map[string]struct {
		life              time.Duration // 90 days if zero
		advice            time.Duration // age at which to renew
		lead, profileLead *int
		want              time.Duration // age at which it is renewed
	}{
		"CA's moment":                     {advice: 50 * day, want: 50 * day},
		"a little after the default":      {advice: 63 * day, want: 63 * day},
		"too close to expiry":             {advice: 89 * day, want: 75 * day},
		"after expiry":                    {advice: 900 * day, want: 75 * day},
		"short-lived":                     {life: 6 * day, advice: 6 * day, want: 5 * day},
		"operator wants it earlier":       {advice: 63 * day, lead: days(40), want: 50 * day},
		"operator allows later":           {advice: 50 * day, lead: days(5), want: 50 * day},
		"operator's lead is the limit":    {advice: 89 * day, lead: days(5), want: 85 * day},
		"profile":                         {advice: 63 * day, profileLead: days(40), want: 50 * day},
		"certificate before profile":      {advice: 63 * day, lead: days(35), profileLead: days(40), want: 55 * day},
		"at once":                         {advice: -day, want: day},
		"at once, short-lived":            {life: 3 * time.Hour, advice: -day, want: time.Hour},
		"unreasonable lead is not obeyed": {advice: 70 * day, lead: days(100), want: 60 * day},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.life == 0 {
				tc.life = 90 * day
			}
			advice := issued.Add(tc.advice)
			r := RenewalCandidate{
				NotBefore: issued, NotAfter: issued.Add(tc.life), RenewAfter: &advice,
				VersionProvider: ACMELetsEncrypt, VersionCreatedAt: issued, RenewalLeadSeconds: tc.lead, ProfileLeadSeconds: tc.profileLead,
			}
			at := issued.Add(tc.want)
			for now, want := range map[time.Time]bool{at.Add(-time.Second): false, at: true} {
				if got := ShouldRenewACME(r, now, 30*day, now); got != want {
					t.Errorf("due at %s: %v", now.Sub(issued), got)
				}
			}
		})
	}
	lead := days(40)
	r := RenewalCandidate{NotBefore: issued, NotAfter: issued.Add(90 * day), ProfileLeadSeconds: lead}
	if now := issued.Add(50 * day); !ShouldRenewACME(r, now, 30*day, now) || ShouldRenewACME(r, now.Add(-1), 30*day, now) {
		t.Error("the profile's lead does not apply without advice")
	}
}

func TestShouldRenewACME_failedWithConfiguredIssuer(t *testing.T) {
	now, id := time.Now(), uuid.New()
	r := RenewalCandidate{Status: StatusFailed, NotBefore: now.Add(-time.Hour), NotAfter: now, IssuerID: &id}
	if !ShouldRenewACME(r, now, time.Hour, now) {
		t.Error("never tried again because it names no built-in provider")
	}
}

func TestRenewalRetryDelay(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		failures int
		left     time.Duration // zero means no certificate yet
		want     time.Duration
	}{
		{1, 0, 15 * time.Minute},
		{2, 0, 30 * time.Minute},
		{7, 0, 16 * time.Hour},
		{1000, 0, 24 * time.Hour},
		{1000, 30 * 24 * time.Hour, 24 * time.Hour},
		{1000, 8 * time.Hour, 2 * time.Hour},
		{1000, time.Minute, 15 * time.Minute},
		{1000, -time.Hour, time.Hour},
	} {
		var notAfter time.Time
		if tc.left != 0 {
			notAfter = now.Add(tc.left)
		}
		if got := RenewalRetryDelay(tc.failures, now, notAfter); got != tc.want {
			t.Errorf("%d failures, %v left: got %v want %v", tc.failures, tc.left, got, tc.want)
		}
	}
}

// However a new version comes to be due at once, it is not replaced before it reaches a minimum age.
func TestShouldRenewACME_minimumAge(t *testing.T) {
	ordered := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	lead := int((90*day - 30*time.Minute).Seconds())
	past := ordered.Add(-100 * day)
	for name, tc := range map[string]struct {
		backdated, left time.Duration
		advice          *time.Time
		lead            *int
		want            time.Duration // age at which it is renewed
	}{
		"lead almost the lifetime":  {backdated: time.Hour, left: 90*day - time.Hour, lead: &lead, want: day},
		"advice always in the past": {backdated: 25 * time.Hour, left: 65 * day, advice: &past, want: day},
		"short and backdated":       {backdated: 45 * time.Minute, left: 15 * time.Minute, want: 15 * time.Minute},
		"clock 70 days ahead":       {backdated: 70 * day, left: 20 * day, want: day},
		"expired on arrival":        {backdated: 91 * day, left: -day, want: 15 * time.Minute},
		"ten minutes from a CA":     {backdated: 30 * time.Second, left: 10 * time.Minute, advice: &past, want: 315 * time.Second},
		"a third of what was left":  {backdated: 10 * day, left: 30 * time.Hour, want: 10 * time.Hour},
	} {
		r := RenewalCandidate{
			ACMEProvider: ACMELetsEncrypt, VersionProvider: ACMELetsEncrypt, VersionCreatedAt: ordered,
			NotBefore: ordered.Add(-tc.backdated), NotAfter: ordered.Add(tc.left), RenewAfter: tc.advice, RenewalLeadSeconds: tc.lead,
		}
		due := func(age time.Duration) bool { return ShouldRenewACME(r, ordered.Add(age), 30*day, ordered) }
		if due(tc.want-time.Second) || !due(tc.want) {
			t.Errorf("%s: not renewed at the age of %s", name, tc.want)
		}
		r.VersionProvider = ""
		if !due(0) {
			t.Errorf("%s: an imported version had to wait", name)
		}
		r.VersionProvider, r.VersionCreatedAt = ACMELetsEncrypt, ordered.Add(70*day)
		if !due(0) {
			t.Errorf("%s: a version stored while the clock was ahead had to wait", name)
		}
	}
}

func TestRenewalTime_reason(t *testing.T) {
	issued := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	lead := func(n int) *int { n *= 24 * 60 * 60; return &n }
	advice := func(d time.Duration) *time.Time { a := issued.Add(d); return &a }
	for name, tc := range map[string]struct {
		r    RenewalCandidate
		want RenewalReason
		at   time.Duration
	}{
		"nothing said":     {RenewalCandidate{}, RenewalByLifetime, 60 * day},
		"CA":               {RenewalCandidate{RenewAfter: advice(50 * day)}, RenewalByCA, 50 * day},
		"CA too late":      {RenewalCandidate{RenewAfter: advice(89 * day)}, RenewalByCALate, 75 * day},
		"certificate":      {RenewalCandidate{RenewalLeadSeconds: lead(20)}, RenewalByLead, 70 * day},
		"profile":          {RenewalCandidate{ProfileLeadSeconds: lead(20)}, RenewalByLead, 70 * day},
		"before the CA":    {RenewalCandidate{RenewAfter: advice(63 * day), RenewalLeadSeconds: lead(40)}, RenewalByLead, 50 * day},
		"at once, too new": {RenewalCandidate{RenewAfter: advice(-day)}, RenewalByAge, day},
	} {
		tc.r.NotBefore, tc.r.NotAfter, tc.r.VersionCreatedAt, tc.r.VersionProvider = issued, issued.Add(90*day), issued, ACMELetsEncrypt
		if at, why := RenewalTime(tc.r, issued, 30*day); why != tc.want || !at.Equal(issued.Add(tc.at)) {
			t.Errorf("%s: %s after %s", name, why, at.Sub(issued))
		}
	}
}
