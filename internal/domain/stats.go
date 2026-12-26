package domain

import "time"

// CertificateStatsBreakdown is one inventory bucket (GROUP BY dimensions).
type CertificateStatsBreakdown struct {
	ProviderKind  string `json:"provider_kind"`
	Status        string `json:"status"`
	ACMEProvider  string `json:"acme_provider,omitempty"`
	ChallengeType string `json:"challenge_type,omitempty"`
	Count         int64  `json:"count"`
}

// CertificateStatsSnapshot is a point-in-time count of certificates in storage.
type CertificateStatsSnapshot struct {
	GeneratedAt time.Time                   `json:"generated_at"`
	Total       int64                       `json:"total"`
	Breakdowns  []CertificateStatsBreakdown `json:"breakdowns"`
}
