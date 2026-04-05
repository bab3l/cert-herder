package domain

import "time"

// CertRequestStatsBreakdown is one inventory bucket (GROUP BY dimensions).
type CertRequestStatsBreakdown struct {
	ProviderKind  string `json:"provider_kind"`
	Status        string `json:"status"`
	ACMEProvider  string `json:"acme_provider,omitempty"`
	ChallengeType string `json:"challenge_type,omitempty"`
	Count         int64  `json:"count"`
}

// CertRequestStatsSnapshot is a point-in-time count of certificate requests in storage.
type CertRequestStatsSnapshot struct {
	GeneratedAt time.Time                   `json:"generated_at"`
	Total       int64                       `json:"total"`
	Breakdowns  []CertRequestStatsBreakdown `json:"breakdowns"`
}
