package web

import "github.com/cert-herder/cert-herder/internal/domain"

func apiKeyRowClass(k domain.APIKey) string {
	if k.RevokedAt != nil {
		return "revoked"
	}
	return ""
}
