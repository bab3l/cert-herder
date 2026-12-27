package jobs

import (
	"errors"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Result says how an attempt of j ended that returned err: done, postponed, retry or failed.
func Result(j *domain.Job, err error) string {
	var retry retryError
	var permanent permanentError
	switch {
	case err == nil:
		return "done"
	case errors.As(err, &permanent):
		return "failed"
	case errors.As(err, &retry) && retry.free:
		return "postponed"
	case j.Attempts >= j.MaxAttempts:
		return "failed"
	}
	return "retry"
}
