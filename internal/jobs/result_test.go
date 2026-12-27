package jobs

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestResult(t *testing.T) {
	bad := errors.New("bad")
	for _, tc := range []struct {
		err      error
		attempts int
		want     string
	}{
		{nil, 3, "done"},
		{bad, 1, "retry"},
		{bad, 3, "failed"},
		{RetryAt(bad, time.Now()), 1, "retry"},
		{RetryAt(bad, time.Now()), 3, "failed"},
		{Postpone(bad, time.Now()), 3, "postponed"},
		{fmt.Errorf("x: %w", Permanent(bad)), 1, "failed"},
	} {
		if got := Result(&domain.Job{Attempts: tc.attempts, MaxAttempts: 3}, tc.err); got != tc.want {
			t.Errorf("%v at attempt %d: %s, want %s", tc.err, tc.attempts, got, tc.want)
		}
	}
}
