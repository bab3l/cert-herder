package dns

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
)

const (
	apiAttempts    = 10 // spans about a minute of throttling
	attemptTimeout = 15 * time.Second
)

// Route 53 allows an account 10 requests a second, with bursts of 50. Staying well below leaves
// room for other programs, such as Terraform.
var (
	apiPace    = newPacer(250 * time.Millisecond)
	apiRetries = retry.NewStandard()
)

// pacer spaces out requests across the whole process, since separate issuances share an account.
type pacer struct {
	turn     chan struct{} // holds one item while someone waits for next; the others queue for it
	next     time.Time     // guarded by turn
	interval time.Duration
}

func newPacer(interval time.Duration) *pacer {
	return &pacer{turn: make(chan struct{}, 1), interval: interval}
}

// wait returns when the caller may make a request. A caller that gives up takes no time from the others.
func (p *pacer) wait(ctx context.Context) error {
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.turn }()
	if err := sleep(ctx, time.Until(p.next)); err != nil {
		return err
	}
	p.next = time.Now().Add(p.interval)
	return nil
}

// call makes a paced request and retries it if that can help. It replaces the SDK's retries,
// which are not paced, and stop once a client has used up its retry quota.
//
// A write must not be abandoned in flight: it could still be applied after cleanup had looked for
// it. With detached set, the end of ctx only prevents further attempts.
func call[T any](ctx context.Context, detached bool, request func(context.Context) (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		var none T
		if err := apiPace.wait(ctx); err != nil {
			return none, err
		}
		actx := ctx
		if detached {
			actx = context.WithoutCancel(ctx)
		}
		actx, cancel := context.WithTimeout(actx, attemptTimeout)
		out, err := request(actx)
		timedOut := actx.Err() != nil
		cancel()
		if err == nil {
			return out, nil
		}
		if attempt == apiAttempts || !timedOut && !apiRetries.IsErrorRetryable(err) {
			return none, err
		}
		delay, derr := apiRetries.RetryDelay(attempt, err)
		if derr != nil {
			return none, err
		}
		if serr := sleep(ctx, delay); serr != nil {
			return none, fmt.Errorf("%w; last answer: %w", serr, err)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil || d <= 0 {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
