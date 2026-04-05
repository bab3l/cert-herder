package clock

import "time"

// Clock supplies the current time (inject a fake in tests).
type Clock interface {
	Now() time.Time
}

// Real uses [time.Now].
type Real struct{}

func (Real) Now() time.Time { return time.Now() }
