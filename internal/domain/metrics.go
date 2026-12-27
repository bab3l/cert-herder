package domain

import "time"

// ExpiryCount is the number of certificates whose current version expires within a range of time.
type ExpiryCount struct {
	In        string // expired, 0-1d, 1-7d, 7-14d, 14-30d, 30-90d or 90d+
	Automatic bool   // renewed without anybody doing something
	First     time.Time
	Total     int64
}

// DueJobs are the jobs of one kind that could run but were not started yet.
type DueJobs struct {
	Kind  JobKind
	Since time.Time // when the oldest became due
	Total int64
}
