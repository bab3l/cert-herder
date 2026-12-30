package audit

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bab3l/cert-herder/internal/domain"
)

// Anybody can cause refusals, in any number and from many addresses. So these limits apply to each kind of refusal
// as a whole, and not only to each address.
const (
	refusalPeriod = time.Hour
	// maxSingle is how many refusals in a period get an entry of their own. One more entry sums up the period.
	maxSingle = 8
	// maxCounted is for how many addresses, and names, refusals are counted separately.
	maxCounted = 1000
	shownMost  = 5

	maxText = 200 // bytes
)

// Text shortens what a stranger sent, and leaves out what a database or log may not take.
func Text(s string) string {
	short := s[:min(len(s), maxText)]
	short = strings.ReplaceAll(strings.ToValidUTF8(short, ""), "\x00", "")
	if len(s) > maxText {
		short += "..."
	}
	return short
}

type refusals struct {
	sync.Mutex
	periods map[domain.AuditAction]*period
}

// period counts the refusals of one kind since the first of them.
type period struct {
	began            time.Time
	total, single    int
	addresses, names tally
	seen             map[[2]string]bool // address and name of those with an entry of their own
	end              *time.Timer
}

// Refused records that a stranger was refused at path. name is what they called themselves, if anything. The first
// refusals for each address and name are stored at once, and all of a period together when it ends.
func (l *Logger) Refused(ctx context.Context, action domain.AuditAction, address, name, path string) {
	if l == nil || l.Repo == nil {
		return
	}
	name = Text(name)
	if !l.count(action, address, name) {
		return
	}
	_ = l.store(ctx, domain.DefaultTenant, &domain.AuditEvent{
		Actor: cmp.Or(name, "unknown"), Action: action, ResourceType: "http", ResourceID: Text(path), Details: map[string]string{"address": address},
	})
}

// count reports whether the refusal gets an entry of its own.
func (l *Logger) count(action domain.AuditAction, address, name string) bool {
	l.refused.Lock()
	defer l.refused.Unlock()
	p := l.refused.periods[action]
	if p == nil {
		p = &period{began: time.Now(), seen: map[[2]string]bool{}}
		p.end = time.AfterFunc(refusalPeriod, func() { l.finish(action, p) })
		if l.refused.periods == nil {
			l.refused.periods = map[domain.AuditAction]*period{}
		}
		l.refused.periods[action] = p
	}
	p.total++
	p.addresses.add(address)
	if name != "" {
		p.names.add(name)
	}
	who := [2]string{address, name}
	if p.single == maxSingle || p.seen[who] {
		return false
	}
	p.single++
	p.seen[who] = true
	return true
}

// Flush stores what was counted so far, for when the program ends.
func (l *Logger) Flush() {
	l.refused.Lock()
	periods := maps.Clone(l.refused.periods)
	l.refused.Unlock()
	for action, p := range periods {
		l.finish(action, p)
	}
}

func (l *Logger) finish(action domain.AuditAction, p *period) {
	l.refused.Lock()
	current := l.refused.periods[action] == p
	if current {
		delete(l.refused.periods, action)
	}
	l.refused.Unlock()
	if !current {
		return
	}
	p.end.Stop()
	if p.total == p.single {
		return // each has its own entry
	}
	details := map[string]string{
		"refused_in_total": strconv.Itoa(p.total), "since": p.began.UTC().Format(time.RFC3339),
		"addresses": p.addresses.size(), "most_from": p.addresses.most(),
	}
	if len(p.names.counts) > 0 {
		details["names"], details["most_for"] = p.names.size(), p.names.most()
	}
	_ = l.store(context.Background(), domain.DefaultTenant, &domain.AuditEvent{Actor: "unknown", Action: action, ResourceType: "http", Details: details})
}

// tally counts by address or name. When there is no room for another one, each count is lowered by one, and those at
// zero make room (the algorithm of Misra and Gries). So whatever makes up more than a small part of all is found, even
// if it comes last, and its count is too low by at most total/maxCounted.
type tally struct {
	counts  map[string]int
	lowered int
}

func (t *tally) add(key string) {
	if _, ok := t.counts[key]; ok || len(t.counts) < maxCounted {
		if t.counts == nil {
			t.counts = map[string]int{}
		}
		t.counts[key]++
		return
	}
	t.lowered++
	for k, n := range t.counts {
		if n == 1 {
			delete(t.counts, k)
		} else {
			t.counts[k] = n - 1
		}
	}
}

func (t *tally) size() string {
	if t.lowered > 0 {
		return "more than " + strconv.Itoa(maxCounted)
	}
	return strconv.Itoa(len(t.counts))
}

func (t *tally) most() string {
	keys := slices.SortedFunc(maps.Keys(t.counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(t.counts[b], t.counts[a]), cmp.Compare(a, b))
	})
	atLeast := ""
	if t.lowered > 0 {
		atLeast = "at least "
	}
	var out []string
	for _, k := range keys[:min(len(keys), shownMost)] {
		out = append(out, fmt.Sprintf("%q (%s%d)", k, atLeast, t.counts[k]))
	}
	return strings.Join(out, ", ")
}
