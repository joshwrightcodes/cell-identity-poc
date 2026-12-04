package e2e

// The pure rules of the store-loss test: the read count of the sampler and the comparison time of Argo CD. This file has no build tag.

import (
	"testing"
	"time"
)

// m9StoreMinReads is the fewest reads that make the sampler a proof: one at the start and one at the stop.
const m9StoreMinReads = 2

// m9StoreReadsEnough reports whether the sampler read often enough to prove that nothing was pruned.
func m9StoreReadsEnough(reads int) bool { return reads >= m9StoreMinReads }

// m9StoreComparedAfter reports whether a comparison of Argo CD (whole seconds) is surely not older than the refill. The refill time is cut
// up to the next whole second, so a comparison in the same second as the refill does not count.
func m9StoreComparedAfter(reconciled, refilledAt time.Time) bool {
	up := refilledAt.Truncate(time.Second)
	if up.Before(refilledAt) {
		up = up.Add(time.Second)
	}
	return !reconciled.Before(up)
}

// m9StoreRefreshWait is how long the test waits, from the first sight of the refill line, for a comparison of Argo CD before it asks for one.
const m9StoreRefreshWait = 30 * time.Second

// m9StoreRefreshDecision decides what the refilled check does about the comparison of Argo CD. line is the time of store_refilled and seen the
// time when the test first saw the line. requestedAt is the time of the hard refresh that the test made, or the zero time while it made none.
// pending reports whether the refresh annotation is still on the Application.
// Before a request, a comparison after the line is accepted, and without one the test requests a refresh once m9StoreRefreshWait has passed
// since seen. After a request, the test accepts only when Argo CD has removed the annotation and the comparison is not before the request
// time cut down to the whole second. The comparison time has whole seconds, so a comparison in the second of the request can follow it.
func m9StoreRefreshDecision(now, line, seen, requestedAt, reconciled time.Time, pending bool) (accept, request bool) {
	if !requestedAt.IsZero() {
		return !pending && !reconciled.Before(requestedAt.Truncate(time.Second)), false
	}
	if m9StoreComparedAfter(reconciled, line) {
		return true, false
	}
	return false, now.Sub(seen) >= m9StoreRefreshWait
}

func TestStoreRefreshDecision(t *testing.T) {
	line := time.Date(2026, 12, 1, 10, 0, 0, 400_000_000, time.UTC)
	sec := func(s int) time.Time { return time.Date(2026, 12, 1, 10, 0, s, 0, time.UTC) }
	req := time.Date(2026, 12, 1, 10, 0, 40, 300_000_000, time.UTC)
	for _, r := range []struct {
		name                         string
		now, requestedAt, reconciled time.Time
		pending                      bool
		accept, request              bool
	}{
		{"comparison after the line", sec(5), time.Time{}, sec(2), false, true, false},
		{"same second as the line", sec(5), time.Time{}, sec(0), false, false, false},
		{"no comparison 29 s after the line", line.Add(29 * time.Second), time.Time{}, sec(0), false, false, false},
		{"31 s after the line, request made", line.Add(31 * time.Second), time.Time{}, sec(0), false, false, true},
		{"comparison after the request, annotation gone", sec(50), req, sec(42), false, true, false},
		{"same second as the request, annotation gone", sec(50), req, sec(40), false, true, false},
		{"same second as the request, annotation pending", sec(50), req, sec(40), true, false, false},
		{"comparison after the request, annotation pending", sec(50), req, sec(42), true, false, false},
		{"comparison after the line but before the request, annotation gone", sec(50), req, sec(10), false, false, false},
		{"second before the request, annotation gone", sec(50), req, sec(39), false, false, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			accept, request := m9StoreRefreshDecision(r.now, line, line, r.requestedAt, r.reconciled, r.pending)
			if accept != r.accept || request != r.request {
				t.Errorf("accept %v request %v, want %v %v", accept, request, r.accept, r.request)
			}
		})
	}
}

func TestStoreReadsEnough(t *testing.T) {
	for reads, want := range map[int]bool{0: false, 1: false, 2: true, 7: true} {
		if got := m9StoreReadsEnough(reads); got != want {
			t.Errorf("%d reads: got %v, want %v", reads, got, want)
		}
	}
}

func TestStoreComparedAfter(t *testing.T) {
	refill := time.Date(2026, 11, 22, 20, 59, 49, 497e6, time.UTC)
	for name, c := range map[string]struct {
		rec  time.Time
		want bool
	}{
		"same second as the refill": {time.Date(2026, 11, 22, 20, 59, 49, 0, time.UTC), false},
		"next second":               {time.Date(2026, 11, 22, 20, 59, 50, 0, time.UTC), true},
		"earlier":                   {time.Date(2026, 11, 22, 20, 59, 40, 0, time.UTC), false},
		"much later":                {time.Date(2026, 11, 22, 21, 2, 0, 0, time.UTC), true},
		"zero time":                 {time.Time{}, false},
	} {
		if got := m9StoreComparedAfter(c.rec, refill); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	whole := time.Date(2026, 11, 22, 20, 59, 49, 0, time.UTC)
	if !m9StoreComparedAfter(whole, whole) {
		t.Errorf("a comparison at the refill second on a whole-second refill must count")
	}
}
