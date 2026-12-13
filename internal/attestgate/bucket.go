package attestgate

import (
	"net/netip"
	"sync"
	"time"
)

// maxSources bounds the table of the rate buckets.
const maxSources = 4096

type bucket struct {
	tokens float64
	at     time.Time
}

// rates holds one token bucket for each source. A bucket starts full and refills rate tokens each second.
type rates struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	now   func() time.Time
	m     map[netip.Addr]*bucket
}

func newRates(rate float64, burst int, now func() time.Time) *rates {
	return &rates{rate: rate, burst: float64(burst), now: now, m: map[netip.Addr]*bucket{}}
}

// refilled returns the tokens of b at now. The caller holds mu.
func (r *rates) refilled(b *bucket, now time.Time) float64 {
	t := b.tokens
	if el := now.Sub(b.at); el > 0 {
		t += el.Seconds() * r.rate
	}
	return min(t, r.burst)
}

// take spends one token of the source and reports whether it had one.
func (r *rates) take(ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	b, ok := r.m[ip]
	if !ok {
		r.makeRoom(now)
		b = &bucket{tokens: r.burst, at: now}
		r.m[ip] = b
	}
	t := r.refilled(b, now)
	b.tokens, b.at = t, now
	if t < 1 {
		return false
	}
	b.tokens--
	return true
}

// makeRoom drops the full buckets when the table is at its bound, and the fullest one when none is full.
func (r *rates) makeRoom(now time.Time) {
	if len(r.m) < maxSources {
		return
	}
	var fullest netip.Addr
	best := -1.0
	for ip, b := range r.m {
		t := r.refilled(b, now)
		if t >= r.burst {
			delete(r.m, ip)
			continue
		}
		if t > best {
			best, fullest = t, ip
		}
	}
	if len(r.m) >= maxSources {
		delete(r.m, fullest)
	}
}
