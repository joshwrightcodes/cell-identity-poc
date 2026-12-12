package clusterjwt

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc/metadata"
)

// ClientIPKey is the gRPC metadata key in which SPIRE passes the peer address to a node attestor.
const ClientIPKey = "X-Forwarded-Client-IP"

const (
	flushEvery        = 5 * time.Second
	maxLimitsFileSize = 8 << 20
)

// sharedSource is the key of every attestation that has no usable source, when require_source is off.
var sharedSource = netip.IPv4Unspecified()

// sourceFrom returns the peer address in the first value of ClientIPKey, unmapped. It reports false for an
// absent, unparsable or loopback value.
func sourceFrom(ctx context.Context) (netip.Addr, bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return netip.Addr{}, false
	}
	vals := md.Get(ClientIPKey)
	if len(vals) == 0 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(vals[0])
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsLoopback() {
		return netip.Addr{}, false
	}
	return ip, true
}

// sourceState is the failure bucket of one source. A source below a full bucket has an entry.
type sourceState struct {
	IP     netip.Addr `json:"ip"`
	Tokens float64    `json:"tokens"`
	At     time.Time  `json:"at"`
}

type sourceConfig struct {
	failures int
	refill   time.Duration
	inflight int
	max      int
	path     string
}

// sourceLimits holds the failure bucket and the in-flight cap of each source. A bucket starts full, takes
// one token for each charged refusal, and refills one token each refill period.
type sourceLimits struct {
	cfg  sourceConfig
	now  func() time.Time
	warn func(msg string, kv ...any)
	gate *gate

	mu      sync.Mutex
	buckets map[netip.Addr]*sourceState
	// every is the shortest time between two writes of the limits file. It is guarded by mu.
	every time.Duration

	// flushMu orders the file writes. The fields below it are guarded by mu.
	flushMu   sync.Mutex
	dirty     bool
	lastWrite time.Time
	timer     *time.Timer
	closed    bool
}

func newSourceLimits(cfg sourceConfig, now func() time.Time, warn func(string, ...any)) *sourceLimits {
	return &sourceLimits{cfg: cfg, now: now, warn: warn, gate: newGate(cfg.inflight), buckets: map[netip.Addr]*sourceState{}, every: flushEvery}
}

// refilled returns the tokens of b at now. The caller holds mu.
func (s *sourceLimits) refilled(b *sourceState, now time.Time) float64 {
	t := b.Tokens
	if el := now.Sub(b.At); el > 0 {
		t += float64(el) / float64(s.cfg.refill)
	}
	return min(t, float64(s.cfg.failures))
}

// allow reports whether the source has a token left. It takes none.
func (s *sourceLimits) allow(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[ip]
	return !ok || s.refilled(b, s.now()) >= 1
}

// charge takes one token of the source.
func (s *sourceLimits) charge(ip netip.Addr) {
	now := s.now()
	s.mu.Lock()
	b, ok := s.buckets[ip]
	if !ok {
		s.makeRoom()
		b = &sourceState{IP: ip, Tokens: float64(s.cfg.failures), At: now}
		s.buckets[ip] = b
	}
	b.Tokens, b.At = max(0, s.refilled(b, now)-1), now
	s.mu.Unlock()
	s.touch()
}

// makeRoom drops the fullest bucket when the table is at its bound. The caller holds mu.
func (s *sourceLimits) makeRoom() {
	if len(s.buckets) == 0 || len(s.buckets) < s.cfg.max {
		return
	}
	now := s.now()
	var drop netip.Addr
	best := -1.0
	for ip, b := range s.buckets {
		if t := s.refilled(b, now); t > best || (t == best && ip.Less(drop)) {
			best, drop = t, ip
		}
	}
	delete(s.buckets, drop)
}

func (s *sourceLimits) acquire(ip netip.Addr) bool { return s.gate.acquire(ip.String()) }

func (s *sourceLimits) release(ip netip.Addr) { s.gate.release(ip.String()) }

// limited returns the number of sources with an empty bucket.
func (s *sourceLimits) limited() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, n := s.now(), 0
	for _, b := range s.buckets {
		if s.refilled(b, now) < 1 {
			n++
		}
	}
	return n
}

// snapshot returns the sources below a full bucket, sorted by address, with at most max entries. It keeps
// the emptiest buckets.
func (s *sourceLimits) snapshot() []sourceState {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]sourceState, 0, len(s.buckets))
	for ip, b := range s.buckets {
		t := s.refilled(b, now)
		if t >= float64(s.cfg.failures) {
			delete(s.buckets, ip)
			continue
		}
		out = append(out, sourceState{IP: ip, Tokens: t, At: now})
	}
	if len(out) > s.cfg.max {
		sort.Slice(out, func(i, j int) bool {
			if out[i].Tokens != out[j].Tokens {
				return out[i].Tokens < out[j].Tokens
			}
			return out[i].IP.Less(out[j].IP)
		})
		out = out[:s.cfg.max]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out
}

// seed adds saved buckets, and keeps the emptiest max of all buckets. A bucket in the future is taken as written now.
func (s *sourceLimits) seed(in map[netip.Addr]sourceState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for ip, b := range in {
		if b.At.After(now) {
			b.At = now
		}
		b.Tokens = min(max(b.Tokens, 0), float64(s.cfg.failures))
		c := b
		s.buckets[ip] = &c
	}
	if len(s.buckets) <= s.cfg.max {
		return
	}
	type kept struct {
		ip     netip.Addr
		tokens float64
	}
	all := make([]kept, 0, len(s.buckets))
	for ip, b := range s.buckets {
		all = append(all, kept{ip, s.refilled(b, now)})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].tokens != all[j].tokens {
			return all[i].tokens < all[j].tokens
		}
		return all[i].ip.Less(all[j].ip)
	})
	for _, k := range all[s.cfg.max:] {
		delete(s.buckets, k.ip)
	}
}

// touch schedules a write of the limits file. A write takes place at most once each flushEvery.
func (s *sourceLimits) touch() {
	if s.cfg.path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = true
	if s.closed || s.timer != nil {
		return
	}
	wait := max(0, s.every-time.Since(s.lastWrite))
	s.timer = time.AfterFunc(wait, func() {
		s.mu.Lock()
		s.timer = nil
		s.mu.Unlock()
		s.flush()
	})
}

// flush writes the file when the buckets changed since the last write.
func (s *sourceLimits) flush() {
	if s.cfg.path == "" {
		return
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	dirty := s.dirty
	s.dirty = false
	s.lastWrite = time.Now()
	s.mu.Unlock()
	if !dirty {
		return
	}
	if err := writeLimits(s.cfg.path, s.snapshot()); err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		s.warn("limits_file_write_failed", "file", s.cfg.path, "reason", err.Error())
	}
}

// close stops the timer and writes the file once more.
func (s *sourceLimits) close() {
	s.mu.Lock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
	s.flush()
}
