package attestgate

import (
	"net/netip"
	"testing"
	"time"
)

func TestRatesBurstAndRefill(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	r := newRates(2, 3, func() time.Time { return now })
	a := netip.MustParseAddr("10.0.0.1")
	for i := range 3 {
		if !r.take(a) {
			t.Fatalf("take %d refused inside the burst", i)
		}
	}
	if r.take(a) {
		t.Fatal("take beyond the burst passed")
	}
	if !r.take(netip.MustParseAddr("10.0.0.2")) {
		t.Fatal("another source shares the bucket")
	}
	now = now.Add(500 * time.Millisecond)
	if !r.take(a) {
		t.Fatal("no token after 0.5 s at 2 per second")
	}
	if r.take(a) {
		t.Fatal("two tokens after 0.5 s")
	}
	now = now.Add(time.Hour)
	for range 3 {
		if !r.take(a) {
			t.Fatal("the bucket does not cap at the burst and refill fully")
		}
	}
	if r.take(a) {
		t.Fatal("the bucket holds more than the burst")
	}
}

func TestRatesTableBounded(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	r := newRates(1, 2, func() time.Time { return now })
	for i := range maxSources + 300 {
		r.take(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
		if len(r.m) > maxSources {
			t.Fatalf("table holds %d sources", len(r.m))
		}
	}
}
