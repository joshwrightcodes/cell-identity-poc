package clusterjwt

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
)

// limitsPlugin returns a plugin that Configures from the settings of f plus extra, with its own clock.
func (f *fixture) limitsPlugin(extra string, now func() time.Time) (*Plugin, *syncBuffer) {
	f.t.Helper()
	logs := &syncBuffer{}
	p := New()
	p.now = now
	p.log = hclog.New(&hclog.LoggerOptions{Level: hclog.Debug, Output: logs, JSONFormat: true})
	f.t.Cleanup(func() { _ = p.Close() })
	_, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: testTrustDomain},
		HclConfiguration:  f.base + extra + "\n",
	})
	if err != nil {
		f.t.Fatalf("configure: %v", err)
	}
	return p, logs
}

func limitsHCL(path string, more ...string) string {
	return fmt.Sprintf("limits_file = %q\nper_source_failures = 3\nper_source_refill = \"6s\"\n%s", path, strings.Join(more, "\n"))
}

func TestLimitsSurviveConfigure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	clk := &testClock{t: testNow}
	f := newFixture(t, fixtureOptions{clock: clk.now, extraHCL: limitsHCL(path)})
	for range 3 {
		wantDenied(t, f.failUnknown(), UnknownCell)
	}
	f.wantLimited()
	if err := f.plugin.Close(); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(f.source)

	clk2 := &testClock{t: testNow.Add(3 * time.Second)}
	p, logs := f.limitsPlugin(limitsHCL(path), clk2.now)
	if !strings.Contains(logs.String(), `"@message":"limits loaded"`) || !strings.Contains(logs.String(), `"sources":1`) {
		t.Fatalf("no limits loaded line with one source:\n%s", logs.String())
	}
	src := p.st.Load().sources
	if src.allow(ip) {
		t.Fatal("the failure bucket of the source did not survive the restart")
	}
	if !src.allow(netip.MustParseAddr("10.0.0.2")) {
		t.Fatal("another source is limited")
	}
	clk2.advance(3 * time.Second)
	if !src.allow(ip) {
		t.Fatal("the loaded bucket did not refill from its write time")
	}
	src.charge(ip)
	if src.allow(ip) {
		t.Fatal("one refilled token allowed two failures")
	}
}

func TestLimitsFileWrittenOnCloseAndRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "limits.json")
	f := newFixture(t, fixtureOptions{extraHCL: limitsHCL(path)})
	wantDenied(t, f.failUnknown(), UnknownCell)
	if err := f.plugin.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := loadLimits(path, testNow)
	if err != nil || len(got) != 1 {
		t.Fatalf("loaded %v, err %v, want one source", got, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file %v, err %v, want mode 0600", fi, err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".limits-") {
			t.Fatalf("temporary file %q left behind", e.Name())
		}
	}
}

func TestLimitsFileBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	var all []sourceState
	for i := range 6 {
		all = append(all, sourceState{IP: netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", 6-i)), Tokens: float64(i), At: testNow})
	}
	if err := writeLimits(path, all); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, fixtureOptions{})
	p, _ := f.limitsPlugin(limitsHCL(path, "max_sources = 3"), func() time.Time { return testNow })
	src := p.st.Load().sources
	snap := src.snapshot()
	if len(snap) != 3 {
		t.Fatalf("%d sources kept, want 3: %v", len(snap), snap)
	}
	var kept []string
	for _, s := range snap {
		kept = append(kept, s.IP.String())
	}
	if want := "10.0.0.4,10.0.0.5,10.0.0.6"; strings.Join(kept, ",") != want {
		t.Fatalf("kept %v, want the three emptiest buckets (%s)", kept, want)
	}
	for i := range 20 {
		src.charge(netip.MustParseAddr(fmt.Sprintf("10.1.0.%d", i)))
	}
	if n := len(src.snapshot()); n > 3 {
		t.Fatalf("%d sources after a flood, want at most 3", n)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := loadLimits(path, testNow)
	if err != nil || len(got) > 3 {
		t.Fatalf("file holds %d sources (err %v), want at most 3", len(got), err)
	}
}

func TestLimitsFileCorruptStartsEmpty(t *testing.T) {
	for name, body := range map[string]string{
		"garbage":    "not json",
		"empty":      "",
		"trailing":   `{"version":1,"sources":[]} {}`,
		"version":    `{"version":2,"sources":[]}`,
		"unknown":    `{"version":1,"sources":[],"x":1}`,
		"bad ip":     `{"version":1,"sources":[{"ip":"nope","tokens":1,"at":"2027-01-01T00:00:00Z"}]}`,
		"negative":   `{"version":1,"sources":[{"ip":"10.0.0.1","tokens":-1,"at":"2027-01-01T00:00:00Z"}]}`,
		"no time":    `{"version":1,"sources":[{"ip":"10.0.0.1","tokens":1}]}`,
		"huge file":  `{"version":1,"sources":[` + strings.Repeat(" ", maxLimitsFileSize) + `]}`,
		"half valid": `{"version":1,"sources":[{"ip":"10.0.0.1","tokens":1,"at":"2027-01-01T00:00:00Z"},{"ip":"x","tokens":1,"at":"2027-01-01T00:00:00Z"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "limits.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := loadLimits(path, testNow)
			if err == nil || len(got) != 0 {
				t.Fatalf("loadLimits = %v, %v, want an empty map and an error", got, err)
			}
			f := newFixture(t, fixtureOptions{})
			p, logs := f.limitsPlugin(limitsHCL(path), func() time.Time { return testNow })
			if n := len(p.st.Load().sources.snapshot()); n != 0 {
				t.Fatalf("%d sources after a corrupt file, want 0", n)
			}
			if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: testTrustDomain},
				HclConfiguration:  f.base + limitsHCL(path) + "\n",
			}); err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(logs.String(), `"@message":"limits_file_invalid"`); n != 1 {
				t.Fatalf("%d limits_file_invalid lines, want 1:\n%s", n, logs.String())
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLimitsFileAbsentStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "none.json")
	got, err := loadLimits(path, testNow)
	if err != nil || len(got) != 0 {
		t.Fatalf("loadLimits = %v, %v", got, err)
	}
	f := newFixture(t, fixtureOptions{})
	_, logs := f.limitsPlugin(limitsHCL(path), func() time.Time { return testNow })
	if strings.Contains(logs.String(), "limits_file_invalid") {
		t.Fatalf("an absent file is a first start:\n%s", logs.String())
	}
}

func TestLimitsFileFutureAtCountsAsNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	in := []sourceState{{IP: netip.MustParseAddr("10.0.0.1"), Tokens: 0, At: testNow.Add(time.Hour)}}
	if err := writeLimits(path, in); err != nil {
		t.Fatal(err)
	}
	got, err := loadLimits(path, testNow)
	if err != nil || !got[in[0].IP].At.Equal(testNow) {
		t.Fatalf("loaded %v, err %v, want At clamped to now", got, err)
	}
}

func TestWriteLimitsSorted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	if err := writeLimits(path, nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != `{"version":1,"sources":[]}` {
		t.Fatalf("empty file = %s", data)
	}
}

func TestConfigSourceKeys(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	path := filepath.Join(t.TempDir(), "limits.json")
	st := f.reconfigure(t, fmt.Sprintf("per_source_inflight = 3\nper_source_failures = 7\nper_source_refill = \"9s\"\nrequire_source = false\nlimits_file = %q\nmax_sources = 50", path))
	want := sourceConfig{failures: 7, refill: 9 * time.Second, inflight: 3, max: 50, path: path}
	if st.sources.cfg != want || st.requireSource {
		t.Fatalf("config = %+v, requireSource %v, want %+v and false", st.sources.cfg, st.requireSource, want)
	}
	st = f.reconfigure(t, "")
	want = sourceConfig{failures: 10, refill: 6 * time.Second, inflight: 2, max: 4096}
	if st.sources.cfg != want || !st.requireSource {
		t.Fatalf("defaults = %+v, requireSource %v, want %+v and true", st.sources.cfg, st.requireSource, want)
	}
	for _, bad := range []string{
		"per_source_inflight = 0", "per_source_failures = 0", `per_source_refill = "0s"`, `per_source_refill = "soon"`,
		"max_sources = 0", "per_source_other = 1",
	} {
		_, err := f.cfg.Configure(context.Background(), &configv1.ConfigureRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: testTrustDomain},
			HclConfiguration:  f.base + bad + "\n",
		})
		if err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func TestReconfigureKeepsSourceBuckets(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
	f.reconfigure(t, "per_source_failures = 2\nper_cell_burst = 20")
	f.wantLimited()
	f.reconfigure(t, "per_source_failures = 5")
	f.wantLimited()
}

func TestLimitsFileAddressesNormalised(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	in := []sourceState{
		{IP: netip.MustParseAddr("::ffff:10.0.0.1"), Tokens: 1, At: testNow},
		{IP: netip.MustParseAddr("fe80::2%eth0"), Tokens: 1, At: testNow},
		{IP: netip.MustParseAddr("127.0.0.1"), Tokens: 1, At: testNow},
		{IP: netip.MustParseAddr("0.0.0.0"), Tokens: 1, At: testNow},
	}
	if err := writeLimits(path, in); err != nil {
		t.Fatal(err)
	}
	got, err := loadLimits(path, testNow)
	if err != nil || len(got) != 2 {
		t.Fatalf("loaded %v, err %v, want two normalised sources", got, err)
	}
	for _, ip := range []string{"10.0.0.1", "fe80::2"} {
		if _, ok := got[netip.MustParseAddr(ip)]; !ok {
			t.Fatalf("no %s in %v", ip, got)
		}
	}
}

func TestSeedTrimsLargeFileQuickly(t *testing.T) {
	s := newSourceLimits(sourceConfig{failures: 10, refill: time.Second, inflight: 1, max: 100}, func() time.Time { return testNow }, func(string, ...any) {})
	in := map[netip.Addr]sourceState{}
	for i := range 60000 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		in[ip] = sourceState{IP: ip, Tokens: float64(i % 9), At: testNow}
	}
	start := time.Now()
	s.seed(in)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("seed took %v", d)
	}
	snap := s.snapshot()
	if len(snap) != 100 {
		t.Fatalf("%d sources kept, want 100", len(snap))
	}
	for _, b := range snap {
		if b.Tokens != 0 {
			t.Fatalf("kept a bucket with %v tokens, want the emptiest", b.Tokens)
		}
	}
}
