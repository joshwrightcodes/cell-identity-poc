package e2e

import (
	"slices"
	"strings"
	"testing"
	"time"
)

var m13T0 = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func m13At(s float64) time.Time { return m13T0.Add(time.Duration(s * float64(time.Second))) }

func TestM13ParseProbeLog(t *testing.T) {
	logs := strings.Join([]string{
		"2026-12-12T10:00:00.500000000Z issued:spiffe://dev.env.poc.internal/spire/agent/cluster_jwt/dev-cell-1/u1/" + strings.Repeat("a", 32) + " ski:AB:CD:01",
		"2026-12-12T10:00:03.000000000Z error:attestation failed: rpc error: code = Unavailable",
		"2026-12-12T10:00:05.200000000Z denied:nodeattestor(cluster_jwt): rate_limited",
		"2026-12-12T10:00:05.300000000Z repeat attempts:3 issued:1 denied:1 errors:1",
		"2026-12-12T10:00:05.400000000Z {\"error\":\"1 of 3 attestations failed\"}",
		"",
	}, "\n")
	got, err := parseM13ProbeLog(logs, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 attempts, got %d: %v", len(got), got)
	}
	want := []struct {
		outcome, ski string
		start, end   time.Time
	}{
		{"issued", "abcd01", m13At(0.5), m13At(0.5)},
		{"error", "", m13At(2.5), m13At(3)},
		{"denied", "", m13At(5), m13At(5.2)},
	}
	for i, w := range want {
		a := got[i]
		if a.Outcome != w.outcome || a.SKI != w.ski || !a.Start.Equal(w.start) || !a.End.Equal(w.end) {
			t.Errorf("attempt %d: want %s %q from %s to %s, got %s %q from %s to %s", i, w.outcome, w.ski, w.start, w.end, a.Outcome, a.SKI, a.Start, a.End)
		}
	}
	if _, err := parseM13ProbeLog("issued:x ski:ab\n", time.Second); err == nil {
		t.Error("a line with no timestamp parsed")
	}
	if _, err := parseM13ProbeLog("2026-12-12T10:00:00Z issued:spiffe://x\n", time.Second); err == nil {
		t.Error("an issued line with no ski parsed")
	}
}

func TestM13ParseProbeLogStartNeverAfterEnd(t *testing.T) {
	got, err := parseM13ProbeLog("2026-12-12T10:00:00Z denied:a\n2026-12-12T10:00:01Z denied:b\n", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !got[1].Start.Equal(got[1].End) {
		t.Errorf("the start %s of the second attempt is not its end %s", got[1].Start, got[1].End)
	}
}

// m13Series makes one attempt each 2.5 s from first to last (in seconds after m13T0), each with the outcome of pick.
func m13Series(first, last float64, pick func(s float64) (string, string)) []m13Attempt {
	var out []m13Attempt
	for s := first; s <= last; s += 2.5 {
		outcome, ski := pick(s)
		out = append(out, m13Attempt{Start: m13At(s), End: m13At(s + 0.3), Outcome: outcome, SKI: ski, Line: outcome + " " + ski})
	}
	return out
}

func TestM13ThroughOther(t *testing.T) {
	stop, end := m13At(100), m13At(280)
	const grace = 15 * time.Second
	good := func(s float64) (string, string) {
		if s < 100 {
			return "issued", map[bool]string{true: "aa", false: "bb"}[int(s)%2 == 0]
		}
		return "issued", "aa"
	}
	cases := []struct {
		name string
		pick func(s float64) (string, string)
		want []string
	}{
		{name: "every late attempt issues under the other", pick: good},
		{name: "three early failures and an early issue under the stopped server", pick: func(s float64) (string, string) {
			switch {
			case s >= 100 && s < 107.5:
				return "error", ""
			case s >= 107.5 && s < 110:
				return "issued", "bb"
			}
			return good(s)
		}},
		{name: "four early failures", pick: func(s float64) (string, string) {
			if s >= 100 && s < 110 {
				return "error", ""
			}
			return good(s)
		}, want: []string{"4 attempts in the first 15s after the stop failed, over 3"}},
		{name: "a late attempt under the stopped server", pick: func(s float64) (string, string) {
			if s == 200 {
				return "issued", "bb"
			}
			return good(s)
		}, want: []string{"1 of 66 attempts from 15s after the stop did not issue under the other intermediate aa"}},
		{name: "a late denial", pick: func(s float64) (string, string) {
			if s == 200 {
				return "denied", ""
			}
			return good(s)
		}, want: []string{"did not issue under the other intermediate aa"}},
		{name: "a late ski unknown", pick: func(s float64) (string, string) {
			if s == 250 {
				return "issued", "unknown"
			}
			return good(s)
		}, want: []string{"did not issue under the other intermediate aa"}},
		{name: "failures before the stop and after the end do not count", pick: func(s float64) (string, string) {
			if s < 100 || s >= 280 {
				return "error", ""
			}
			return good(s)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := m13ThroughOther(m13Series(50, 330, c.pick), stop, end, grace, "aa", 3, 27)
			if len(got) != len(c.want) {
				t.Fatalf("want %d problems %v, got %v", len(c.want), c.want, got)
			}
			for i, w := range c.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("problem %d: want %q in %q", i, w, got[i])
				}
			}
		})
	}
	t.Run("a probe that stopped", func(t *testing.T) {
		got := m13ThroughOther(m13Series(50, 150, good), stop, end, grace, "aa", 3, 27)
		if len(got) != 1 || !strings.Contains(got[0], "so the probe did not run") {
			t.Errorf("want the probe-stopped problem, got %v", got)
		}
	})
}

func TestM13IssuedSKIs(t *testing.T) {
	attempts := []m13Attempt{
		{End: m13At(1), Outcome: "issued", SKI: "aa"},
		{End: m13At(2), Outcome: "issued", SKI: "bb"},
		{End: m13At(3), Outcome: "error"},
		{End: m13At(4), Outcome: "issued", SKI: "aa"},
	}
	got := m13IssuedSKIs(attempts, m13At(2))
	if len(got) != 2 || got["aa"] != 1 || got["bb"] != 1 {
		t.Errorf("want aa:1 bb:1, got %v", got)
	}
}

func TestM13RenewGap(t *testing.T) {
	const ttl = time.Minute
	start, end := m13At(100), m13At(280)
	// exp makes the expiries of SVIDs issued at the given seconds.
	exp := func(issued ...float64) []time.Time {
		var out []time.Time
		for _, s := range issued {
			out = append(out, m13At(s).Add(ttl))
		}
		return out
	}
	cases := []struct {
		name    string
		expiry  []time.Time
		longest time.Duration
	}{
		{name: "a renewal each 28 s", expiry: exp(90, 118, 146, 174, 202, 230, 258), longest: 28 * time.Second},
		{name: "repeated samples of one expiry count once", expiry: append(exp(90, 118, 146, 174, 202, 230, 258), exp(118, 118, 258)...), longest: 28 * time.Second},
		{name: "a gap of 45 s across the stop", expiry: exp(90, 145, 170, 195, 220, 245, 270), longest: 45 * time.Second},
		{name: "the first renewal after the start", expiry: exp(70, 135, 160, 185, 210, 235, 260), longest: 35 * time.Second},
		{name: "no renewal at the end", expiry: exp(90, 118, 146, 174, 202, 230), longest: 50 * time.Second},
		{name: "an issue after the end does not count", expiry: exp(90, 118, 146, 174, 202, 230, 300), longest: 50 * time.Second},
		{name: "no renewal at all", expiry: exp(95), longest: 180 * time.Second},
		{name: "no expiry seen", expiry: nil, longest: 180 * time.Second},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := m13RenewGap(c.expiry, ttl, start, end); got != c.longest {
				t.Errorf("want the longest gap %s, got %s", c.longest, got)
			}
		})
	}
}

func m13Pod(cluster, name, uid string, containers map[string]int) m9Pod {
	p := m9Pod{Cluster: cluster, Namespace: "ns", Name: name, UID: uid, Containers: map[string]m9Container{}}
	for c, n := range containers {
		p.Containers[c] = m9Container{Restarts: n}
	}
	return p
}

func TestM13AgentRestarts(t *testing.T) {
	base := []m9Pod{
		m13Pod("dev-cell-1", "celld", "u1", map[string]int{"spire-agent": 0, "celld": 0}),
		m13Pod("dev-cell-2", "otel", "u2", map[string]int{"spire-agent": 2}),
		m13Pod("dev-cp", "envd", "u3", map[string]int{"spire-agent": 0}),
		m13Pod("dev-cp", "gone", "u4", map[string]int{"spire-agent": 0}),
		m13Pod("dev-cp", "plain", "u5", map[string]int{"app": 0}),
	}
	end := []m9Pod{
		m13Pod("dev-cell-1", "celld", "u1", map[string]int{"spire-agent": 0, "celld": 3}),
		m13Pod("dev-cell-2", "otel", "u2", map[string]int{"spire-agent": 3}),
		m13Pod("dev-cp", "envd", "u3b", map[string]int{"spire-agent": 0}),
		m13Pod("dev-cp", "plain", "u5", map[string]int{"app": 4}),
	}
	bad, notes := m13AgentRestarts(base, end)
	if want := []string{"the spire-agent container of dev-cell-2/ns/otel restarted: 2 restarts, then 3"}; !slices.Equal(bad, want) {
		t.Errorf("want problems %q, got %q", want, bad)
	}
	if want := []string{"pod dev-cp/ns/envd was replaced: UID u3, then u3b", "pod dev-cp/ns/gone is gone"}; !slices.Equal(notes, want) {
		t.Errorf("want notes %q, got %q", want, notes)
	}
	if got := m13AgentPods(base); len(got) != 4 {
		t.Errorf("want 4 pods with a spire-agent container, got %d", len(got))
	}
}

func TestM13AuthoritySKI(t *testing.T) {
	got, err := m13AuthoritySKI(`{"active":{"authority_id":"x","expires_at":"1800000000","upstream_authority_subject_key_id":"0A1B2C"},"prepared":null}`)
	if err != nil || got != "0a1b2c" {
		t.Errorf("want 0a1b2c, got %q, %v", got, err)
	}
	if _, err := m13AuthoritySKI(`{"active":{"authority_id":"x"}}`); err == nil {
		t.Error("an authority with no upstream subject key ID parsed")
	}
	if _, err := m13AuthoritySKI(`not json`); err == nil {
		t.Error("a reply that is no JSON parsed")
	}
}

func TestM13JudgeRenewals(t *testing.T) {
	const ttl = time.Minute
	start, stop := m13At(100), m13At(280)
	exp := func(issued ...float64) []time.Time {
		var out []time.Time
		for _, s := range issued {
			out = append(out, m13At(s).Add(ttl))
		}
		return out
	}
	agent := map[string]int{"spire-agent": 0}
	base := []m9Pod{
		m13Pod("dev-cell-1", "celld", "u1", agent),
		m13Pod("dev-cell-1", "otel", "u2", agent),
		m13Pod("dev-cell-2", "argocd", "u3", agent),
		m13Pod("dev-cp", "envd", "u4", agent),
	}
	end := []m9Pod{
		m13Pod("dev-cell-1", "celld", "u1", agent),
		m13Pod("dev-cell-1", "otel", "u2", agent),
		m13Pod("dev-cell-2", "argocd", "u3b", agent),
	}
	series := map[string][]time.Time{
		"dev-cell-1/ns/celld":  exp(90, 118, 146, 174, 202, 230, 258),
		"dev-cell-1/ns/otel":   exp(90, 145, 170, 195, 220, 245, 270),
		"dev-cell-2/ns/argocd": exp(95),
	}
	r := m13JudgeRenewals(base, end, series, ttl, start, stop, 40*time.Second)
	if len(r.Bad) != 1 || !strings.HasPrefix(r.Bad[0], "dev-cell-1/ns/otel for 45s") {
		t.Errorf("want one problem for dev-cell-1/ns/otel with a gap of 45s, got %q", r.Bad)
	}
	if want := []string{"dev-cell-2/ns/argocd", "dev-cp/ns/envd"}; !slices.Equal(r.NotJudged, want) {
		t.Errorf("want the replaced and the gone pod not judged %q, got %q", want, r.NotJudged)
	}
	if r.Worst != 45*time.Second || r.WorstKey != "dev-cell-1/ns/otel" {
		t.Errorf("want the worst gap 45s of dev-cell-1/ns/otel, got %s of %s", r.Worst, r.WorstKey)
	}
}
