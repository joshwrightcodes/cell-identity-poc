package e2e

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestM13FloodTimeline(t *testing.T) {
	start := m13T0
	last := m13VictimAt(start, m13Victims-1)
	if got := m13VictimAt(start, 0).Sub(start); got != m13FirstVictim {
		t.Errorf("the first delete is at flood +%s, want %s", got, m13FirstVictim)
	}
	if got := m13VictimAt(start, 1).Sub(m13VictimAt(start, 0)); got != m13VictimEvery {
		t.Errorf("the deletes are %s apart, want %s", got, m13VictimEvery)
	}
	if m13VictimWait >= m13VictimEvery {
		t.Errorf("the wait for one victim %s is not under the time between deletes %s", m13VictimWait, m13VictimEvery)
	}
	if end := start.Add(m13FloodDuration); !last.Add(m13VictimWait).Before(end) {
		t.Errorf("the wait for the last victim ends at flood +%s, after the flood ends at +%s", last.Add(m13VictimWait).Sub(start), m13FloodDuration)
	}
}

func TestM13FloodEgress(t *testing.T) {
	got := m13FloodEgress("172.18.0.3", 30081, "10.96.0.1", 443, []string{"172.18.0.5"}, 6443)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"ports":[{"port":30081,"protocol":"TCP"}],"to":[{"ipBlock":{"cidr":"172.18.0.3/32"}}]},` +
		`{"ports":[{"port":443,"protocol":"TCP"}],"to":[{"ipBlock":{"cidr":"10.96.0.1/32"}}]},` +
		`{"ports":[{"port":6443,"protocol":"TCP"}],"to":[{"ipBlock":{"cidr":"172.18.0.5/32"}}]}]`
	if string(raw) != want {
		t.Errorf("egress rules:\n got %s\nwant %s", raw, want)
	}
}

func TestM13ParseAPIPeers(t *testing.T) {
	raw := `{"items":[{"endpoints":[{"addresses":["172.18.0.5"]},{"addresses":["172.18.0.5"]}],"ports":[{"port":6443}]}]}`
	addrs, port, err := parseM13APIPeers(raw)
	if err != nil || !reflect.DeepEqual(addrs, []string{"172.18.0.5"}) || port != 6443 {
		t.Errorf("got %v %d %v", addrs, port, err)
	}
	for _, bad := range []string{`{"items":[]}`, `{"items":[{"endpoints":[{"addresses":["a"]}],"ports":[{"port":1}]},{"ports":[{"port":2}]}]}`, `x`} {
		if _, _, err := parseM13APIPeers(bad); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
}

func m13Line(at float64, fields map[string]any) string {
	b, _ := json.Marshal(fields)
	return m13At(at).Format(time.RFC3339Nano) + " " + string(b)
}

func TestM13FloodLogDedupes(t *testing.T) {
	f := newM13FloodLog()
	uid := "0f0e0d0c-1111-2222-3333-444455556666"
	id := "spiffe://dev.env.poc.internal/spire/agent/cluster_jwt/dev-cell-1/" + uid + "/" + strings.Repeat("a", 32)
	f.add("spire-server-2/spire-server", m13Line(7, map[string]any{"msg": m13AttestedMsg, "cell": "dev-cell-1", "agent_id": id, "source_ip": "172.18.0.6"}))
	first := strings.Join([]string{
		m13Line(1, map[string]any{"msg": m13RefusedMsg, "reason": "source_busy", "source_ip": "172.18.0.4"}),
		m13Line(2, map[string]any{"msg": m13AttestedMsg, "cell": "dev-cell-1", "agent_id": id, "source_ip": "172.18.0.6"}),
		m13Line(3, map[string]any{"msg": "Agent attestation request completed"}),
		"not a log line",
		m13At(4).Format(time.RFC3339Nano) + " plain text",
	}, "\n")
	f.add("spire-server-0/spire-server", first)
	f.add("spire-server-0/spire-server", first+"\n"+m13Line(5, map[string]any{"msg": m13RefusedMsg, "reason": "source_limited", "source_ip": "172.18.0.4"}))
	f.add("spire-server-1/spire-server", m13Line(1, map[string]any{"msg": m13RefusedMsg, "reason": "source_busy", "source_ip": "172.18.0.4"}))
	f.add("spire-server-1/attest-gate", m13Line(6, map[string]any{"msg": m13GateRefusedMsg, "reason": "source_rate", "source": "172.18.0.4"}))
	if len(f.Refused) != 3 || len(f.Attested) != 2 || len(f.Gate) != 1 {
		t.Fatalf("got %d refused, %d attested, %d gate lines", len(f.Refused), len(f.Attested), len(f.Gate))
	}
	at, ok := f.attestedAt("dev-cell-1", uid)
	if !ok || !at.Equal(m13At(2)) {
		t.Errorf("attestedAt: %s %t", at, ok)
	}
	if last := m13LastRefusal(f.Refused, "172.18.0.4"); !last.Equal(m13At(5)) {
		t.Errorf("last refusal: %s", last)
	}
	if last := m13LastRefusal(f.Refused, "172.18.0.9"); !last.IsZero() {
		t.Errorf("another source has the last refusal %s", last)
	}
	if _, ok := f.attestedAt("dev-cell-2", uid); ok {
		t.Error("attestedAt matched another cell")
	}
	if _, ok := f.attestedAt("dev-cell-1", "other"); ok {
		t.Error("attestedAt matched another UID")
	}
	if p := m13JudgeFlood(f, "172.18.0.4", m13At(0), m13At(10)); len(p) != 0 {
		t.Errorf("flood judged bad: %v", p)
	}
	if p := m13JudgeFlood(f, "172.18.0.4", m13At(0), m13At(4)); len(p) != 2 {
		t.Errorf("a window with no source_limited and no gate line gave %v", p)
	}
	if p := m13JudgeFlood(f, "172.18.0.9", m13At(0), m13At(10)); len(p) != 3 {
		t.Errorf("another source gave %v", p)
	}
}

func TestM13AgentUID(t *testing.T) {
	for _, c := range []struct{ id, cell, want string }{
		{"spiffe://td/spire/agent/cluster_jwt/dev-cell-1/u1/abc", "dev-cell-1", "u1"},
		{"spiffe://td/spire/agent/cluster_jwt/dev-cell-1/u1/abc", "dev-cell-2", ""},
		{"spiffe://td/spire/agent/cluster_jwt/dev-cell-1/u1", "dev-cell-1", ""},
		{"spiffe://td/spire/agent/k8s_psat/dev-cell-1/pod/u1", "dev-cell-1", ""},
	} {
		if got := m13AgentUID(c.id, c.cell); got != c.want {
			t.Errorf("m13AgentUID(%q, %q) = %q, want %q", c.id, c.cell, got, c.want)
		}
	}
}

func TestM13JudgeSlots(t *testing.T) {
	f := newM13FloodLog()
	f.add("s0", strings.Join([]string{
		m13Line(1, map[string]any{"msg": m13RefusedMsg, "reason": "too_many_pending", "cell": "dev-cell-2", "source_ip": "a"}),
		m13Line(2, map[string]any{"msg": m13RefusedMsg, "reason": "rate_limited", "cell": "dev-cell-1", "source_ip": "a"}),
	}, "\n"))
	if p := m13JudgeSlots(f, "dev-cell-1", m13At(0), m13At(10)); len(p) != 0 {
		t.Errorf("no too_many_pending of dev-cell-1 gave %v", p)
	}
	f.add("s1", m13Line(3, map[string]any{"msg": m13RefusedMsg, "reason": "too_many_pending", "cell": "dev-cell-1", "source_ip": "b"}))
	if p := m13JudgeSlots(f, "dev-cell-1", m13At(0), m13At(10)); len(p) != 1 || !strings.Contains(p[0], "b 1") {
		t.Errorf("a too_many_pending of dev-cell-1 gave %v", p)
	}
	if p := m13JudgeSlots(f, "dev-cell-1", m13At(4), m13At(10)); len(p) != 0 {
		t.Errorf("a refusal before the window gave %v", p)
	}
}

func TestM13JudgeVictims(t *testing.T) {
	ok := func(d float64) m13Victim {
		return m13Victim{Pod: "p", UID: "u", Start: m13At(0), Attested: m13At(d)}
	}
	if p := m13JudgeVictims([]m13Victim{ok(5), ok(30), ok(12)}, 3, 30*time.Second); len(p) != 0 {
		t.Errorf("victims within the bound gave %v", p)
	}
	if p := m13JudgeVictims([]m13Victim{ok(5), ok(31), {Pod: "p", Missing: "no line attested within 80s"}}, 3, 30*time.Second); len(p) != 2 {
		t.Errorf("one slow and one missing victim gave %v", p)
	}
	if p := m13JudgeVictims([]m13Victim{ok(5)}, 3, 30*time.Second); len(p) != 1 {
		t.Errorf("one victim of three gave %v", p)
	}
}

func TestM13ParseAgentStates(t *testing.T) {
	raw := `{"items":[
 {"metadata":{"namespace":"mesh-view-system","name":"mesh-view-a","uid":"u1"},"status":{"containerStatuses":[
   {"name":"cell-proxy","restartCount":0,"state":{"running":{"startedAt":"2026-12-12T09:00:00Z"}}},
   {"name":"spire-agent","restartCount":1,"state":{"running":{"startedAt":"2026-12-12T10:00:20Z"}},"lastState":{"terminated":{"startedAt":"2026-12-12T10:00:02Z"}}}]}},
 {"metadata":{"namespace":"mesh-view-system","name":"mesh-view-b","uid":"u2","deletionTimestamp":"2026-12-12T10:00:00Z"},"status":{}},
 {"metadata":{"namespace":"mesh-view-system","name":"mesh-view-c","uid":"u3"},"status":{"containerStatuses":[{"name":"spire-agent","restartCount":0,"state":{"waiting":{}}}]}}]}`
	got, err := parseM13AgentStates(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d pods", len(got))
	}
	a := got[0]
	if !a.HasAgent || a.Restarts != 1 || !a.Started.Equal(m13At(20)) || !a.Before.Equal(m13At(2)) || !a.firstStart().Equal(m13At(2)) {
		t.Errorf("pod a: %+v", a)
	}
	if s, ok := a.startBefore(m13At(10)); !ok || !s.Equal(m13At(2)) {
		t.Errorf("start before +10s: %s %t", s, ok)
	}
	if s, ok := a.startBefore(m13At(30)); !ok || !s.Equal(m13At(20)) {
		t.Errorf("start before +30s: %s %t", s, ok)
	}
	if _, ok := a.startBefore(m13At(1)); ok {
		t.Error("a start before +1s")
	}
	if b := got[1]; !b.Deleting || b.HasAgent || !b.firstStart().IsZero() {
		t.Errorf("pod b: %+v", b)
	}
	if c := got[2]; !c.HasAgent || !c.Started.IsZero() || !c.firstStart().IsZero() {
		t.Errorf("pod c: %+v", c)
	}
	if _, err := parseM13AgentStates(`{"items":[{"status":{"containerStatuses":[{"name":"spire-agent","state":{"running":{"startedAt":"x"}}}]}}]}`); err == nil {
		t.Error("a bad startedAt parsed")
	}
}

func TestM13OwnRecord(t *testing.T) {
	f := newM13FloodLog()
	id := "spiffe://td/spire/agent/cluster_jwt/dev-cell-2/u9/" + strings.Repeat("b", 32)
	f.add("s0", strings.Join([]string{
		m13Line(30, map[string]any{"msg": m13AttestedMsg, "cell": "dev-cell-2", "agent_id": id}),
		m13Line(31, map[string]any{"msg": m13RefusedMsg, "reason": "source_limited", "cell": "dev-cell-2"}),
	}, "\n"))
	states := []m13AgentState{{Namespace: "cell-identity-system", Name: "celld-x", UID: "u9", HasAgent: true, Started: m13At(18)}}
	got := strings.Join(m13OwnRecord(f, "dev-cell-2", states, m13At(0), m13At(100)), "\n")
	for _, want := range []string{"pod UID u9 (cell-identity-system/celld-x), 12s after the start", "flood +30s", "source_limited 1"} {
		if !strings.Contains(got, want) {
			t.Errorf("the record lacks %q:\n%s", want, got)
		}
	}
	if got := strings.Join(m13OwnRecord(newM13FloodLog(), "dev-cell-2", nil, m13At(0), m13At(100)), "\n"); !strings.Contains(got, "no line attested") {
		t.Errorf("an empty record: %s", got)
	}
}

func TestM13ParseFloodSummary(t *testing.T) {
	logs := `{"elapsed_s":10,"attempts":50,"outcomes":{"denied:source_busy":40,"error":10}}
{"elapsed_s":360,"attempts":900,"outcomes":{"denied:source_limited":700,"held":20},"final":true}
`
	s, ok, perr := parseM13FloodSummary(logs)
	if !ok || !s.Final || s.Attempts != 900 || s.Outcomes["denied:source_limited"] != 700 || perr != "" {
		t.Errorf("got %+v %t %q", s, ok, perr)
	}
	s, ok, perr = parseM13FloodSummary(`{"elapsed_s":10,"attempts":5,"outcomes":{}}` + "\n" + `{"error":"load the trust bundle: x"}`)
	if !ok || s.Final || perr == "" {
		t.Errorf("an early error gave %+v %t %q", s, ok, perr)
	}
	if _, ok, _ := parseM13FloodSummary("plain\n"); ok {
		t.Error("a log with no summary gave one")
	}
}

func TestM13AlertState(t *testing.T) {
	body := []byte(`{"data":{"alerts":[
 {"labels":{"alertname":"Source limited","k8s_cluster_name":"dev-cp"},"state":"Pending","activeAt":"2026-12-12T09:59:30Z"},
 {"labels":{"alertname":"Attest gate refusals over 50 in 5 minutes","k8s_cluster_name":"dev-cp","synthetic":"true"},"state":"Alerting","activeAt":"2026-12-12T09:00:00Z"},
 {"labels":{"alertname":"Attest gate refusals over 50 in 5 minutes","k8s_cluster_name":"management"},"state":"Alerting"}]}}`)
	alerts, err := parseM13Alerts(body)
	if err != nil {
		t.Fatal(err)
	}
	gate, limited := "Attest gate refusals over 50 in 5 minutes", "Source limited"
	if got := m13AlertState(alerts, gate, "dev-cp"); got != "" {
		t.Errorf("a synthetic alert or one of another cluster counted: %q", got)
	}
	if got := m13AlertState(alerts, limited, "dev-cp"); got != "pending" {
		t.Errorf("source limited: %q", got)
	}
	if alerts[0].ActiveAt == nil || alerts[2].ActiveAt != nil {
		t.Fatalf("activeAt: %v %v", alerts[0].ActiveAt, alerts[2].ActiveAt)
	}
	early := m13T0.Add(-3 * time.Minute)
	alerts = append(alerts, m13Alert{Labels: map[string]string{"alertname": gate, "k8s_cluster_name": "dev-cp"}, State: "firing", ActiveAt: &early})
	if got := m13AlertState(alerts, gate, "dev-cp"); got != "alerting" {
		t.Errorf("a firing alert: %q", got)
	}
	seen := newM13AlertSeen()
	seen.note(m13At(30), alerts[:1], "dev-cp", gate, limited)
	seen.note(m13At(60), alerts, "dev-cp", gate, limited)
	if got := seen.states(gate, m13T0); got != "alerting at flood +1m0s" {
		t.Errorf("gate states: %q", got)
	}
	if got := seen.states(limited, m13T0); got != "pending at flood +30s" {
		t.Errorf("limited states: %q", got)
	}
	if got := seen.attribution(gate, "alerting", m13T0); !strings.Contains(got, "flood -3m0s") || !strings.Contains(got, "not that this flood fired") {
		t.Errorf("gate attribution: %q", got)
	}
	if got := seen.attribution(gate, "", m13T0); strings.Contains(got, "not that this flood fired") {
		t.Errorf("an alert not alerting at the first read: %q", got)
	}
	later := m13T0.Add(-5 * time.Minute)
	seen.note(m13At(90), append(alerts[:3:3], m13Alert{Labels: alerts[3].Labels, State: "firing", ActiveAt: &later}), "dev-cp", gate)
	if got := seen.ActiveAt[gate]; !got.Equal(later) {
		t.Errorf("the earliest activeAt: %s", got)
	}
	seen.note(m13At(95), alerts, "dev-cp", gate)
	if got := seen.ActiveAt[gate]; !got.Equal(later) {
		t.Errorf("a later activeAt replaced the earliest: %s", got)
	}
	if got := seen.attribution(limited, "pending", m13T0); got != "active since flood -30s" {
		t.Errorf("limited attribution: %q", got)
	}
	if got := seen.attribution("other", "", m13T0); got != "no read gave an activeAt" {
		t.Errorf("other attribution: %q", got)
	}
	if got := seen.states("other", m13T0); got != "never listed" {
		t.Errorf("other: %q", got)
	}
	if _, err := parseM13Alerts([]byte("<html>")); err == nil {
		t.Error("HTML parsed")
	}
}
