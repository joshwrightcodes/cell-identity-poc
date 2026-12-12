package e2e

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

const m13TestSource = "172.18.0.6"

var m13TestPair = []string{"spire-server-0", "spire-server-1"}

func m13Refusal(pod string, at float64, reason string) m13PodLine {
	return m13PodLine{Pod: pod, Container: m13ServerContainer, Raw: reason, m13LogLine: m13LogLine{At: m13At(at),
		Fields: map[string]any{"msg": m13RefusedMsg, "reason": reason, "source_ip": m13TestSource}}}
}

func m13Refusals(pod string, from float64, reasons ...string) []m13PodLine {
	var out []m13PodLine
	for i, r := range reasons {
		out = append(out, m13Refusal(pod, from+float64(i)*0.4, r))
	}
	return out
}

func m13RepeatReason(r string, n int) []string { return slices.Repeat([]string{r}, n) }

func TestM13ParseLimitsFile(t *testing.T) {
	raw := `{"version":1,"sources":[{"ip":"10.0.0.1","tokens":9,"at":"2026-12-12T10:00:00Z"},{"ip":"172.18.0.6","tokens":0.25,"at":"2026-12-12T10:00:05.5Z"}]}`
	e, ok, err := parseM13LimitsFile(raw, m13TestSource)
	if err != nil || !ok || e.Tokens != 0.25 || !e.At.Equal(m13At(5.5)) {
		t.Fatalf("got %+v %t %v, want the source with 0.25 tokens at +5.5s", e, ok, err)
	}
	if _, ok, err := parseM13LimitsFile(raw, "172.18.0.9"); err != nil || ok {
		t.Errorf("another source: got %t %v, want not found", ok, err)
	}
	if _, _, err := parseM13LimitsFile(`{"version":2,"sources":[]}`, m13TestSource); err == nil {
		t.Error("version 2 parsed")
	}
	if _, _, err := parseM13LimitsFile(`{"version":`, m13TestSource); err == nil {
		t.Error("broken JSON parsed")
	}
}

func TestM13FileReadAndPersisted(t *testing.T) {
	s, err := parseM13FileRead("spire-server-0", "absent\n", m13TestSource)
	if err != nil || s.Present {
		t.Fatalf("absent: got %+v %v", s, err)
	}
	if _, err := parseM13FileRead("spire-server-0", "yesterday\n{}", m13TestSource); err == nil {
		t.Error("a read with no time parsed")
	}
	read := func(pod string, written float64, body string) m13FileSample {
		t.Helper()
		s, err := parseM13FileRead(pod, m13At(written).Format(time.RFC3339Nano)+"\n"+body+"\n", m13TestSource)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	with := func(at float64) string {
		return `{"version":1,"sources":[{"ip":"172.18.0.6","tokens":0.1,"at":"` + m13At(at).Format(time.RFC3339Nano) + `"}]}`
	}
	samples := []m13FileSample{
		read("spire-server-0", 10, with(10)),
		read("spire-server-0", 16, with(16)),
		read("spire-server-1", 18, with(18)),
		read("spire-server-0", 40, `{"version":1,"sources":[]}`),
	}
	p, ok := m13Persisted(samples, "spire-server-0", m13At(30))
	if !ok || !p.Found || !p.Entry.At.Equal(m13At(16)) {
		t.Errorf("the persisted file of spire-server-0 at +30s is %+v %t, want the write at +16s", p, ok)
	}
	if p, ok := m13Persisted(samples, "spire-server-0", m13At(45)); !ok || p.Found {
		t.Errorf("at +45s the latest write holds no entry, got %+v %t", p, ok)
	}
	if _, ok := m13Persisted(samples, "spire-server-1", m13At(17)); ok {
		t.Error("a write after the load counted")
	}
	if p, ok := m13Persisted(samples, "spire-server-1", m13At(18)); !ok || !p.Written.Equal(m13At(18)) {
		t.Errorf("a write at the load time is %+v %t, want it counted", p, ok)
	}
}

func TestM13FileScriptRefusesOddPath(t *testing.T) {
	if _, err := m13FileScript("/var/local-path-provisioner/pvc-1_spire-system_data-spire-server-0/cluster_jwt-limits.json"); err != nil {
		t.Errorf("a plain path: %v", err)
	}
	for _, p := range []string{"relative/x", "/x'; rm -rf /", "/x y", ""} {
		if _, err := m13FileScript(p); err == nil {
			t.Errorf("the path %q gave a script", p)
		}
	}
}

func TestM13JudgeKept(t *testing.T) {
	pod := "spire-server-0"
	persisted := &m13LimitsEntry{IP: m13TestSource, Tokens: 0.1, At: m13At(0)}
	for _, c := range []struct {
		name      string
		lines     []m13PodLine
		persisted *m13LimitsEntry
		want      []string
	}{
		{"kept, as the refill allows", m13Refusals(pod, 20, append(m13RepeatReason("subject_not_allowed", 3), "source_limited")...), persisted, nil},
		{"kept, free reasons do not count", m13Refusals(pod, 20, "subject_not_allowed", "source_busy", "subject_not_allowed", "source_limited"), persisted, nil},
		{"kept, no persisted entry", m13Refusals(pod, 20, append(m13RepeatReason("unknown_cell", 4), "source_limited")...), nil, nil},
		{"kept at once", m13Refusals(pod, 3, "source_limited"), persisted, nil},
		{"kept, charges after the first source_limited do not count", m13Refusals(pod, 20,
			append(append(m13RepeatReason("subject_not_allowed", 2), "source_limited"), m13RepeatReason("subject_not_allowed", 8)...)...), persisted, nil},
		{"full bucket", m13Refusals(pod, 20, append(m13RepeatReason("subject_not_allowed", 10), "source_limited")...), nil, []string{"a full bucket of 10"}},
		{"full bucket after a slow restart", m13Refusals(pod, 58, append(m13RepeatReason("subject_not_allowed", 10), "source_limited")...), persisted,
			[]string{"a full bucket of 10", "the restart took too long"}},
		{"over the persisted bucket", m13Refusals(pod, 12, append(m13RepeatReason("subject_not_allowed", 6), "source_limited")...), persisted,
			[]string{"over the 3 that the persisted bucket"}},
		{"never limited", m13Refusals(pod, 20, m13RepeatReason("subject_not_allowed", 4)...), persisted, []string{"did not refuse the source with source_limited"}},
		{"never reached", nil, persisted, []string{"logged no refusal"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			desc, bad := m13JudgeKept(c.lines, pod, c.persisted, m13Failures, m13Refill, m13KeptSlack)
			if (len(bad) == 0) != (len(c.want) == 0) || len(bad) > 1 {
				t.Fatalf("got the problems %q, want one with %q (%s)", bad, c.want, desc)
			}
			all := strings.Join(bad, "\n")
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("the problems %q miss %q", bad, w)
				}
			}
			if !strings.HasPrefix(desc, pod) {
				t.Errorf("the description %q does not name the pod", desc)
			}
		})
	}
}

func TestM13LimitedRun(t *testing.T) {
	var attempts []m13Attempt
	for _, l := range []string{"denied: x: subject_not_allowed", "denied: x: source_limited", "denied: x: source_limited", "issued:y ski:ab",
		"denied: x: source_limited", "denied: x: source_limited", "denied: x: source_limited", "denied: x: subject_not_allowed"} {
		attempts = append(attempts, m13Attempt{Line: l})
	}
	if got := m13LimitedRun(attempts); got != 3 {
		t.Errorf("the longest run is %d, want 3", got)
	}
	if got := m13LimitedRun(nil); got != 0 {
		t.Errorf("no tries give the run %d", got)
	}
}

// m13Golden returns the server config and the config checksum of the dev-cp render golden.
func m13Golden(t *testing.T) (string, string) {
	t.Helper()
	raw, err := os.ReadFile("../render/testdata/spire-server-dev-cp.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	objs, err := bundle.DecodeManifests(raw, bundle.MaxObjects)
	if err != nil {
		t.Fatal(err)
	}
	conf, sum, err := m13BundleServer(objs)
	if err != nil {
		t.Fatal(err)
	}
	return conf, sum
}

func TestM13PluginDataOfTheRender(t *testing.T) {
	conf, sum := m13Golden(t)
	if len(sum) != 64 {
		t.Errorf("the config checksum %q is no SHA-256", sum)
	}
	data, err := m13PluginData(conf)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"per_source_failures": "10", "per_source_refill": `"6s"`, "limits_file": `"/run/spire/data/cluster_jwt-limits.json"`,
		"per_cell_inflight": "4", "require_source": "true", "max_sources": "4096"} {
		if data[k] != v {
			t.Errorf("%s = %q, want %q", k, data[k], v)
		}
	}
	if _, ok := data["plugin_cmd"]; ok {
		t.Error("plugin_cmd of the plugin block counts as a plugin_data setting")
	}
	if _, ok := data["keys_path"]; ok {
		t.Error("a setting of another plugin counts")
	}
	if rel, err := m13LimitsRel(data); err != nil || rel != "cluster_jwt-limits.json" {
		t.Errorf("the limits file on the data volume is %q (%v)", rel, err)
	}
	if diff := m13PluginDiff(data, data); len(diff) != 0 {
		t.Errorf("a config differs from itself: %v", diff)
	}
	mutated := strings.Replace(conf, `limits_file = "/run/spire/data/cluster_jwt-limits.json"`, `limits_file = ""`, 1)
	live, err := m13PluginData(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if diff := m13PluginDiff(live, data); len(diff) != 1 || !strings.HasPrefix(diff[0], "limits_file:") {
		t.Errorf("the diff of an empty limits_file is %v", diff)
	}
	if _, err := m13LimitsRel(live); err == nil {
		t.Error("an empty limits_file names a file on the data volume")
	}
}

func TestM13PluginDataRefusesBadConfig(t *testing.T) {
	for name, conf := range map[string]string{
		"no block":    "plugins {\n  KeyManager \"memory\" {\n    plugin_data {}\n  }\n}\n",
		"two blocks":  "NodeAttestor \"cluster_jwt\" {\n plugin_data {\n a = 1\n }\n}\nNodeAttestor \"cluster_jwt\" {\n plugin_data {\n a = 1\n }\n}\n",
		"a key twice": "NodeAttestor \"cluster_jwt\" {\n plugin_data {\n a = 1\n a = 2\n }\n}\n",
		"no value":    "NodeAttestor \"cluster_jwt\" {\n plugin_data {\n a\n }\n}\n",
	} {
		if got, err := m13PluginData(conf); err == nil {
			t.Errorf("%s: got %v, want an error", name, got)
		}
	}
}

func TestM13PluginDiff(t *testing.T) {
	got := m13PluginDiff(map[string]string{"a": "1", "b": "2", "c": "3"}, map[string]string{"a": "1", "b": "9", "d": "4"})
	want := []string{"b: live has 2, the render has 9", "d: live has none, the render has 4", "c: live has 3, the render has none"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestM13LimitsRelRefusesOtherPaths(t *testing.T) {
	for _, v := range []string{`""`, `"/tmp/limits.json"`, `"/run/spire/data/"`, `"/run/spire/data/../x"`} {
		if rel, err := m13LimitsRel(map[string]string{"limits_file": v}); err == nil {
			t.Errorf("limits_file = %s gave %q", v, rel)
		}
	}
}

func TestM13BundleServerNeedsBoth(t *testing.T) {
	objs := []map[string]any{{"kind": "ConfigMap", "metadata": map[string]any{"name": "spire-server", "namespace": "spire-system"},
		"data": map[string]any{"server.conf": "x"}}}
	if _, _, err := m13BundleServer(objs); err == nil {
		t.Error("a bundle with no StatefulSet gave a checksum")
	}
}

func TestM13ParseDatastorePod(t *testing.T) {
	ready := `{"metadata":{"uid":"u2"},"status":{"conditions":[{"type":"Initialized","status":"True","lastTransitionTime":"2026-12-12T09:00:00Z"},
		{"type":"Ready","status":"True","lastTransitionTime":"2026-12-12T10:00:20Z"}]}}`
	s, err := parseM13DatastorePod(ready)
	if err != nil || s.UID != "u2" || !s.Ready || s.Deleting || !s.ReadySince.Equal(m13At(20)) {
		t.Errorf("got %+v %v, want u2 Ready since +20s", s, err)
	}
	deleting := `{"metadata":{"uid":"u1","deletionTimestamp":"2026-12-12T10:00:30Z"},"status":{"conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2026-12-12T09:00:00Z"}]}}`
	if s, err := parseM13DatastorePod(deleting); err != nil || s.Ready || !s.Deleting {
		t.Errorf("a deleted pod: got %+v %v, want not Ready", s, err)
	}
	if _, err := parseM13DatastorePod("{"); err == nil {
		t.Error("broken JSON parsed")
	}
}

func TestM13Uncovered(t *testing.T) {
	ttl := time.Minute
	for _, c := range []struct {
		name     string
		expiries []float64
		want     time.Duration
	}{
		{"covered", []float64{50, 80, 80, 140}, 0},
		{"a lapse", []float64{50, 130}, 20 * time.Second},
		{"no SVID at the end", []float64{50}, 70 * time.Second},
		{"none", nil, 120 * time.Second},
		{"the first SVID starts late", []float64{75, 130}, 15 * time.Second},
	} {
		var ex []time.Time
		for _, e := range c.expiries {
			ex = append(ex, m13At(e))
		}
		if got := m13Uncovered(ex, ttl, m13At(0), m13At(120)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestM13JudgeLive(t *testing.T) {
	ttl := time.Minute
	pod := func(name, uid string) m9Pod {
		return m9Pod{Cluster: "dev-cell-1", Namespace: "ns", Name: name, UID: uid}
	}
	base := []m9Pod{pod("good", "1"), pod("lapsed", "2"), pod("stale", "3"), pod("gone", "4")}
	end := []m9Pod{pod("good", "1"), pod("lapsed", "2"), pod("stale", "3")}
	at := func(s ...float64) []time.Time {
		var out []time.Time
		for _, x := range s {
			out = append(out, m13At(x))
		}
		return out
	}
	series := map[string][]time.Time{
		"dev-cell-1/ns/good":   at(50, 80, 110, 140),
		"dev-cell-1/ns/lapsed": at(50, 130),
		"dev-cell-1/ns/stale":  at(60, 100, 125),
	}
	r := m13JudgeLive(base, end, series, ttl, m13At(0), m13At(120), m13At(68), 2*time.Second)
	if len(r.Lapsed) != 1 || !strings.HasPrefix(r.Lapsed[0], "dev-cell-1/ns/lapsed had no live SVID for 20s") {
		t.Errorf("lapsed %q, want lapsed for 20s", r.Lapsed)
	}
	if len(r.NoRenew) != 1 || !strings.HasPrefix(r.NoRenew[0], "dev-cell-1/ns/stale") {
		t.Errorf("no renewal %q, want stale only", r.NoRenew)
	}
	if !slices.Equal(r.NotJudged, []string{"dev-cell-1/ns/gone"}) {
		t.Errorf("not judged %q", r.NotJudged)
	}
	if r.Worst == 0 || r.WorstKey == "" {
		t.Errorf("no worst gap: %+v", r)
	}
}

func TestM13FirstIssued(t *testing.T) {
	attempts := []m13Attempt{{Outcome: "issued", End: m13At(1)}, {Outcome: "error", End: m13At(12)}, {Outcome: "issued", End: m13At(14)}}
	if a, ok := m13FirstIssued(attempts, m13At(10)); !ok || !a.End.Equal(m13At(14)) {
		t.Errorf("got %v %t, want the try that ended at +14s", a, ok)
	}
	if _, ok := m13FirstIssued(attempts, m13At(15)); ok {
		t.Error("a try before since counted")
	}
}

func TestM13ContainerRestarts(t *testing.T) {
	pod := func(name, uid string, server, ban int) m9Pod {
		return m9Pod{Cluster: "dev-cp", Namespace: "spire-system", Name: name, UID: uid,
			Containers: map[string]m9Container{"spire-server": {Restarts: server}, "agent-ban": {Restarts: ban}}}
	}
	base := []m9Pod{pod("spire-server-0", "a", 0, 0), pod("spire-server-1", "b", 1, 0), pod("spire-datastore-0", "c", 0, 0)}
	end := []m9Pod{pod("spire-server-0", "a", 1, 2), pod("spire-server-1", "x", 1, 0), pod("spire-datastore-0", "d", 0, 0)}
	replaced, restarted := m13ContainerRestarts(base, end, "spire-system", m13TestPair)
	if len(replaced) != 1 || !strings.HasPrefix(replaced[0], "spire-server-1 was replaced") {
		t.Errorf("replaced %q", replaced)
	}
	if len(restarted["spire-server"]) != 1 || len(restarted["agent-ban"]) != 1 {
		t.Errorf("restarted %v", restarted)
	}
}

func TestM13DownState(t *testing.T) {
	alert := func(name, cluster, state string, synthetic bool) m13Alert {
		l := map[string]string{"alertname": name}
		if cluster != "" {
			l["k8s_cluster_name"] = cluster
		}
		if synthetic {
			l["synthetic"] = "true"
		}
		return m13Alert{Labels: l, State: state}
	}
	for _, c := range []struct {
		name   string
		alerts []m13Alert
		want   string
	}{
		{"no cluster label", []m13Alert{alert(m13ServerDownAlert, "", "Alerting", false)}, "alerting"},
		{"pending", []m13Alert{alert(m13ServerDownAlert, "dev-cp", "Pending", false)}, "pending"},
		{"synthetic", []m13Alert{alert(m13ServerDownAlert, "", "Alerting", true)}, ""},
		{"another cluster", []m13Alert{alert(m13ServerDownAlert, "management", "Alerting", false)}, ""},
		{"another rule", []m13Alert{alert("Source limited", "dev-cp", "Alerting", false)}, ""},
		{"normal", []m13Alert{alert(m13ServerDownAlert, "", "Normal", false)}, "normal"},
	} {
		if got := m13DownState(c.alerts, "dev-cp"); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestM13ParseRotation(t *testing.T) {
	ok := "[spire:rotate-datastore-password] $ scripts/spire-datastore-rotate.sh\n" +
		`{"rotated":true,"secret":"spire-system/spire-datastore","role":"spire","restarted":["spire-server-0","spire-server-1"],"seconds":131}` + "\n"
	out, found := parseM13Rotation(ok)
	if !found || !out.Rotated || !slices.Equal(out.Restarted, m13TestPair) || out.Seconds != 131 || !strings.HasPrefix(out.Line, "{") {
		t.Errorf("got %+v %t", out, found)
	}
	fail := `{"time":"2026-12-12T10:00:00Z","level":"ERROR","msg":"spire:rotate-datastore-password failed","error":"the restart of spire-server-1 failed","repair":"mise run spire:rotate-datastore-password"}`
	out, found = parseM13Rotation(fail)
	if !found || out.Rotated || out.Error == "" || out.Repair == "" {
		t.Errorf("a failure: got %+v %t", out, found)
	}
	if _, found := parseM13Rotation("no json\n"); found {
		t.Error("text with no JSON line parsed")
	}
}

func TestM13ParseRotationCheck(t *testing.T) {
	c, err := parseM13RotationCheck(`{"rotationPending":false,"servers":{"ready":2,"want":2,"notReady":[]},"datastore":true,"secretSignsIn":true,"ok":true}` + "\n")
	if err != nil || !c.OK || c.Servers.Ready != 2 || !c.SecretSignsIn {
		t.Errorf("got %+v %v", c, err)
	}
	if _, err := parseM13RotationCheck("error: x"); err == nil {
		t.Error("a line with no JSON parsed")
	}
}

func TestM13ScriptLogAndSecretMeta(t *testing.T) {
	got := m13ScriptLog("[cell:restart] $ scripts/restart.sh\n==> restarted the SPIRE server spire-server-0 in spire-system in 31s\nerror: x\n")
	if !slices.Equal(got, []string{"restarted the SPIRE server spire-server-0 in spire-system in 31s"}) {
		t.Errorf("got %q", got)
	}
	m, err := parseM13SecretMeta(`{"keys":["password"],"version":"4711"}` + "\n")
	if err != nil || !slices.Equal(m.Keys, []string{"password"}) || m.Version != "4711" {
		t.Errorf("got %+v %v", m, err)
	}
	if _, err := parseM13SecretMeta(`{"keys":[]}`); err == nil {
		t.Error("a projection with no resource version parsed")
	}
}
