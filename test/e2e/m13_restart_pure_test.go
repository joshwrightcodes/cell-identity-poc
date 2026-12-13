package e2e

// The pure part of TestM13LimitsSurviveRestart, TestM13DatastoreRestart and TestM13DatastorePasswordRotation: the limits file of the
// cluster_jwt plugin, the judgement of a restarted server, the plugin block of a SPIRE server config, the SVID cover of an agent, the
// datastore pod, the alert of a stopped server and the output of the rotation script. This file has no build tag, so its tests run with no
// cluster.

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/clusterjwt"
)

const (
	m13LoadedMsg = "limits loaded"
	// m13DataMount is the mount path of the data volume in the server container.
	m13DataMount = "/run/spire/data/"
	// m13KeptSlack is the number of charged tries over the persisted bucket that a restarted server may take before source_limited.
	m13KeptSlack       = 1
	m13ServerDownAlert = "SPIRE server down"
	m13ChecksumKey     = "cell.poc.internal/config-checksum"
	m13OldCheckSkipped = "the check of the old password is skipped"
	m13OldRefusedLine  = "the old password no longer signs in over the address of spire-datastore-0"
)

// m13LimitsEntry is one source of the limits file of the cluster_jwt plugin.
type m13LimitsEntry struct {
	IP     string    `json:"ip"`
	Tokens float64   `json:"tokens"`
	At     time.Time `json:"at"`
}

// parseM13LimitsFile reads the limits file ({"version":1,"sources":[{"ip","tokens","at"}]}) and returns the entry of the source.
func parseM13LimitsFile(raw, source string) (m13LimitsEntry, bool, error) {
	var doc struct {
		Version int              `json:"version"`
		Sources []m13LimitsEntry `json:"sources"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return m13LimitsEntry{}, false, fmt.Errorf("the limits file of %d bytes is no JSON: %w", len(raw), err)
	}
	if doc.Version != 1 {
		return m13LimitsEntry{}, false, fmt.Errorf("the limits file has the version %d, want 1", doc.Version)
	}
	for _, s := range doc.Sources {
		if s.IP == source {
			return s, true, nil
		}
	}
	return m13LimitsEntry{}, false, nil
}

// m13FileSample is one read of the limits file of a server pod from its node: whether the file exists, its modification time on the node,
// and the entry of the source.
type m13FileSample struct {
	Pod            string
	Present, Found bool
	Written        time.Time
	Entry          m13LimitsEntry
}

func (s m13FileSample) String() string {
	switch {
	case !s.Present:
		return s.Pod + ": no limits file"
	case !s.Found:
		return fmt.Sprintf("%s: the limits file written at %s holds no entry of the source", s.Pod, s.Written.UTC().Format("15:04:05.000"))
	}
	return fmt.Sprintf("%s: the limits file written at %s holds the source with %.2f tokens at %s", s.Pod, s.Written.UTC().Format("15:04:05.000"),
		s.Entry.Tokens, s.Entry.At.UTC().Format("15:04:05.000"))
}

// m13FileScript returns the shell script that prints the modification time of the file and then its content, or absent.
func m13FileScript(path string) (string, error) {
	if !regexp.MustCompile(`^/[A-Za-z0-9/_.-]+$`).MatchString(path) {
		return "", fmt.Errorf("the path %q of the limits file is not plain", path)
	}
	return fmt.Sprintf("f='%s'; if [ -e \"$f\" ]; then date -u -r \"$f\" +%%Y-%%m-%%dT%%H:%%M:%%S.%%NZ && cat \"$f\"; else echo absent; fi", path), nil
}

// parseM13FileRead reads the output of m13FileScript.
func parseM13FileRead(pod, out, source string) (m13FileSample, error) {
	s := m13FileSample{Pod: pod}
	first, rest, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if first == "absent" {
		return s, nil
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(first))
	if err != nil {
		return s, fmt.Errorf("the read of the limits file of %s starts with no time: %.100q", pod, first)
	}
	s.Present, s.Written = true, at
	s.Entry, s.Found, err = parseM13LimitsFile(rest, source)
	return s, err
}

// m13Persisted returns the latest write of the limits file of the pod at or before at that the samples saw: the file that a server which
// loaded it at at read.
func m13Persisted(samples []m13FileSample, pod string, at time.Time) (m13FileSample, bool) {
	var best m13FileSample
	ok := false
	for _, s := range samples {
		if s.Pod != pod || !s.Present || s.Written.After(at) {
			continue
		}
		if !ok || s.Written.After(best.Written) {
			best, ok = s, true
		}
	}
	return best, ok
}

// m13LoadLine returns the first plugin line limits loaded of the pod.
func m13LoadLine(p *m13PodLog, pod string) (m13PodLine, bool) {
	lines := p.pick(time.Time{}, time.Time{}, func(l m13PodLine) bool {
		return l.Pod == pod && l.Container == m13ServerContainer && l.str("msg") == m13LoadedMsg
	})
	if len(lines) == 0 {
		return m13PodLine{}, false
	}
	return lines[0], true
}

// m13LoadedSources returns the field sources of a limits loaded line.
func m13LoadedSources(l m13PodLine) (int, bool) {
	switch v := l.Fields["sources"].(type) {
	case float64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	return 0, false
}

// m13PodRefusals returns the refusal lines of the source that the pod logged, by time.
func m13PodRefusals(p *m13PodLog, pod, source string) []m13PodLine {
	return slices.DeleteFunc(p.refusals(source, time.Time{}, time.Time{}), func(l m13PodLine) bool { return l.Pod != pod })
}

// m13KeptDone reports whether each pod has logged a source_limited refusal of the source.
func m13KeptDone(p *m13PodLog, pods []string, source string) bool {
	for _, pod := range pods {
		if !slices.ContainsFunc(m13PodRefusals(p, pod, source), func(l m13PodLine) bool { return l.str("reason") == string(clusterjwt.SourceLimited) }) {
			return false
		}
	}
	return true
}

// m13JudgeKept judges limits_kept for one restarted server from its refusal lines of the source. A server that starts with a full bucket
// takes at least failures charged refusals before its first source_limited line, and lograte logs that first line in a new process. So
// fewer than failures charged refusals show a bucket that the server did not start full, which only the limits file gives. When persisted is
// set, the charged refusals may be at most the tokens of that entry plus its refill up to the first source_limited line, plus slack. It
// returns a description for the log and the problems.
func m13JudgeKept(lines []m13PodLine, pod string, persisted *m13LimitsEntry, failures int, refill time.Duration, slack int) (string, []string) {
	if len(lines) == 0 {
		return pod + ": no refusal of the source", []string{pod + " logged no refusal of the source after its restart, so the keeper did not reach it"}
	}
	charged := 0
	var limited *m13PodLine
	for i := range lines {
		r := lines[i].str("reason")
		if r == string(clusterjwt.SourceLimited) {
			limited = &lines[i]
			break
		}
		if m13Charges(r) {
			charged++
		}
	}
	first := lines[0]
	desc := fmt.Sprintf("%s: %d charged refusals of the source from %s", pod, charged, first.At.UTC().Format("15:04:05.000"))
	held := 0.0
	if persisted != nil {
		held = math.Min(float64(failures), persisted.Tokens+float64(first.At.Sub(persisted.At))/float64(refill))
		desc += fmt.Sprintf("; the persisted bucket held %.2f tokens at %s, so %.2f at the first try", persisted.Tokens,
			persisted.At.UTC().Format("15:04:05.000"), held)
	}
	if limited == nil {
		return desc + "; no source_limited line", []string{fmt.Sprintf("%s did not refuse the source with source_limited after its restart, after %d charged refusals", pod, charged)}
	}
	desc += ", then source_limited at " + limited.At.UTC().Format("15:04:05.000")
	var bad []string
	if charged >= failures {
		msg := fmt.Sprintf("%s took %d charged refusals before source_limited, a full bucket of %d, so its restart dropped the limit of the source", pod, charged, failures)
		if persisted != nil && held > float64(failures-1-slack) {
			msg += fmt.Sprintf(". The persisted bucket had refilled to %.2f tokens by the first try, %s after its last write, so the restart took too long for this check",
				held, first.At.Sub(persisted.At).Round(100*time.Millisecond))
		}
		bad = append(bad, msg)
	}
	if persisted != nil {
		allowed := int(math.Floor(held+float64(limited.At.Sub(first.At))/float64(refill))) + slack
		if charged > allowed {
			bad = append(bad, fmt.Sprintf("%s took %d charged refusals before source_limited, over the %d that the persisted bucket and its refill allow", pod, charged, allowed))
		}
	}
	return desc, bad
}

// m13LimitedRun returns the longest run of consecutive tries that got source_limited.
func m13LimitedRun(attempts []m13Attempt) int {
	run, longest := 0, 0
	for _, a := range attempts {
		if m13ProbeReason(a.Line) != string(clusterjwt.SourceLimited) {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest
}

// m13PluginData returns the settings of plugin_data of NodeAttestor "cluster_jwt" of a SPIRE server config, with each value as written.
func m13PluginData(conf string) (map[string]string, error) {
	out := map[string]string{}
	inPlugin, inData, found := false, false, 0
	depth := 0
	for raw := range strings.SplitSeq(conf, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case !inPlugin && line == `NodeAttestor "cluster_jwt" {`:
			inPlugin, depth = true, 1
			found++
			continue
		case !inPlugin:
			continue
		case !inData && depth == 1 && line == "plugin_data {":
			inData, depth = true, 2
			continue
		}
		opens, closes := strings.Count(line, "{"), strings.Count(line, "}")
		if inData && depth == 2 && opens == 0 && closes == 0 {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("the plugin_data line %q of cluster_jwt has no =", line)
			}
			k = strings.TrimSpace(k)
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("the plugin_data of cluster_jwt sets %s twice", k)
			}
			out[k] = strings.TrimSpace(v)
		}
		depth += opens - closes
		if depth < 2 {
			inData = false
		}
		if depth <= 0 {
			inPlugin = false
		}
	}
	if found != 1 || len(out) == 0 {
		return nil, fmt.Errorf("the config has %d NodeAttestor \"cluster_jwt\" blocks with %d plugin_data settings, want one block with settings", found, len(out))
	}
	return out, nil
}

// m13PluginDiff returns one line for each setting of the plugin that differs between the live config and the render.
func m13PluginDiff(live, want map[string]string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if v, ok := live[k]; !ok {
			out = append(out, fmt.Sprintf("%s: live has none, the render has %s", k, want[k]))
		} else if v != want[k] {
			out = append(out, fmt.Sprintf("%s: live has %s, the render has %s", k, v, want[k]))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(live)) {
		if _, ok := want[k]; !ok {
			out = append(out, fmt.Sprintf("%s: live has %s, the render has none", k, live[k]))
		}
	}
	return out
}

// m13LimitsRel returns the path of the limits file on the data volume, from limits_file of the plugin settings.
func m13LimitsRel(data map[string]string) (string, error) {
	v := strings.Trim(data["limits_file"], `"`)
	rel, ok := strings.CutPrefix(v, m13DataMount)
	if !ok || rel == "" || strings.Contains(rel, "..") {
		return "", fmt.Errorf("the live config sets limits_file %q, which is no file on the data volume %s", v, m13DataMount)
	}
	return rel, nil
}

// m13BundleServer returns server.conf of ConfigMap spire-server and the config checksum of the pod template of StatefulSet spire-server, from
// the objects of the hydrated bundle spire-server.
func m13BundleServer(objs []map[string]any) (conf, checksum string, err error) {
	str := func(m any, path ...string) string {
		for _, p := range path {
			mm, ok := m.(map[string]any)
			if !ok {
				return ""
			}
			m = mm[p]
		}
		s, _ := m.(string)
		return s
	}
	for _, o := range objs {
		if str(o, "metadata", "name") != "spire-server" || str(o, "metadata", "namespace") != "spire-system" {
			continue
		}
		switch str(o, "kind") {
		case "ConfigMap":
			conf = str(o, "data", "server.conf")
		case "StatefulSet":
			checksum = str(o, "spec", "template", "metadata", "annotations", m13ChecksumKey)
		}
	}
	if conf == "" || checksum == "" {
		return "", "", fmt.Errorf("the bundle spire-server has no server.conf in ConfigMap spire-server (%t) or no %s on StatefulSet spire-server (%t)",
			conf != "", m13ChecksumKey, checksum != "")
	}
	return conf, checksum, nil
}

// m13DatastoreState is the part of pod spire-datastore-0 that TestM13DatastoreRestart reads. ReadySince is the time of the last change of
// its Ready condition, by the clock of the cluster.
type m13DatastoreState struct {
	UID             string
	Ready, Deleting bool
	ReadySince      time.Time
}

func parseM13DatastorePod(raw string) (m13DatastoreState, error) {
	var p struct {
		Metadata struct {
			UID               string  `json:"uid"`
			DeletionTimestamp *string `json:"deletionTimestamp"`
		} `json:"metadata"`
		Status struct {
			Conditions []struct {
				Type               string    `json:"type"`
				Status             string    `json:"status"`
				LastTransitionTime time.Time `json:"lastTransitionTime"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return m13DatastoreState{}, fmt.Errorf("the datastore pod is no JSON: %w", err)
	}
	s := m13DatastoreState{UID: p.Metadata.UID, Deleting: p.Metadata.DeletionTimestamp != nil}
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" && !s.Deleting {
			s.Ready, s.ReadySince = true, c.LastTransitionTime
		}
	}
	return s, nil
}

// m13Uncovered returns the longest time from start to end in which an agent held no SVID that had not expired. Each expiry that the samples
// saw covers the time from that expiry less ttl to the expiry.
func m13Uncovered(expiries []time.Time, ttl time.Duration, start, end time.Time) time.Duration {
	sorted := slices.Clone(expiries)
	slices.SortFunc(sorted, func(a, b time.Time) int { return a.Compare(b) })
	cur := start
	var longest time.Duration
	for _, e := range slices.CompactFunc(sorted, time.Time.Equal) {
		if !cur.Before(end) {
			break
		}
		if !e.After(cur) {
			continue
		}
		if issued := e.Add(-ttl); issued.After(cur) {
			stop := issued
			if stop.After(end) {
				stop = end
			}
			longest = max(longest, stop.Sub(cur))
		}
		cur = e
	}
	if cur.Before(end) {
		longest = max(longest, end.Sub(cur))
	}
	return longest
}

// m13LiveResult is the judgement of agents_renew of TestM13DatastoreRestart.
type m13LiveResult struct {
	Lapsed, NoRenew, NotJudged []string
	Worst                      time.Duration
	WorstKey                   string
}

// m13JudgeLive judges each agent pod of base that end still holds with the same UID: its SVIDs must cover the time from start to stop with no
// gap over slack, and one of them must be issued after renewed. Worst is the longest time with no new SVID (m13RenewGap). A pod that is gone
// or was replaced is not judged.
func m13JudgeLive(base, end []m9Pod, series map[string][]time.Time, ttl time.Duration, start, stop, renewed time.Time, slack time.Duration) m13LiveResult {
	after := map[string]string{}
	for _, p := range end {
		after[p.Key()] = p.UID
	}
	var r m13LiveResult
	for _, p := range base {
		if uid, ok := after[p.Key()]; !ok || uid != p.UID {
			r.NotJudged = append(r.NotJudged, p.Key())
			continue
		}
		got := series[p.Key()]
		if gap := m13RenewGap(got, ttl, start, stop); gap > r.Worst {
			r.Worst, r.WorstKey = gap, p.Key()
		}
		if u := m13Uncovered(got, ttl, start, stop); u > slack {
			r.Lapsed = append(r.Lapsed, fmt.Sprintf("%s had no live SVID for %s (expiries %s)", p.Key(), u.Round(time.Second), m13Times(got)))
		}
		if !slices.ContainsFunc(got, func(e time.Time) bool { return e.Add(-ttl).After(renewed) }) {
			r.NoRenew = append(r.NoRenew, fmt.Sprintf("%s (expiries %s)", p.Key(), m13Times(got)))
		}
	}
	return r
}

// m13FirstIssued returns the first try that issued and ended at since or later.
func m13FirstIssued(attempts []m13Attempt, since time.Time) (m13Attempt, bool) {
	for _, a := range attempts {
		if a.Outcome == "issued" && !a.End.Before(since) {
			return a, true
		}
	}
	return m13Attempt{}, false
}

// m13ContainerRestarts compares the containers of the named pods of a namespace in two pod lists. It returns one line for each pod that is
// gone or has another UID, and one for each container whose restart count grew, keyed by container name.
func m13ContainerRestarts(base, end []m9Pod, ns string, names []string) (replaced []string, restarted map[string][]string) {
	restarted = map[string][]string{}
	after := map[string]m9Pod{}
	for _, p := range end {
		if p.Namespace == ns {
			after[p.Name] = p
		}
	}
	for _, b := range base {
		if b.Namespace != ns || !slices.Contains(names, b.Name) {
			continue
		}
		e, ok := after[b.Name]
		switch {
		case !ok:
			replaced = append(replaced, b.Name+" is gone")
			continue
		case e.UID != b.UID:
			replaced = append(replaced, fmt.Sprintf("%s was replaced: UID %s, then %s", b.Name, b.UID, e.UID))
			continue
		}
		for _, c := range slices.Sorted(maps.Keys(b.Containers)) {
			if n := e.Containers[c].Restarts; n != b.Containers[c].Restarts {
				restarted[c] = append(restarted[c], fmt.Sprintf("%s/%s: %d restarts, then %d", b.Name, c, b.Containers[c].Restarts, n))
			}
		}
	}
	return replaced, restarted
}

// m13DownState returns the state of the alert SPIRE server down: alerting, pending, another state in lower case, or "" when Grafana lists
// none. The rule counts the servers of dev-cp, so its alert carries no cluster label. An alert with the label synthetic=true does not count.
func m13DownState(alerts []m13Alert, cluster string) string {
	state := ""
	for _, a := range alerts {
		if a.Labels["alertname"] != m13ServerDownAlert || a.Labels["synthetic"] == "true" {
			continue
		}
		if c := a.Labels["k8s_cluster_name"]; c != "" && c != cluster {
			continue
		}
		s := strings.ToLower(a.State)
		switch {
		case s == "alerting" || s == "firing":
			return "alerting"
		case strings.HasPrefix(s, "pending"):
			state = "pending"
		case state == "":
			state = s
		}
	}
	return state
}

// m13RotationOut is the JSON line of spire:rotate-datastore-password: the result of a rotation, or the error of json_fail.
type m13RotationOut struct {
	Rotated   bool     `json:"rotated"`
	Restarted []string `json:"restarted"`
	Seconds   int      `json:"seconds"`
	Error     string   `json:"error"`
	Repair    string   `json:"repair"`
	Line      string   `json:"-"`
}

// parseM13Rotation returns the last JSON object line of the standard output of the rotation script.
func parseM13Rotation(stdout string) (m13RotationOut, bool) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		var o m13RotationOut
		if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &o) == nil {
			o.Line = l
			return o, true
		}
	}
	return m13RotationOut{}, false
}

// m13RotationCheck is the JSON line of spire:rotate-datastore-password -- --check.
type m13RotationCheck struct {
	RotationPending bool `json:"rotationPending"`
	Servers         struct {
		Ready int `json:"ready"`
		Want  int `json:"want"`
	} `json:"servers"`
	Datastore     bool `json:"datastore"`
	SecretSignsIn bool `json:"secretSignsIn"`
	OK            bool `json:"ok"`
}

func parseM13RotationCheck(stdout string) (m13RotationCheck, error) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var c m13RotationCheck
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &c); err != nil {
		return c, fmt.Errorf("the check printed %.300q, which ends with no JSON line: %w", stdout, err)
	}
	return c, nil
}

// m13ScriptLog returns the log lines (==> ...) of a script from its standard error.
func m13ScriptLog(stderr string) []string {
	var out []string
	for l := range strings.SplitSeq(stderr, "\n") {
		if strings.HasPrefix(l, "==> ") {
			out = append(out, strings.TrimPrefix(l, "==> "))
		}
	}
	return out
}

// m13SecretMeta is the projection of Secret spire-datastore that the test reads: its key names and its resource version.
type m13SecretMeta struct {
	Keys    []string `json:"keys"`
	Version string   `json:"version"`
}

func parseM13SecretMeta(out string) (m13SecretMeta, error) {
	var m m13SecretMeta
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil || m.Version == "" {
		return m, fmt.Errorf("the projection of Secret spire-datastore is %.200q: %v", out, err)
	}
	return m, nil
}
