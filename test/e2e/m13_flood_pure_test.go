package e2e

// The pure part of TestM13FloodBound: the timeline, the egress of the flood namespace, the JSON log lines of the SPIRE servers and the
// attest gates, the spire-agent container starts, the flood summary of attestprobe, the alert list of Grafana and the judgement of each
// subtest. This file has no build tag, so its tests run with no cluster.

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	m13FloodDuration = 6 * time.Minute
	// m13FirstVictim is the time from the start of the flood to the first delete of the mesh-view pod of the victim cell.
	m13FirstVictim = 60 * time.Second
	m13VictimEvery = 90 * time.Second
	m13Victims     = 3
	// m13VictimWait bounds the wait for the plugin line attested of one new mesh-view pod. It is under m13VictimEvery, so the deletes keep
	// their times.
	m13VictimWait = 80 * time.Second

	m13AttestedMsg    = "attested"
	m13RefusedMsg     = "attestation refused"
	m13GateRefusedMsg = "connection refused"
	m13AgentContainer = "spire-agent"
)

// m13VictimAt returns the time of delete i, counted from 0, of the mesh-view pod after the start of the flood.
func m13VictimAt(start time.Time, i int) time.Time {
	return start.Add(m13FirstVictim + time.Duration(i)*m13VictimEvery)
}

// m13FloodEgress returns the egress rules of the flood namespace: the SPIRE node port on the node address of dev-cp, the address of the
// Service kubernetes on its port, and each API server endpoint on its port.
func m13FloodEgress(cpIP string, nodePort int, apiServiceIP string, apiServicePort int, apiPeers []string, apiPort int) []map[string]any {
	tcp := func(port int) []any { return []any{map[string]any{"protocol": "TCP", "port": port}} }
	block := func(ip string) map[string]any { return map[string]any{"ipBlock": map[string]any{"cidr": ip + "/32"}} }
	var peers []any
	for _, p := range apiPeers {
		peers = append(peers, block(p))
	}
	return []map[string]any{
		{"to": []any{block(cpIP)}, "ports": tcp(nodePort)},
		{"to": []any{block(apiServiceIP)}, "ports": tcp(apiServicePort)},
		{"to": peers, "ports": tcp(apiPort)},
	}
}

// parseM13APIPeers reads the JSON of kubectl get endpointslices of the Service kubernetes, and returns the endpoint addresses and their port.
func parseM13APIPeers(raw string) ([]string, int, error) {
	var list struct {
		Items []struct {
			Endpoints []struct {
				Addresses []string `json:"addresses"`
			} `json:"endpoints"`
			Ports []struct {
				Port int `json:"port"`
			} `json:"ports"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, 0, fmt.Errorf("the EndpointSlices of the API server are no JSON: %w", err)
	}
	var addrs []string
	port := 0
	for _, it := range list.Items {
		for _, e := range it.Endpoints {
			addrs = append(addrs, e.Addresses...)
		}
		for _, p := range it.Ports {
			if port != 0 && p.Port != port {
				return nil, 0, fmt.Errorf("the API server endpoints use the ports %d and %d", port, p.Port)
			}
			port = p.Port
		}
	}
	slices.Sort(addrs)
	addrs = slices.Compact(addrs)
	if len(addrs) == 0 || port == 0 {
		return nil, 0, fmt.Errorf("the EndpointSlices of the API server name no address or no port: %.300s", raw)
	}
	return addrs, port, nil
}

// m13LogLine is one JSON log line of kubectl logs --timestamps. At is the kubelet time of the line.
type m13LogLine struct {
	At     time.Time
	Fields map[string]any
}

func (l m13LogLine) str(k string) string {
	s, _ := l.Fields[k].(string)
	return s
}

// parseM13JSONLine reads one line of kubectl logs --timestamps. It reports false for a line with no timestamp or with text that is no JSON
// object.
func parseM13JSONLine(line string) (m13LogLine, bool) {
	stamp, text, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok {
		return m13LogLine{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return m13LogLine{}, false
	}
	var fields map[string]any
	if json.Unmarshal([]byte(text), &fields) != nil || fields == nil {
		return m13LogLine{}, false
	}
	return m13LogLine{At: at, Fields: fields}, true
}

// m13FloodLog holds the log lines that the flood judgement reads: the plugin lines attested and attestation refused, and the gate line
// connection refused. The reads of a container overlap, so each line counts once, by its container and its text.
type m13FloodLog struct {
	seen                    map[string]bool
	Attested, Refused, Gate []m13LogLine
}

func newM13FloodLog() *m13FloodLog { return &m13FloodLog{seen: map[string]bool{}} }

// add files the lines of one read of a container log. from names the container, for example spire-server-0/attest-gate.
func (f *m13FloodLog) add(from, logs string) {
	for line := range strings.SplitSeq(logs, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || f.seen[from+" "+line] {
			continue
		}
		l, ok := parseM13JSONLine(line)
		if !ok {
			continue
		}
		switch l.str("msg") {
		case m13AttestedMsg:
			f.Attested = append(f.Attested, l)
		case m13RefusedMsg:
			f.Refused = append(f.Refused, l)
		case m13GateRefusedMsg:
			f.Gate = append(f.Gate, l)
		default:
			continue
		}
		f.seen[from+" "+line] = true
	}
}

// m13AgentUID returns the pod UID of a cluster_jwt agent ID of a cell, or "".
func m13AgentUID(agentID, cell string) string {
	_, rest, ok := strings.Cut(agentID, "/spire/agent/cluster_jwt/"+cell+"/")
	if !ok {
		return ""
	}
	uid, _, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	return uid
}

// attestedAt returns the time of the first plugin line attested of the cell whose agent ID carries the pod UID.
func (f *m13FloodLog) attestedAt(cell, uid string) (time.Time, bool) {
	var first time.Time
	for _, l := range f.Attested {
		if l.str("cell") == cell && m13AgentUID(l.str("agent_id"), cell) == uid && (first.IsZero() || l.At.Before(first)) {
			first = l.At
		}
	}
	return first, !first.IsZero()
}

// m13CountBy counts the lines from from to to that keep, by the value of the field key.
func m13CountBy(lines []m13LogLine, from, to time.Time, key string, keep func(m13LogLine) bool) map[string]int {
	out := map[string]int{}
	for _, l := range lines {
		if l.At.Before(from) || l.At.After(to) || !keep(l) {
			continue
		}
		out[l.str(key)]++
	}
	return out
}

// m13Counts writes counts as "key n" in key order.
func m13Counts(c map[string]int) string {
	if len(c) == 0 {
		return "none"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(c)) {
		name := k
		if name == "" {
			name = `""`
		}
		parts = append(parts, fmt.Sprintf("%s %d", name, c[k]))
	}
	return strings.Join(parts, ", ")
}

// attribution says whether the alert of the rule title started in the flood that began at start, given its state at the first read.
func (s *m13AlertSeen) attribution(title, initial string, start time.Time) string {
	at, ok := s.ActiveAt[title]
	switch {
	case !ok:
		return "no read gave an activeAt"
	case initial == "alerting" && at.Before(start):
		return fmt.Sprintf("active since flood -%s and alerting at the first read: this run shows the wiring through real refusals, "+
			"but not that this flood fired the alert", start.Sub(at).Round(time.Second))
	case at.Before(start):
		return fmt.Sprintf("active since flood -%s", start.Sub(at).Round(time.Second))
	default:
		return fmt.Sprintf("active since flood +%s", at.Sub(start).Round(time.Second))
	}
}

// m13LastRefusal returns the time of the last refused line of the source, or the zero time.
func m13LastRefusal(refused []m13LogLine, source string) time.Time {
	var last time.Time
	for _, l := range refused {
		if l.str("source_ip") == source && l.At.After(last) {
			last = l.At
		}
	}
	return last
}

// m13Victim is one new mesh-view pod of the victim cell. Start is the first start of its spire-agent container, and Attested the time of
// the plugin line attested with its pod UID.
type m13Victim struct {
	Pod, UID                 string
	Deleted, Start, Attested time.Time
	Restarts                 int
	// Missing says why the victim has no time. It is empty when the victim has one.
	Missing string
}

func (v m13Victim) Delay() time.Duration { return v.Attested.Sub(v.Start) }

func (v m13Victim) String() string {
	if v.Missing != "" {
		return fmt.Sprintf("pod %s (UID %s): %s", v.Pod, v.UID, v.Missing)
	}
	return fmt.Sprintf("pod %s (UID %s): spire-agent started %s, attested %s, %s (%d spire-agent restarts)", v.Pod, v.UID,
		v.Start.UTC().Format("15:04:05"), v.Attested.UTC().Format("15:04:05.000"), v.Delay().Round(100*time.Millisecond), v.Restarts)
}

// m13JudgeVictims returns the problems of victim_within_bound: want victims, each with a time from the start of its spire-agent container
// to its line attested of at most bound.
func m13JudgeVictims(victims []m13Victim, want int, bound time.Duration) []string {
	var bad []string
	if len(victims) != want {
		bad = append(bad, fmt.Sprintf("%d of %d mesh-view pods were measured", len(victims), want))
	}
	for i, v := range victims {
		switch {
		case v.Missing != "":
			bad = append(bad, fmt.Sprintf("victim %d: %s", i+1, v))
		case v.Delay() > bound:
			bad = append(bad, fmt.Sprintf("victim %d took over %s: %s", i+1, bound, v))
		}
	}
	return bad
}

// m13JudgeFlood returns the problems of flood_limited: from from to to, the plugin must refuse the source with source_limited and with
// source_busy, and an attest gate must log a source_rate refusal of the source.
func m13JudgeFlood(f *m13FloodLog, source string, from, to time.Time) []string {
	plugin := m13CountBy(f.Refused, from, to, "reason", func(l m13LogLine) bool { return l.str("source_ip") == source })
	gate := m13CountBy(f.Gate, from, to, "reason", func(l m13LogLine) bool { return l.str("source") == source })
	var bad []string
	for _, r := range []string{"source_limited", "source_busy"} {
		if plugin[r] == 0 {
			bad = append(bad, fmt.Sprintf("the plugin logged no %s refusal for the source %s; its refusals of the source: %s", r, source, m13Counts(plugin)))
		}
	}
	if gate["source_rate"] == 0 {
		bad = append(bad, fmt.Sprintf("no attest gate logged a source_rate refusal of the source %s; its gate refusals: %s", source, m13Counts(gate)))
	}
	return bad
}

// m13JudgeSlots returns the problem of victim_slots_free: from from to to, no refusal too_many_pending of the victim cell, from any source.
func m13JudgeSlots(f *m13FloodLog, cell string, from, to time.Time) []string {
	bySource := m13CountBy(f.Refused, from, to, "source_ip", func(l m13LogLine) bool {
		return l.str("reason") == "too_many_pending" && l.str("cell") == cell
	})
	if len(bySource) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("the plugin refused cell %s with too_many_pending, by source: %s", cell, m13Counts(bySource))}
}

// m13AgentState is a pod with the starts of its spire-agent container. Started is the start of the running container, and Before the start
// of the container before it. Each is zero when the pod status does not give it.
type m13AgentState struct {
	Namespace, Name, UID string
	Deleting, HasAgent   bool
	Started, Before      time.Time
	Restarts             int
}

// parseM13AgentStates reads the JSON of kubectl get pods.
func parseM13AgentStates(raw string) ([]m13AgentState, error) {
	type stamp struct {
		StartedAt string `json:"startedAt"`
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace         string  `json:"namespace"`
				Name              string  `json:"name"`
				UID               string  `json:"uid"`
				DeletionTimestamp *string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Status struct {
				ContainerStatuses []struct {
					Name         string `json:"name"`
					RestartCount int    `json:"restartCount"`
					State        struct {
						Running *stamp `json:"running"`
					} `json:"state"`
					LastState struct {
						Terminated *stamp `json:"terminated"`
					} `json:"lastState"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("the pod list is no JSON: %w", err)
	}
	parse := func(s *stamp) (time.Time, error) {
		if s == nil || s.StartedAt == "" {
			return time.Time{}, nil
		}
		return time.Parse(time.RFC3339, s.StartedAt)
	}
	var out []m13AgentState
	for _, it := range list.Items {
		s := m13AgentState{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, UID: it.Metadata.UID, Deleting: it.Metadata.DeletionTimestamp != nil}
		for _, c := range it.Status.ContainerStatuses {
			if c.Name != m13AgentContainer {
				continue
			}
			var err error
			s.HasAgent, s.Restarts = true, c.RestartCount
			if s.Started, err = parse(c.State.Running); err != nil {
				return nil, fmt.Errorf("pod %s/%s: %w", s.Namespace, s.Name, err)
			}
			if s.Before, err = parse(c.LastState.Terminated); err != nil {
				return nil, fmt.Errorf("pod %s/%s: %w", s.Namespace, s.Name, err)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// firstStart returns the earliest known start of the spire-agent container of a pod, or the zero time.
func (s m13AgentState) firstStart() time.Time {
	switch {
	case s.Before.IsZero():
		return s.Started
	case s.Started.IsZero() || s.Before.Before(s.Started):
		return s.Before
	}
	return s.Started
}

// startBefore returns the latest known start of the spire-agent container of a pod that is not after at.
func (s m13AgentState) startBefore(at time.Time) (time.Time, bool) {
	var best time.Time
	for _, c := range []time.Time{s.Started, s.Before} {
		if !c.IsZero() && !c.After(at) && c.After(best) {
			best = c
		}
	}
	return best, !best.IsZero()
}

// m13OwnRecord writes the record of own_cell_recorded: each line attested of cell from from to to, with the time from the start of the
// spire-agent container of its pod when states know the pod, and the refusals of the cell by reason.
func m13OwnRecord(f *m13FloodLog, cell string, states []m13AgentState, from, to time.Time) []string {
	byUID := map[string]m13AgentState{}
	for _, s := range states {
		byUID[s.UID] = s
	}
	var out []string
	for _, l := range f.Attested {
		if l.str("cell") != cell || l.At.Before(from) || l.At.After(to) {
			continue
		}
		uid := m13AgentUID(l.str("agent_id"), cell)
		line := fmt.Sprintf("attested %s at %s (flood +%s), pod UID %s", cell, l.At.UTC().Format("15:04:05.000"), l.At.Sub(from).Round(time.Second), uid)
		if s, ok := byUID[uid]; ok {
			line += fmt.Sprintf(" (%s/%s)", s.Namespace, s.Name)
			if start, ok := s.startBefore(l.At); ok {
				line += fmt.Sprintf(", %s after the start of its spire-agent container", l.At.Sub(start).Round(100*time.Millisecond))
			}
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		out = append(out, fmt.Sprintf("no line attested of %s in the flood", cell))
	}
	refused := m13CountBy(f.Refused, from, to, "reason", func(l m13LogLine) bool { return l.str("cell") == cell })
	return append(out, fmt.Sprintf("refusals of cell %s in the flood: %s", cell, m13Counts(refused)))
}

// m13FloodSummary is one summary line of attestprobe --flood.
type m13FloodSummary struct {
	ElapsedS int            `json:"elapsed_s"`
	Attempts int            `json:"attempts"`
	Outcomes map[string]int `json:"outcomes"`
	Final    bool           `json:"final"`
}

// parseM13FloodSummary returns the last summary line of the log of attestprobe --flood, and the error line of the probe when it printed one.
func parseM13FloodSummary(logs string) (last m13FloodSummary, found bool, probeErr string) {
	for line := range strings.SplitSeq(logs, "\n") {
		var rec map[string]json.RawMessage
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &rec) != nil {
			continue
		}
		if e, ok := rec["error"]; ok {
			probeErr = string(e)
			continue
		}
		if _, ok := rec["attempts"]; !ok {
			continue
		}
		var s m13FloodSummary
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &s) == nil {
			last, found = s, true
		}
	}
	return last, found, probeErr
}

// m13Alert is one alert of /api/prometheus/grafana/api/v1/alerts.
type m13Alert struct {
	Labels   map[string]string `json:"labels"`
	State    string            `json:"state"`
	ActiveAt *time.Time        `json:"activeAt"`
}

func parseM13Alerts(body []byte) ([]m13Alert, error) {
	var r struct {
		Data struct {
			Alerts []m13Alert `json:"alerts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("the alert list is no JSON: %w: %.300s", err, body)
	}
	return r.Data.Alerts, nil
}

// m13Real reports whether a is a real (not synthetic) alert of the rule title for the cluster.
func m13Real(a m13Alert, title, cluster string) bool {
	return a.Labels["alertname"] == title && a.Labels["k8s_cluster_name"] == cluster && a.Labels["synthetic"] != "true"
}

// m13AlertState returns the state of the real alert of the rule title for the cluster: alerting, pending, another state in lower case, or
// "" when Grafana lists none. An alert with the label synthetic=true does not count.
func m13AlertState(alerts []m13Alert, title, cluster string) string {
	state := ""
	for _, a := range alerts {
		if !m13Real(a, title, cluster) {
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

// m13AlertSeen records, for each rule title, the first time of each state that the polls saw, and the earliest activeAt of a real instance.
type m13AlertSeen struct {
	First         map[string]map[string]time.Time
	ActiveAt      map[string]time.Time
	Polls, Failed int
	LastErr       string
}

func newM13AlertSeen() *m13AlertSeen {
	return &m13AlertSeen{First: map[string]map[string]time.Time{}, ActiveAt: map[string]time.Time{}}
}

func (s *m13AlertSeen) note(at time.Time, alerts []m13Alert, cluster string, titles ...string) {
	s.Polls++
	for _, title := range titles {
		for _, a := range alerts {
			if m13Real(a, title, cluster) && a.ActiveAt != nil && !a.ActiveAt.IsZero() {
				if old, ok := s.ActiveAt[title]; !ok || a.ActiveAt.Before(old) {
					s.ActiveAt[title] = *a.ActiveAt
				}
			}
		}
		state := m13AlertState(alerts, title, cluster)
		if state == "" {
			continue
		}
		if s.First[title] == nil {
			s.First[title] = map[string]time.Time{}
		}
		if _, ok := s.First[title][state]; !ok {
			s.First[title][state] = at
		}
	}
}

// states writes the states of a rule title with the time of each after start, or "never listed".
func (s *m13AlertSeen) states(title string, start time.Time) string {
	seen := s.First[title]
	if len(seen) == 0 {
		return "never listed"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		parts = append(parts, fmt.Sprintf("%s at flood +%s", k, seen[k].Sub(start).Round(time.Second)))
	}
	return strings.Join(parts, ", ")
}
