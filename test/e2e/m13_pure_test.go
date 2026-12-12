package e2e

// The pure part of the M13 HA tests: the probe log of attestprobe --repeat, the judgement of a stop window, the renewal gaps of the agents,
// the spire-agent restarts and the authority of a SPIRE server. This file has no build tag, so its tests run with no cluster.

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// m13Attempt is one attestation of attestprobe --repeat, read from kubectl logs --timestamps.
type m13Attempt struct {
	Start, End time.Time
	// Outcome is issued, denied or error.
	Outcome string
	// SKI is the subject key ID of the intermediate CA of an issued SVID, or unknown.
	SKI  string
	Line string
}

func (a m13Attempt) String() string {
	return fmt.Sprintf("%s %s", a.Start.UTC().Format("15:04:05.000"), a.Line)
}

// m13NormSKI writes a subject key ID as lower-case hex with no separators, the form of attestprobe and of spire-server localauthority.
func m13NormSKI(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

// parseM13ProbeLog reads the lines of attestprobe --repeat with the kubelet timestamps. End is the time of the line. The probe waits every
// after each line, so Start is the end of the attempt before plus every, and the end itself for the first attempt. Other lines, such as the
// summary line, are left out.
func parseM13ProbeLog(logs string, every time.Duration) ([]m13Attempt, error) {
	var out []m13Attempt
	for line := range strings.SplitSeq(logs, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		stamp, text, _ := strings.Cut(line, " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, fmt.Errorf("the probe line %q starts with no timestamp: %w", line, err)
		}
		a := m13Attempt{End: at, Line: text}
		switch {
		case strings.HasPrefix(text, "issued:"):
			_, ski, ok := strings.Cut(text, " ski:")
			if !ok || m13NormSKI(ski) == "" {
				return nil, fmt.Errorf("the probe line %q names no ski", text)
			}
			a.Outcome, a.SKI = "issued", m13NormSKI(ski)
		case strings.HasPrefix(text, "denied:"):
			a.Outcome = "denied"
		case strings.HasPrefix(text, "error:"):
			a.Outcome = "error"
		default:
			continue
		}
		a.Start = a.End
		if n := len(out); n > 0 && out[n-1].End.Add(every).Before(a.End) {
			a.Start = out[n-1].End.Add(every)
		}
		out = append(out, a)
	}
	return out, nil
}

// m13ThroughOther judges the attempts that start in the stop window from stop to end. Each attempt that starts at stop plus grace or later
// must issue under the intermediate other. Of the attempts that start before that, at most maxEarly may fail (denied or error). An early
// attempt that issues under either intermediate is fine. At least minLate attempts must start after the grace, so a probe that stopped cannot
// pass. It returns the problems.
func m13ThroughOther(attempts []m13Attempt, stop, end time.Time, grace time.Duration, other string, maxEarly, minLate int) []string {
	var bad, early []string
	late := 0
	switchAt := stop.Add(grace)
	for _, a := range attempts {
		if a.Start.Before(stop) || !a.Start.Before(end) {
			continue
		}
		if a.Start.Before(switchAt) {
			if a.Outcome != "issued" {
				early = append(early, a.String())
			}
			continue
		}
		late++
		if a.Outcome != "issued" || a.SKI != other {
			bad = append(bad, a.String())
		}
	}
	var problems []string
	if len(bad) > 0 {
		problems = append(problems, fmt.Sprintf("%d of %d attempts from %s after the stop did not issue under the other intermediate %s: %s",
			len(bad), late, grace, other, strings.Join(m13First(bad, 10), "; ")))
	}
	if len(early) > maxEarly {
		problems = append(problems, fmt.Sprintf("%d attempts in the first %s after the stop failed, over %d: %s",
			len(early), grace, maxEarly, strings.Join(m13First(early, 10), "; ")))
	}
	if late < minLate {
		problems = append(problems, fmt.Sprintf("only %d attempts started from %s after the stop to the end of the window, under %d, so the probe did not run",
			late, grace, minLate))
	}
	return problems
}

// m13IssuedSKIs counts the attempts that issued and ended at since or later, by the subject key ID of their intermediate.
func m13IssuedSKIs(attempts []m13Attempt, since time.Time) map[string]int {
	out := map[string]int{}
	for _, a := range attempts {
		if a.Outcome == "issued" && !a.End.Before(since) {
			out[a.SKI]++
		}
	}
	return out
}

// m13RenewGap returns the longest time from start to end in which one agent got no new SVID. expiries are the SVID expiries that the samples
// saw, in any order. An SVID expires ttl after its issue, so each distinct expiry less ttl is the time of one issue. The gaps run from start to
// the first issue after it, between issues, and from the last issue to end. Issues before start or after end do not count.
func m13RenewGap(expiries []time.Time, ttl time.Duration, start, end time.Time) time.Duration {
	sorted := slices.Clone(expiries)
	slices.SortFunc(sorted, func(a, b time.Time) int { return a.Compare(b) })
	last := start
	var longest time.Duration
	for _, e := range slices.CompactFunc(sorted, time.Time.Equal) {
		issued := e.Add(-ttl)
		if !issued.After(start) || issued.After(end) {
			continue
		}
		longest = max(longest, issued.Sub(last))
		last = issued
	}
	return max(longest, end.Sub(last))
}

// m13RenewResult is the judgement of agents_renew.
type m13RenewResult struct {
	Bad, NotJudged []string
	Worst          time.Duration
	WorstKey       string
}

// m13JudgeRenewals judges each agent pod of base that end still holds with the same UID: m13RenewGap of its expiries in series, from start
// to stop, must be at most bound. A pod that is gone or was replaced is not judged, as in m13AgentRestarts, because its agent stops with it.
func m13JudgeRenewals(base, end []m9Pod, series map[string][]time.Time, ttl time.Duration, start, stop time.Time, bound time.Duration) m13RenewResult {
	after := map[string]string{}
	for _, p := range end {
		after[p.Key()] = p.UID
	}
	var r m13RenewResult
	for _, p := range base {
		if uid, ok := after[p.Key()]; !ok || uid != p.UID {
			r.NotJudged = append(r.NotJudged, p.Key())
			continue
		}
		got := series[p.Key()]
		gap := m13RenewGap(got, ttl, start, stop)
		if gap > r.Worst {
			r.Worst, r.WorstKey = gap, p.Key()
		}
		if gap > bound {
			r.Bad = append(r.Bad, fmt.Sprintf("%s for %s (expiries %s)", p.Key(), gap.Round(time.Second), m13Times(got)))
		}
	}
	return r
}

// m13Times writes the distinct times in order, as hh:mm:ss.
func m13Times(ts []time.Time) string {
	sorted := slices.Clone(ts)
	slices.SortFunc(sorted, func(a, b time.Time) int { return a.Compare(b) })
	var out []string
	for _, t := range slices.CompactFunc(sorted, time.Time.Equal) {
		out = append(out, t.UTC().Format("15:04:05"))
	}
	return strings.Join(out, " ")
}

// m13AgentRestarts compares the spire-agent containers of two pod lists. It returns one problem for each spire-agent container whose restart
// count grew, and one note for each pod that is gone or was replaced, because a restart count cannot judge those.
func m13AgentRestarts(base, end []m9Pod) (bad, notes []string) {
	after := map[string]m9Pod{}
	for _, p := range end {
		after[p.Key()] = p
	}
	for _, b := range base {
		before, ok := b.Containers["spire-agent"]
		if !ok {
			continue
		}
		e, ok := after[b.Key()]
		switch {
		case !ok:
			notes = append(notes, fmt.Sprintf("pod %s is gone", b.Key()))
		case e.UID != b.UID:
			notes = append(notes, fmt.Sprintf("pod %s was replaced: UID %s, then %s", b.Key(), b.UID, e.UID))
		case e.Containers["spire-agent"].Restarts != before.Restarts:
			bad = append(bad, fmt.Sprintf("the spire-agent container of %s restarted: %d restarts, then %d",
				b.Key(), before.Restarts, e.Containers["spire-agent"].Restarts))
		}
	}
	slices.Sort(bad)
	slices.Sort(notes)
	return bad, notes
}

// m13AgentPods keeps the pods that run a spire-agent container.
func m13AgentPods(pods []m9Pod) []m9Pod {
	var out []m9Pod
	for _, p := range pods {
		if _, ok := p.Containers["spire-agent"]; ok {
			out = append(out, p)
		}
	}
	return out
}

// m13AuthoritySKI reads the subject key ID of the upstream authority of the active X.509 authority from the JSON of
// spire-server localauthority x509 show, as scripts/pki-rotate-intermediate.sh does.
func m13AuthoritySKI(raw string) (string, error) {
	var res struct {
		Active struct {
			UpstreamSKI string `json:"upstream_authority_subject_key_id"`
		} `json:"active"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return "", fmt.Errorf("the local authority is no JSON: %w", err)
	}
	ski := m13NormSKI(res.Active.UpstreamSKI)
	if ski == "" {
		return "", fmt.Errorf("the active X.509 authority names no upstream authority: %.300s", raw)
	}
	return ski, nil
}

// m13First returns the first n items.
func m13First(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	return append(slices.Clone(items[:n]), fmt.Sprintf("and %d more", len(items)-n))
}
