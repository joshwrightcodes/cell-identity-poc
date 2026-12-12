package e2e

// The pure part of the reads of the SPIRE server pods of dev-cp. This file has no build tag and imports the standard library only.

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// spireServerNames returns the pod names of the StatefulSet spire-server for its spec.replicas, spire-server-0 first.
func spireServerNames(replicas string) ([]string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(replicas))
	if err != nil || n < 1 {
		return nil, fmt.Errorf("the StatefulSet spire-server has the replicas %q, want a count of at least 1", replicas)
	}
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("spire-server-%d", i)
	}
	return names, nil
}

// joinSpireLogs joins the logs of the SPIRE server pods in the order of the pod names. Each log ends with a newline, so the last line of one
// pod never runs into the first line of the next.
func joinSpireLogs(logs map[string]string) string {
	var b strings.Builder
	for _, pod := range slices.Sorted(maps.Keys(logs)) {
		l := logs[pod]
		if l == "" {
			continue
		}
		b.WriteString(l)
		if !strings.HasSuffix(l, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// spireServersWithout returns the pods whose log has no line that has accepts, in the order of pods. A pod with no log counts as without.
func spireServersWithout(pods []string, logs map[string]string, has func(string) bool) []string {
	var out []string
	for _, pod := range pods {
		if l, ok := logs[pod]; !ok || !has(l) {
			out = append(out, pod)
		}
	}
	return out
}

// spireSpan returns the earliest and the latest of the times of the pods, and the pods that have no time, in the order of pods. Both times
// are zero while a pod has no time.
func spireSpan(pods []string, at map[string]time.Time) (earliest, latest time.Time, missing []string) {
	for _, pod := range pods {
		t, ok := at[pod]
		if !ok || t.IsZero() {
			missing = append(missing, pod)
			continue
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
		if t.After(latest) {
			latest = t
		}
	}
	if len(missing) > 0 {
		return time.Time{}, time.Time{}, missing
	}
	return earliest, latest, nil
}
