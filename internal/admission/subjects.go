package admission

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Subject is an identity account: a ServiceAccount that the platform trusts as a workload identity.
type Subject struct{ Namespace, Account string }

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// ParseSubjects reads the two lists of the cell env files. cellSubjects is SPIRE_CELL_SUBJECTS with
// entries <namespace>/<account>=<name>. localWorkloads is SPIRE_LOCAL_WORKLOADS with entries
// <name>=<namespace>/<account>, where the name may hold a slash. Either list may be empty. The
// result is sorted and holds each account once.
func ParseSubjects(cellSubjects, localWorkloads string) ([]Subject, error) {
	seen := map[Subject]bool{}
	for _, e := range strings.Fields(cellSubjects) {
		left, right, ok := strings.Cut(e, "=")
		if !ok || right == "" {
			return nil, fmt.Errorf("cell subject %q is not <namespace>/<account>=<name>", e)
		}
		s, err := parseAccount(left)
		if err != nil {
			return nil, fmt.Errorf("cell subject %q: %w", e, err)
		}
		seen[s] = true
	}
	for _, e := range strings.Fields(localWorkloads) {
		left, right, ok := strings.Cut(e, "=")
		if !ok || left == "" {
			return nil, fmt.Errorf("local workload %q is not <name>=<namespace>/<account>", e)
		}
		s, err := parseAccount(right)
		if err != nil {
			return nil, fmt.Errorf("local workload %q: %w", e, err)
		}
		seen[s] = true
	}
	out := make([]Subject, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Account < out[j].Account
	})
	return out, nil
}

func parseAccount(s string) (Subject, error) {
	ns, acc, ok := strings.Cut(s, "/")
	if !ok || !dnsLabel.MatchString(ns) || !dnsLabel.MatchString(acc) {
		return Subject{}, fmt.Errorf("%q is not <namespace>/<account> with DNS labels", s)
	}
	return Subject{Namespace: ns, Account: acc}, nil
}

// User returns the API user name of the account.
func (s Subject) User() string {
	return "system:serviceaccount:" + s.Namespace + ":" + s.Account
}
