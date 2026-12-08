package e2e

import (
	"errors"
	"strings"
	"testing"
)

// refusedBy returns the policy whose refusal err carries, or "". A refusal of the guard names the
// policy and holds the message of one of its validations. A refusal of one of the other policies
// names it and holds its text "<policy>: ". The API server returns one refusal when several
// policies refuse, so the other policies are the ones that may answer in place of the guard.
func refusedBy(err error, guard, message string, other ...string) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if strings.Contains(text, "ValidatingAdmissionPolicy '"+guard+"'") && strings.Contains(text, message) {
		return guard
	}
	for _, p := range other {
		if strings.Contains(text, "ValidatingAdmissionPolicy '"+p+"'") && strings.Contains(text, p+": ") {
			return p
		}
	}
	return ""
}

func TestRefusedBy(t *testing.T) {
	const (
		guardText = "ValidatingAdmissionPolicy 'argocd-agent-read-only' with binding 'argocd-agent-read-only' denied request: argocd-agent-read-only: creates only a bound token of its own pod"
		tokenText = "ValidatingAdmissionPolicy 'identity-tokens' with binding 'identity-tokens' denied request: identity-tokens: a token for this account comes only from its own pod, the kubelet or the harness"
		connText  = "ValidatingAdmissionPolicy 'identity-connect' with binding 'identity-connect' denied request: identity-connect: only the harness opens a connection to a node, a static pod, a pod of an identity or privileged account, ..."
		otherText = "ValidatingAdmissionPolicy 'harness-writers' with binding 'harness-writers' denied request: harness-writers: only the harness writes this ConfigMap or Secret"
		create    = "creates only a bound token of its own pod"
		connect   = "cannot delete an object or connect to a Pod"
	)
	const guard = "argocd-agent-read-only"
	for _, c := range []struct {
		name    string
		err     error
		message string
		other   []string
		want    string
	}{
		{"nil", nil, create, []string{"identity-tokens"}, ""},
		{"guard", errors.New(guardText), create, nil, guard},
		{"guard with others named", errors.New(guardText), create, []string{"identity-tokens"}, guard},
		{"token refusal named", errors.New(tokenText), create, []string{"identity-tokens"}, "identity-tokens"},
		{"token refusal not named", errors.New(tokenText), create, nil, ""},
		{"connect refusal named", errors.New(connText), connect, []string{"identity-connect"}, "identity-connect"},
		{"connect refusal not named", errors.New(connText), connect, []string{"identity-tokens"}, ""},
		{"unrelated policy", errors.New(otherText), create, []string{"identity-tokens", "identity-connect"}, ""},
		{"guard with another message", errors.New(guardText), "cannot update an object", []string{"identity-tokens"}, ""},
		{"error without a refusal", errors.New("the server could not find the requested resource"), create, []string{"identity-tokens"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := refusedBy(c.err, guard, c.message, c.other...); got != c.want {
				t.Errorf("refusedBy = %q, want %q", got, c.want)
			}
		})
	}
}
