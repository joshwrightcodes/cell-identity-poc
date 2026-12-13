package hostsvc

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type tokenDocker struct {
	fakeDocker
	failTokens bool
}

func (d *tokenDocker) run(ctx context.Context, args ...string) ([]byte, error) {
	if strings.Contains(strings.Join(args, " "), "type="+bootstrapTokenType) && d.failTokens {
		d.calls = append(d.calls, strings.Join(args, " "))
		return []byte("The connection to the server was refused"), errors.New("exit 1")
	}
	return d.fakeDocker.run(ctx, args...)
}

func tokenCalls(d *tokenDocker) []string {
	var out []string
	for _, c := range d.calls {
		if strings.Contains(c, "type="+bootstrapTokenType) {
			out = append(out, c)
		}
	}
	return out
}

func TestUpDeletesBootstrapTokensOfNewAndExistingCluster(t *testing.T) {
	d := &tokenDocker{}
	s := newTestService(&fakeRuntime{clusters: map[string]bool{}}, matchingObs())
	s.Docker = d.run
	if _, err := s.Up(context.Background(), "rogue"); err != nil {
		t.Fatal(err)
	}
	if n := len(tokenCalls(d)); n != 1 {
		t.Fatalf("a new cluster ran the token delete %d times, want 1: %q", n, d.calls)
	}
	if _, err := s.Up(context.Background(), "rogue"); err != nil {
		t.Fatal(err)
	}
	calls := tokenCalls(d)
	if len(calls) != 2 {
		t.Fatalf("an existing cluster ran no token delete: %q", d.calls)
	}
	for _, c := range calls {
		if !strings.Contains(c, "exec rogue-control-plane ") {
			t.Errorf("the delete does not run in the node: %s", c)
		}
	}
}

func TestBootstrapTokenScriptReadsNamesOnly(t *testing.T) {
	for _, bad := range []string{"-o json", "-o yaml", "jsonpath", "go-template", "describe", "cat ", "echo "} {
		if strings.Contains(dropBootstrapTokensScript, bad) {
			t.Errorf("the script holds %q, which may print a token", bad)
		}
	}
	for _, want := range []string{"get secrets", "--field-selector type=bootstrap.kubernetes.io/token", "-o name", "xargs -r", "delete --ignore-not-found", "-n kube-system"} {
		if !strings.Contains(dropBootstrapTokensScript, want) {
			t.Errorf("the script lacks %q: %s", want, dropBootstrapTokensScript)
		}
	}
}

func TestUpFailsWhenTheBootstrapTokensStay(t *testing.T) {
	d := &tokenDocker{failTokens: true}
	s := newTestService(&fakeRuntime{clusters: map[string]bool{}}, matchingObs())
	s.Docker = d.run
	if _, err := s.Up(context.Background(), "rogue"); err == nil || !strings.Contains(err.Error(), "bootstrap tokens") {
		t.Fatalf("Up with a failed delete: %v", err)
	}
}
