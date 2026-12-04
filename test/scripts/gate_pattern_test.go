package scripts

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestGateDefaultPattern: the default pattern of gate.sh selects the tests of its milestone and no test of a milestone whose number starts with
// the same digits, so gate:m1 does not run TestM10* and TestM15*. The names of the budget and the timeout variable come from the bare milestone.
func TestGateDefaultPattern(t *testing.T) {
	t.Parallel()
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	defaults := func(milestone string) (pattern, budget, timeout string) {
		out, err := exec.Command("bash", "-c", `source "$1"; gate_defaults "$2"`, "_", lib, milestone).Output()
		if err != nil {
			t.Fatalf("gate_defaults %s: %v", milestone, err)
		}
		f := strings.Fields(string(out))
		if len(f) != 3 {
			t.Fatalf("gate_defaults %s printed %q, want three words", milestone, out)
		}
		return f[0], f[1], f[2]
	}
	pattern, budget, timeout := defaults("m1")
	if budget != "GATE_M1_BUDGET_MINUTES" || timeout != "GATE_M1_TEST_TIMEOUT_MINUTES" {
		t.Errorf("variables %s and %s", budget, timeout)
	}
	re := regexp.MustCompile(pattern)
	for name, want := range map[string]bool{
		"TestM1MirrorOnEveryCluster":    true,
		"TestM10ApproversLagAlert":      false,
		"TestM15AlertRulesFireAndClear": false,
		"TestM19Anything":               false,
	} {
		if re.MatchString(name) != want {
			t.Errorf("pattern %q on %s: match %v, want %v", pattern, name, !want, want)
		}
	}
	// Another milestone keeps the substring match.
	re2 := regexp.MustCompile(func() string { p, _, _ := defaults("m2"); return p }())
	if !re2.MatchString("TestM2Renewal") || re2.MatchString("TestM3Bind") {
		t.Error("the pattern of m2 selects the wrong tests")
	}
	if _, b, to := defaults("m6-provision"); b != "GATE_M6_PROVISION_BUDGET_MINUTES" || to != "GATE_M6_PROVISION_TEST_TIMEOUT_MINUTES" {
		t.Errorf("variables of m6-provision: %s %s", b, to)
	}
}
