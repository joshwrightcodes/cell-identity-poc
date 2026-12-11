package scripts

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestMiseScriptTargetsAreExecutable: each task in mise.toml that runs scripts/<name>.sh directly names a file with mode 100755 in the git
// index, which is the mode that a checkout gets. The tests run scripts through bash and cannot see a missing mode.
func TestMiseScriptTargetsAreExecutable(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../mise.toml")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^run = (?:\[)?"(scripts/[A-Za-z0-9_./-]+\.sh)[" ]`)
	targets := re.FindAllStringSubmatch(string(b), -1)
	if len(targets) < 10 {
		t.Fatalf("found %d script targets in mise.toml, want many", len(targets))
	}
	for _, m := range targets {
		out, err := exec.Command("git", "-C", "../..", "ls-files", "-s", "--", m[1]).Output()
		if err != nil {
			t.Skipf("git is not usable here: %v", err)
		}
		f := strings.Fields(string(out))
		if len(f) == 0 {
			t.Errorf("%s is not in the git index", m[1])
			continue
		}
		if f[0] != "100755" {
			t.Errorf("%s has mode %s in the git index, want 100755", m[1], f[0])
		}
	}
}
