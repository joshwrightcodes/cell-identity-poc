package scripts

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckAppsSyncedNamesExtraApplications: check_apps_synced passes for the Applications of the components and root, and fails for one more
// Application, with the count and the extra name in its output.
func TestCheckAppsSyncedNamesExtraApplications(t *testing.T) {
	t.Parallel()
	verify, err := filepath.Abs("../../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	call := `names=("${COMPONENTS[@]%%:*}" root $EXTRA)
apps_json() { printf '%s\n' "${names[@]}" | jq -Rn '{items: [inputs | {metadata: {name: .}, status: {sync: {status: "Synced"}, health: {status: "Healthy"}}}]}'; }
k() { echo "k $*"; }
eval "$(sed -n '/^check_apps_synced()/,/^}/p' "$VERIFY")"
check_apps_synced`
	for _, tc := range []struct {
		name, extra string
		fail        bool
		want        string
	}{
		{"the components and root", "", false, ""},
		{"one more Application", "apps-sample", true, "Not a component: apps-sample"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, errOut, err := libFunc(t, "dev-cell-1", call, "VERIFY="+verify, "EXTRA="+tc.extra)
			if (err != nil) != tc.fail || !strings.Contains(out+errOut, tc.want) {
				t.Errorf("err %v, output %q %q; want failure %v and %q", err, out, errOut, tc.fail, tc.want)
			}
			if tc.fail && !strings.Contains(out, "Applications, want") {
				t.Errorf("output %q lacks the count", out)
			}
		})
	}
}

// TestVerifyProbeDialRowFailsOnABadServerCount: when SPIRE_SERVER_REPLICAS is no count from 1 to 9, the probe-dial rows of verify.sh become one failed row with the
// error, and no dial runs.
func TestVerifyProbeDialRowFailsOnABadServerCount(t *testing.T) {
	t.Parallel()
	verify, err := filepath.Abs("../../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	call := `eval "$(sed -n '/^check()/,/^}/p' "$VERIFY")"
failures=0
k() { echo "k $*"; }
expect_dial_blocked() { echo "dial $*"; }
SPIRE_SERVER_REPLICAS="$COUNT"
eval "$(sed -n '/^  if ! server_pods="$(spire_server_pods 2>&1)"; then$/,/^  done$/p' "$VERIFY")"
echo "failures=$failures"`
	t.Run("a bad count", func(t *testing.T) {
		t.Parallel()
		out, errOut, err := libFunc(t, "dev-cp", call, "VERIFY="+verify, "COUNT=0")
		if err != nil || !strings.Contains(out, "FAIL  A probe pod in default of dev-cp cannot open TCP to the ports of each SPIRE server pod") ||
			!strings.Contains(out, "SPIRE_SERVER_REPLICAS '0' of dev-cp is not a server count") || !strings.Contains(out, "failures=1") || strings.Contains(out, "PASS  ") {
			t.Errorf("err %v, output %q %q; want one failed row with the error and no passed row", err, out, errOut)
		}
	})
	t.Run("two servers", func(t *testing.T) {
		t.Parallel()
		out, errOut, err := libFunc(t, "dev-cp", call, "VERIFY="+verify, "COUNT=2")
		if err != nil || strings.Contains(out, "FAIL") || !strings.Contains(out, "failures=0") || strings.Count(out, "PASS  ") != 6 {
			t.Errorf("err %v, output %q %q; want six passed rows of two servers and no failure", err, out, errOut)
		}
	})
}
