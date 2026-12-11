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
