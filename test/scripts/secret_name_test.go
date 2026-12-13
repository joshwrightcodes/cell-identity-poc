package scripts

import (
	"strings"
	"testing"
)

// TestSecretNameParts: secret_name prints <item>/<section>/<field>, and dies when a part is empty, holds a slash or holds white space.
func TestSecretNameParts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		want string // the output of a success, or the error of a failure
		ok   bool
	}{
		{"valid", []string{"dev-cp", "spire-server", "intermediate-key"}, "dev-cp/spire-server/intermediate-key", true},
		{"empty_part", []string{"dev-cp", "", "intermediate-key"}, "is empty, or holds a slash or white space", false},
		{"slash_in_part", []string{"dev-cp", "spire/server", "intermediate-key"}, "is empty, or holds a slash or white space", false},
		{"space_in_part", []string{"dev-cp", "spire-server", "intermediate key"}, "is empty, or holds a slash or white space", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newM9Rig(t)
			out, errOut, code := r.lib("dev-cp", nil, `secret_name "$@"`, tc.args...)
			if tc.ok {
				if code != 0 || strings.TrimSpace(out) != tc.want {
					t.Fatalf("exit %d, stdout %q, stderr %q; want %q", code, out, errOut, tc.want)
				}
				return
			}
			if code == 0 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want a failure with %q", code, out, errOut, tc.want)
			}
		})
	}
}
