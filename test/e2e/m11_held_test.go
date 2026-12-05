//go:build e2e

package e2e

import (
	"regexp"
	"testing"
)

var m11HeldSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// m11RecordHold writes the line "<cell> <key-sha256>" to build/gate/m11-held. A test calls it before it creates a hold of cluster keys, with the
// SHA-256 of the key set that the hold will carry (jwksSHA256 of mgmt -- keys held). gate:m11:repair approves a hold only when a line names the cell and
// the digest, and it removes the line.
func m11RecordHold(t *testing.T, cell, sha string) {
	t.Helper()
	if !m11HeldSHA.MatchString(sha) {
		t.Fatalf("the key set digest %q is no SHA-256 in hex", sha)
	}
	m10Mark(t, "m11-held", cell+" "+sha)
}

// m11ForgetHold removes the line of a hold that the test released itself.
func m11ForgetHold(t *testing.T, cell, sha string) {
	t.Helper()
	m10Unmark(t, "m11-held", cell+" "+sha)
}
