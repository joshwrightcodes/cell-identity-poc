package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// TestCheckHarnessObjectsAcceptsApprovalObjects: mgmtd writes ConfigMap mgmt-system/approvers and celld writes ConfigMap cell-ops-system/approval-state.
// check_harness_objects takes each as a runtime object, with the shape that the writer gives it live, and it flags the object when another manager wrote it. The
// directory of mgmtd also needs the marker poc.internal/made-by=mgmtd.
func TestCheckHarnessObjectsAcceptsApprovalObjects(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "yq", "jq", "bash")
	own := func(name, comp string) string {
		return `{"metadata":{"name":"` + name + `","labels":{"cell.poc.internal/harness":"` + comp + `"},"managedFields":[{"manager":"kubectl","operation":"Apply"}]}}`
	}
	// approvers is the live shape that mgmtd writes: the harness label mgmt-api, the marker made-by=mgmtd and the field manager mgmtd.
	approvers := func(marker bool, manager string) string {
		labels := `"cell.poc.internal/harness":"mgmt-api"`
		if marker {
			labels += `,"poc.internal/made-by":"mgmtd"`
		}
		return `{"metadata":{"name":"approvers","labels":{` + labels + `},"managedFields":[{"manager":"` + manager + `","operation":"Update"}]}}`
	}
	// approvalEntry is one managed field entry: the manager, the operation, the fieldsV1 content, if any, and extra JSON members.
	approvalEntry := func(manager, operation, fields, extra string) string {
		f := ""
		if fields != "" {
			f = `,"fieldsV1":` + fields
		}
		return `{"manager":"` + manager + `","operation":"` + operation + `"` + f + extra + `}`
	}
	// approvalEntries is an approval-state with the given managed field entries.
	approvalEntries := func(entries ...string) string {
		return `{"metadata":{"name":"approval-state","labels":{"poc.internal/made-by":"celld"},"managedFields":[` + strings.Join(entries, ",") + `]}}`
	}
	approvalFields := func(manager, operation, fields string) string {
		return approvalEntries(approvalEntry(manager, operation, fields, ""))
	}
	celldEntry := approvalEntry("celld", "Update", "", "")
	floorFields := `{"f:data":{"f:floor.json":{}}}`
	directoryFields := `{"f:data":{"f:directory.json":{}}}`
	// approvalState is the live shape that celld writes: no harness label, the marker made-by=celld and the field manager celld.
	approvalState := func(manager string) string { return approvalFields(manager, "Update", "") }
	for _, tc := range []struct {
		name, cluster, comp, ns, object, want string
		bundled                               []string
		noNamespace                           bool
	}{
		{"approvers", "management", "mgmt-api", "mgmt-system", approvers(true, "mgmtd"), "", []string{"mgmt-intent", "operator-key"}, false},
		{"approvers of another manager", "management", "mgmt-api", "mgmt-system", approvers(true, "kubectl-edit"), "approvers", []string{"mgmt-intent", "operator-key"}, false},
		{"approvers without the marker", "management", "mgmt-api", "mgmt-system", approvers(false, "mgmtd"), "approvers", []string{"mgmt-intent", "operator-key"}, false},
		{"approval-state", "dev-cell-1", "cell-identity", "cell-ops-system", approvalState("celld"), "", []string{"celld-config"}, false},
		{"approval-state without the marker", "dev-cell-1", "cell-identity", "cell-ops-system",
			`{"metadata":{"name":"approval-state","managedFields":[{"manager":"celld","operation":"Update"}]}}`, "approval-state", []string{"celld-config"}, false},
		{"approval-state with another marker", "dev-cell-1", "cell-identity", "cell-ops-system",
			`{"metadata":{"name":"approval-state","labels":{"poc.internal/made-by":"mgmtd"},"managedFields":[{"manager":"celld","operation":"Update"}]}}`, "approval-state", []string{"celld-config"}, false},
		// The harness lowers a floor under its own manager. The entry must own floor.json and nothing else, and it must be an Update.
		{"approval-state floor by the harness", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Update", `{"f:data":{"f:floor.json":{}}}`), "", []string{"celld-config"}, false},
		{"approval-state directory by the harness", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Update", `{"f:data":{"f:directory.json":{}}}`), "approval-state", []string{"celld-config"}, false},
		{"approval-state floor and directory by the harness", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Update", `{"f:data":{"f:floor.json":{},"f:directory.json":{}}}`), "approval-state", []string{"celld-config"}, false},
		{"approval-state by the harness as an apply", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Apply", `{"f:data":{"f:floor.json":{}}}`), "approval-state", []string{"celld-config"}, false},
		// A write by kubectl under the name celld has the same entry as a write by celld, and the check cannot tell them apart. The name is all that the entry holds.
		{"approval-state written by kubectl as celld", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("celld", "Update", `{"f:data":{"f:floor.json":{}}}`), "", []string{"celld-config"}, false},
		{"approval-state floor by the harness next to celld", "dev-cell-1", "cell-identity", "cell-ops-system", approvalEntries(celldEntry, approvalEntry("harness-floor", "Update", floorFields, "")), "", []string{"celld-config"}, false},
		{"approval-state directory by the harness next to celld", "dev-cell-1", "cell-identity", "cell-ops-system", approvalEntries(celldEntry, approvalEntry("harness-floor", "Update", directoryFields, "")), "approval-state", []string{"celld-config"}, false},
		{"approval-state by kubectl-edit next to celld", "dev-cell-1", "cell-identity", "cell-ops-system", approvalEntries(celldEntry, approvalEntry("kubectl-edit", "Update", "", "")), "approval-state", []string{"celld-config"}, false},
		{"approval-state floor by the harness on a subresource", "dev-cell-1", "cell-identity", "cell-ops-system", approvalEntries(approvalEntry("harness-floor", "Update", floorFields, `,"subresource":"status"`)), "approval-state", []string{"celld-config"}, false},
		{"approval-state directory by the harness, namespace not in the bundle", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Update", directoryFields), "approval-state", []string{"celld-config"}, true},
		{"approval-state floor by the harness, namespace not in the bundle", "dev-cell-1", "cell-identity", "cell-ops-system", approvalFields("harness-floor", "Update", floorFields), "", []string{"celld-config"}, true},
		{"approval-state of another manager", "dev-cell-1", "cell-identity", "cell-ops-system", approvalState("kubectl-edit"), "approval-state", []string{"celld-config"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(operatorObjectsKubectl), 0o755); err != nil {
				t.Fatal(err)
			}
			items := []string{tc.object}
			bundle := "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: " + tc.ns + "\n"
			if tc.noNamespace {
				bundle = ""
			}
			for _, b := range tc.bundled {
				items = append(items, own(b, tc.comp))
				if bundle != "" {
					bundle += "---\n"
				}
				bundle += "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + b + "\n  namespace: " + tc.ns + "\n"
			}
			if err := os.WriteFile(filepath.Join(dir, tc.ns+".json"), []byte(`{"items":[`+strings.Join(items, ",")+`]}`), 0o644); err != nil {
				t.Fatal(err)
			}
			bdir := filepath.Join(dir, "build", tc.cluster, "bundles", tc.comp)
			if err := os.MkdirAll(bdir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bdir, "manifests.yaml"), []byte(bundle), 0o644); err != nil {
				t.Fatal(err)
			}
			lib, err := filepath.Abs("../../scripts/lib.sh")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", `source "$1"; check_harness_objects "$2" "$3"`, "_", lib, tc.comp, tc.ns)
			cmd.Env = []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
				"CELL=" + tc.cluster, "POC_BUILD_ROOT=" + filepath.Join(dir, "build"), "STUB_DIR=" + dir, "STUB_NS=" + tc.ns, "STUB_COMP=" + tc.comp}
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			err = cmd.Run()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("check failed: %v\n%s", err, out.String())
				}
				return
			}
			if err == nil || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("err %v, output %q; want a failure that names %s", err, out.String(), tc.want)
			}
		})
	}
}
