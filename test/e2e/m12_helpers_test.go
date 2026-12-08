//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
)

// m12Prefix starts the name of every namespace that an M12 test makes.
const m12Prefix = "m12-probe-"

// ensureDefaultDeny applies the NetworkPolicy default-deny to a namespace, in the shape that the
// admission policy namespace-default-deny requires. With openEgress it also applies e2e-open,
// which allows all ingress and egress, so the pods of the namespace behave as before the policy.
// Without it, a test adds the exact rules that it needs, for example with allowEgress.
func ensureDefaultDeny(t *testing.T, cluster, ns string, openEgress bool) {
	t.Helper()
	apply := func(obj map[string]any) {
		b, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(t, cluster, string(b), "apply", "-f", "-"); err != nil {
			t.Fatalf("apply the NetworkPolicy to namespace %s of %s: %v", ns, cluster, err)
		}
	}
	apply(admission.DefaultDenyNetworkPolicy(ns))
	if openEgress {
		apply(openPolicy(ns))
	}
}

// allowEgress applies NetworkPolicy name to a namespace, with the egress rules, for every pod.
// It adds to default-deny and never changes it.
func allowEgress(t *testing.T, cluster, ns, name string, rules ...map[string]any) {
	t.Helper()
	b, err := json.Marshal(egressPolicy(ns, name, rules))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kubectl(t, cluster, string(b), "apply", "-f", "-"); err != nil {
		t.Fatalf("apply NetworkPolicy %s to namespace %s of %s: %v", name, ns, cluster, err)
	}
}

// m12Namespace makes namespace m12-probe-<random> in a cluster, with the label cell.poc.internal/e2e=true,
// Pod Security restricted and the NetworkPolicy default-deny alone. A test adds the egress that it needs.
func m12Namespace(t *testing.T, cluster string) string {
	t.Helper()
	ns := m12Prefix + randomHex(t, 4)
	t.Logf("made the namespace %s in %s with default deny", ns, cluster)
	createNamespaceWith(t, cluster, ns, "restricted", false)
	return ns
}

// dryRun sends obj to the API server of a cluster as user and groups, with --dry-run=server, and returns the refusal or nil.
func dryRun(t *testing.T, cluster, user string, obj map[string]any, groups ...string) error {
	t.Helper()
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	args := append(asUser(user, groups...), "create", "--dry-run=server", "-f", "-")
	_, err = kubectl(t, cluster, string(b), args...)
	return err
}

// tempRole gives a service account the rules, through a Role and a RoleBinding named m12-temp-<account> in ns.
// It records both in build/gate/m12-roles before it creates them and removes them when the test ends.
func tempRole(t *testing.T, cluster, ns, account string, rules []map[string]any) {
	t.Helper()
	name := "m12-temp-" + account
	role, binding := tempRoleObjects(ns, account, name, rules)
	for _, item := range []struct {
		kind string
		obj  map[string]any
	}{{"role", role}, {"rolebinding", binding}} {
		kind, obj := item.kind, item.obj
		line := m12RolesLine(cluster, ns, kind, name)
		added := m10Mark(t, "m12-roles", line)
		t.Cleanup(func() {
			if _, err := kubectl(t, cluster, "", "-n", ns, "delete", kind, name, "--ignore-not-found"); err != nil {
				t.Logf("cleanup of %s %s/%s in %s failed: %v", kind, ns, name, cluster, err)
				return
			}
			if added {
				m10Unmark(t, "m12-roles", line)
			}
		})
		b, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(t, cluster, string(b), "apply", "-f", "-"); err != nil {
			t.Fatal(fmt.Errorf("create %s %s/%s in %s: %w", kind, ns, name, cluster, err))
		}
	}
}
