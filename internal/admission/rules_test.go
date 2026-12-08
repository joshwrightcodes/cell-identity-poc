package admission

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func mutate(t *testing.T, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rulesJSON, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRulesLoadStrict(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, role := range []string{"cell", "cp", "open"} {
		if _, ok := r.Roles[role]; !ok {
			t.Errorf("role %s is missing", role)
		}
	}
	if r.Harness.User != "kubernetes-admin" || r.Harness.Group != "kubeadm:cluster-admins" {
		t.Errorf("harness = %+v", r.Harness)
	}
	cases := map[string][]byte{
		"unknown top field":   mutate(t, func(m map[string]any) { m["extra"] = 1 }),
		"unknown role field":  mutate(t, func(m map[string]any) { m["roles"].(map[string]any)["cell"].(map[string]any)["extra"] = 1 }),
		"wrong version":       mutate(t, func(m map[string]any) { m["version"] = 2 }),
		"missing role":        mutate(t, func(m map[string]any) { delete(m["roles"].(map[string]any), "open") }),
		"unknown role":        mutate(t, func(m map[string]any) { m["roles"].(map[string]any)["other"] = m["roles"].(map[string]any)["open"] }),
		"empty harness user":  mutate(t, func(m map[string]any) { m["harness"].(map[string]any)["user"] = "" }),
		"empty harness group": mutate(t, func(m map[string]any) { m["harness"].(map[string]any)["group"] = "" }),
		"harness-only namespace without writers entry": mutate(t, func(m map[string]any) {
			delete(m["roles"].(map[string]any)["cp"].(map[string]any)["writers"].(map[string]any)["namespaces"].(map[string]any), "gateway-system")
		}),
		"trailing data": append(append([]byte{}, rulesJSON...), []byte(`{}`)...),
		"not JSON":      []byte(`version: 1`),
	}
	for name, raw := range cases {
		if _, err := parse(raw); err == nil {
			t.Errorf("%s: parse accepted the file", name)
		}
	}
}

func TestRulesSortedNoDuplicates(t *testing.T) {
	cp := func(m map[string]any) map[string]any { return m["roles"].(map[string]any)["cp"].(map[string]any) }
	cases := map[string]struct {
		fn   func(m map[string]any)
		want string
	}{
		"pods out of order": {func(m map[string]any) {
			p := m["controllers"].(map[string]any)["pods"].([]any)
			p[0], p[1] = p[1], p[0]
		}, "controllers.pods"},
		"pods duplicate": {func(m map[string]any) {
			c := m["controllers"].(map[string]any)
			p := c["pods"].([]any)
			c["pods"] = append([]any{p[0]}, p...)
		}, "listed twice"},
		"privileged out of order": {func(m map[string]any) {
			p := cp(m)["privileged"].([]any)
			p[0], p[1] = p[1], p[0]
		}, "roles.cp.privileged"},
		"namespace users duplicate": {func(m map[string]any) {
			w := cp(m)["writers"].(map[string]any)["namespaces"].(map[string]any)
			w["envd-system"] = []any{"a", "a"}
		}, "listed twice"},
		"node ports out of order": {func(m map[string]any) {
			for _, s := range cp(m)["exposure"].(map[string]any)["services"].([]any) {
				if p := s.(map[string]any)["nodePorts"].([]any); len(p) == 2 {
					p[0], p[1] = p[1], p[0]
				}
			}
		}, "nodePorts"},
		"writer objects duplicate": {func(m map[string]any) {
			w := cp(m)["writers"].(map[string]any)
			o := w["objects"].([]any)
			w["objects"] = append(o, o[len(o)-1])
		}, "listed twice"},
	}
	for name, tc := range cases {
		_, err := parse(mutate(t, tc.fn))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want text %q", name, err, tc.want)
		}
	}
	if _, err := Load(); err != nil {
		t.Errorf("the embedded file: %v", err)
	}
}

func TestRulesRefuseRepeatedKey(t *testing.T) {
	cases := map[string]string{
		"top field":  `{"version":1,"version":1}`,
		"nested":     `{"roles":{"cell":{},"cell":{}}}`,
		"namespaces": `{"roles":{"cp":{"writers":{"namespaces":{"a":["x"],"a":[]}}}}}`,
		"in array":   `{"controllers":{"templates":[{"kind":"Job","kind":"Job"}]}}`,
	}
	for name, raw := range cases {
		err := refuseRepeatedKeys([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "repeated") {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, err := parse([]byte(raw)); err == nil {
			t.Errorf("%s: parse accepted the file", name)
		}
	}
	if err := refuseRepeatedKeys(rulesJSON); err != nil {
		t.Errorf("embedded file: %v", err)
	}
}

func TestRulesTemplateControllersUseWrittenKinds(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range r.Controllers.Templates {
		got[c.Kind] = c.User
	}
	if got["ReplicaSet"] != "system:serviceaccount:kube-system:deployment-controller" ||
		got["Job"] != "system:serviceaccount:kube-system:cronjob-controller" || len(got) != 2 {
		t.Errorf("templates = %v", got)
	}
}

// can reports whether user may write the object under the namespace and object rules, the harness aside.
func can(x Role, user, ns, kind, name string) bool {
	for _, o := range x.Writers.Objects {
		if o.Namespace == ns && o.Kind == kind && o.Name == name && slices.Contains(o.Users, user) {
			return true
		}
	}
	return slices.Contains(x.Writers.Namespaces[ns], user)
}

func TestRulesWritersAreNotWiderThanTask1(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	sa := func(ns, n string) string { return "system:serviceaccount:" + ns + ":" + n }
	cases := []struct {
		role, user, ns, name string
		want                 bool
	}{
		{"cell", sa("cell-identity-system", "celld"), "cell-identity-system", "approvers-pin", false},
		{"cell", sa("cell-identity-system", "celld"), "cell-identity-system", "keysets-pin", false},
		{"cell", sa("cell-identity-system", "celld"), "cell-identity-system", "mgmt-op-key", false},
		{"cell", sa("cell-identity-system", "celld"), "cell-identity-system", "spire-trust-bundle", true},
		{"cell", sa("cell-identity-system", "celld"), "cell-ops-system", "op-0123", true},
		{"open", sa("mgmt-system", "mgmtd"), "mgmt-system", "operator-pub", false},
		{"open", sa("mgmt-system", "mgmtd"), "mgmt-system", "mgmt-intent", false},
		{"open", sa("mgmt-system", "mgmtd"), "mgmt-system", "approvers", true},
		{"cp", sa("envd-system", "envd"), "envd-system", "local-revocations", false},
		{"cp", sa("envd-system", "envd"), "envd-system", "recovery-pin", false},
		{"cp", sa("envd-system", "envd"), "envd-system", "bundle-state", true},
		{"cp", sa("envd-system", "envd"), "cell-controller-system", "step-status", false},
	}
	for _, tc := range cases {
		kind := "ConfigMap"
		if got := can(r.Roles[tc.role], tc.user, tc.ns, kind, tc.name); got != tc.want {
			t.Errorf("%s: %s on %s/%s = %v, want %v", tc.role, tc.user, tc.ns, tc.name, got, tc.want)
		}
	}
}

func TestHarnessMatchNeedsUserAndGroup(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := "request.userInfo.username == 'kubernetes-admin' && 'kubeadm:cluster-admins' in request.userInfo.groups"
	if got := HarnessExpr(r); got != want {
		t.Fatalf("HarnessExpr = %q, want %q", got, want)
	}
}

func TestRenderEmptyForUnknownRole(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	docs, err := Render(r, Inputs{Role: "nope", Cluster: "dev-cell-1"})
	if err != nil || len(docs) != 0 {
		t.Fatalf("Render = %v, %v; want no objects and no error", docs, err)
	}
}
