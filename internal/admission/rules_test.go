package admission

import (
	"encoding/json"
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
		"unknown top field":  mutate(t, func(m map[string]any) { m["extra"] = 1 }),
		"unknown role field": mutate(t, func(m map[string]any) { m["roles"].(map[string]any)["cell"].(map[string]any)["extra"] = 1 }),
		"wrong version":      mutate(t, func(m map[string]any) { m["version"] = 2 }),
		"missing role":       mutate(t, func(m map[string]any) { delete(m["roles"].(map[string]any), "open") }),
		"unknown role":       mutate(t, func(m map[string]any) { m["roles"].(map[string]any)["other"] = m["roles"].(map[string]any)["open"] }),
		"trailing data":      append(append([]byte{}, rulesJSON...), []byte(`{}`)...),
		"not JSON":           []byte(`version: 1`),
	}
	for name, raw := range cases {
		if _, err := parse(raw); err == nil {
			t.Errorf("%s: parse accepted the file", name)
		}
	}
}

func TestRulesSortedNoDuplicates(t *testing.T) {
	cell := func(m map[string]any) map[string]any { return m["roles"].(map[string]any)["cp"].(map[string]any) }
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
			p := cell(m)["privileged"].([]any)
			p[0], p[1] = p[1], p[0]
		}, "roles.cp.privileged"},
		"namespace users duplicate": {func(m map[string]any) {
			w := cell(m)["writers"].(map[string]any)["namespaces"].(map[string]any)
			u := w["cell-controller-system"].([]any)
			w["cell-controller-system"] = append([]any{u[0]}, u...)
		}, "listed twice"},
		"node ports out of order": {func(m map[string]any) {
			for _, s := range cell(m)["exposure"].(map[string]any)["services"].([]any) {
				if p := s.(map[string]any)["nodePorts"].([]any); len(p) == 2 {
					p[0], p[1] = p[1], p[0]
				}
			}
		}, "nodePorts"},
		"writer objects duplicate": {func(m map[string]any) {
			w := cell(m)["writers"].(map[string]any)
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
