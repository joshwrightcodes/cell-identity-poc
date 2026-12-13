package scripts

import (
	"strings"
	"testing"
)

func hasProblem(m map[string]any, want string) bool {
	for _, p := range strs(m["problems"]) {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

func TestStatusAdmissionField(t *testing.T) {
	t.Parallel()
	byName, _, _, code := runStatus(t)
	if code != 0 {
		t.Fatalf("exit %d on a healthy run", code)
	}
	adm := byName["dev-cell-1"]["admission"].(map[string]any)
	if got := strings.Join(strs(adm["bound"]), " "); got != "alpha beta" {
		t.Errorf("bound %q, want alpha beta", got)
	}
	if len(adm["missing"].([]any)) != 0 || len(adm["warnOnly"].([]any)) != 0 {
		t.Errorf("admission %v, want nothing missing and nothing that warns", adm)
	}

	for _, c := range []struct {
		name, bindings, fail, want string
	}{
		{"a binding is missing", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}}]}`, "", "lacks the admission bindings beta"},
		{"a binding only warns", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Warn"]}},{"metadata":{"name":"beta"},"spec":{"validationActions":["Deny"]}}]}`, "", "alpha of dev-cell-1 only warn"},
		{"the bindings cannot be read", ``, "dev-cell-1", "admission bindings of dev-cell-1 cannot be read"},
	} {
		env := []string{"STUB_BINDINGS_dev_cell_1=" + c.bindings}
		if c.fail != "" {
			env = []string{"STUB_BINDINGS_FAIL=" + c.fail}
		}
		byName, _, _, code := runStatus(t, env...)
		if code != 1 || byName["dev-cell-1"]["ok"] != false || !hasProblem(byName["dev-cell-1"], c.want) {
			t.Errorf("%s: exit %d, problems %v, want exit 1 and a problem with %q", c.name, code, byName["dev-cell-1"]["problems"], c.want)
		}
		if byName["dev-cell-2"]["ok"] != true {
			t.Errorf("%s: dev-cell-2 is not ok: %v", c.name, byName["dev-cell-2"]["problems"])
		}
	}
}

func TestStatusEncryptionField(t *testing.T) {
	t.Parallel()
	byName, _, _, code := runStatus(t)
	enc := byName["dev-cp"]["encryption"].(map[string]any)
	if code != 0 || enc["state"] != "encrypted" || enc["keyId"] != "K1" {
		t.Fatalf("exit %d, encryption %v, want encrypted under K1", code, enc)
	}
	for _, c := range []struct{ name, status, state string }{
		{"not started", `{"key_id":"","plain":0,"by_key_id":{},"plugin":false}`, "not_started"},
		{"plain secrets", `{"key_id":"K1","plain":3,"by_key_id":{"K1":4},"plugin":true}`, "plain>0"},
		{"a secret under an old key", `{"key_id":"K2","plain":0,"by_key_id":{"K1":1,"K2":4},"plugin":true}`, "incomplete"},
		{"an old key with no secret", `{"key_id":"K2","plain":0,"by_key_id":{"K1":0,"K2":4},"plugin":true}`, "encrypted"},
		{"no JSON", `garbage`, "unknown"},
	} {
		byName, _, _, code := runStatus(t, "STUB_ENCRYPTION_dev_cp="+c.status)
		got := byName["dev-cp"]["encryption"].(map[string]any)["state"]
		if got != c.state {
			t.Errorf("%s: state %v, want %s", c.name, got, c.state)
		}
		if c.state == "encrypted" {
			if code != 0 {
				t.Errorf("%s: exit %d, want 0", c.name, code)
			}
			continue
		}
		if code != 1 || !hasProblem(byName["dev-cp"], "dev-cp") {
			t.Errorf("%s: exit %d, problems %v, want a problem of dev-cp", c.name, code, byName["dev-cp"]["problems"])
		}
	}
}

func TestStatusKmsdField(t *testing.T) {
	t.Parallel()
	byName, _, _, code := runStatus(t)
	kmsd := byName["management"]["kmsd"].(map[string]any)
	cluster := kmsd["clusters"].(map[string]any)["dev-cell-1"].(map[string]any)
	if code != 0 || kmsd["up"] != true || cluster["state"] != "active" || cluster["bound"] != true || cluster["caMatch"] != true {
		t.Fatalf("exit %d, kmsd %v, want up, with dev-cell-1 active, bound and a matching CA", code, kmsd)
	}

	other := strings.Repeat("e", 64)
	byName, _, _, code = runStatus(t, "STUB_KMS_STATUS="+kmsStatus(other, nil))
	kmsd = byName["management"]["kmsd"].(map[string]any)
	if code != 1 || kmsd["clusters"].(map[string]any)["dev-cp"].(map[string]any)["caMatch"] != false || !hasProblem(byName["management"], "kmsd trusts another CA for dev-cp") {
		t.Errorf("a CA that differs: exit %d, kmsd %v, problems %v, want caMatch false and a problem that names the cluster", code, kmsd, byName["management"]["problems"])
	}

	byName, _, _, code = runStatus(t, "STUB_KMS_FAIL=1")
	if code != 1 || byName["management"]["kmsd"].(map[string]any)["up"] != false || !hasProblem(byName["management"], "kmsd does not run") {
		t.Errorf("kmsd down: exit %d, kmsd %v, problems %v", code, byName["management"]["kmsd"], byName["management"]["problems"])
	}

	noKek := kmsStatus(strings.Repeat("e", 64), func(c map[string]any) {
		c["dev-cell-2"] = map[string]any{"state": "no_kek", "held": 0, "retired": 0, "bound": false}
	})
	byName, _, _, code = runStatus(t, "STUB_KMS_STATUS="+noKek)
	if code != 1 || !hasProblem(byName["management"], "kmsd holds no KEK for dev-cell-2") {
		t.Errorf("no KEK: exit %d, problems %v", code, byName["management"]["problems"])
	}
}
