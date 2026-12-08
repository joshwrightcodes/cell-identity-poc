package admission

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

// twoClassPolicy returns the default policy with a second class in role cell, a copy of platform that edit changes.
func twoClassPolicy(t *testing.T, edit func(c *bundle.Class)) bundle.Policy {
	t.Helper()
	raw, err := json.Marshal(bundle.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var p bundle.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	var c bundle.Class
	if raw, err = json.Marshal(p.Classes["platform"]); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	edit(&c)
	p.Classes["platform-b"] = c
	p.Roles["cell"].Components["extra"] = "platform-b"
	return p
}

func TestPinsOfRefusesConflictingClasses(t *testing.T) {
	if _, _, err := pinsOfPolicy(twoClassPolicy(t, func(*bundle.Class) {}), "cell"); err != nil {
		t.Fatalf("two equal classes: %v", err)
	}
	find := func(c *bundle.Class, kind, name string) *bundle.ClusterObject {
		for i := range c.ClusterObjects {
			if c.ClusterObjects[i].Kind == kind && c.ClusterObjects[i].Name == name {
				return &c.ClusterObjects[i]
			}
		}
		t.Fatalf("no %s %s", kind, name)
		return nil
	}
	for name, tc := range map[string]struct {
		edit func(c *bundle.Class)
		want string
	}{
		"role reference": {func(c *bundle.Class) {
			find(c, "ClusterRoleBinding", "istio-cni").RoleRef.Name = "other"
		}, "istio-cni to"},
		"subjects": {func(c *bundle.Class) {
			find(c, "ClusterRoleBinding", "istio-cni").Subjects[0].Name = "other"
		}, "different subjects"},
		"webhook services": {func(c *bundle.Class) {
			find(c, "MutatingWebhookConfiguration", "istio-sidecar-injector").Services[0].Name = "other"
		}, "different Services"},
		"exception verbs": {func(c *bundle.Class) {
			c.ClusterRoleVerbExceptions[0].Verbs = []string{"get"}
		}, "different verbs"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := pinsOfPolicy(twoClassPolicy(t, tc.edit), "cell")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that holds %q", err, tc.want)
			}
		})
	}
}
