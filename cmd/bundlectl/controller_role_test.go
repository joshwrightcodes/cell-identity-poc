package main

import (
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

type roleRule struct {
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	NonResourceURLs []string `json:"nonResourceURLs"`
	Verbs           []string `json:"verbs"`
}

type printedRole struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	AggregationRule any        `json:"aggregationRule"`
	Rules           []roleRule `json:"rules"`
}

func printRole(t *testing.T, role string) printedRole {
	t.Helper()
	out := mustRun(t, "", "controller-role", "--role", role)
	if !strings.HasPrefix(out, "apiVersion:") || strings.Contains(out, "\n---") {
		t.Fatalf("role %s: output is not one YAML document: %q", role, out)
	}
	var r printedRole
	if err := yaml.UnmarshalStrict([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Kind != "ClusterRole" || r.Metadata.Name != "argocd-application-controller" {
		t.Fatalf("role %s: printed %s %s", role, r.Kind, r.Metadata.Name)
	}
	return r
}

func TestControllerRoleNoRefusedVerbs(t *testing.T) {
	p := bundle.DefaultPolicy()
	for role, class := range map[string]string{"cell": "platform", "cp": "cp-platform", "open": "platform"} {
		t.Run(role, func(t *testing.T) {
			c := p.Classes[class]
			r := printRole(t, role)
			if r.AggregationRule != nil {
				t.Error("the role has an aggregationRule")
			}
			for i, rule := range r.Rules {
				for _, v := range rule.Verbs {
					if !slices.Contains(c.ClusterRoleVerbsRefused, v) {
						continue
					}
					excepted := false
					for _, e := range c.ClusterRoleVerbExceptions {
						excepted = excepted || e.Name == "argocd-application-controller" && slices.Equal(rule.APIGroups, []string{e.APIGroup}) &&
							slices.Equal(rule.Resources, []string{e.Resource}) && slices.Equal(rule.Verbs, e.Verbs) && len(rule.NonResourceURLs) == 0
					}
					if !excepted {
						t.Errorf("rule %d holds the refused verb %q: %+v", i, v, rule)
					}
				}
			}
		})
	}
}

func TestControllerRoleGuardWritesByName(t *testing.T) {
	writes := []string{"create", "update", "patch", "delete", "deletecollection"}
	for _, role := range []string{"cell", "cp"} {
		t.Run(role, func(t *testing.T) {
			r := printRole(t, role)
			for _, resource := range []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"} {
				for _, verb := range writes {
					var named, unnamed bool
					for _, rule := range r.Rules {
						covers := (slices.Contains(rule.APIGroups, "admissionregistration.k8s.io") || slices.Contains(rule.APIGroups, "*")) &&
							(slices.Contains(rule.Resources, resource) || slices.Contains(rule.Resources, "*")) && slices.Contains(rule.Verbs, verb)
						if !covers {
							continue
						}
						if len(rule.ResourceNames) == 0 {
							unnamed = true
						} else if slices.Equal(rule.ResourceNames, []string{"argocd-cell-project", "argocd-secrets-allowed"}) {
							named = true
						} else {
							t.Errorf("%s %s: a rule names %v", resource, verb, rule.ResourceNames)
						}
					}
					switch verb {
					case "create":
						if !unnamed || named {
							t.Errorf("%s create: unnamed %v, named %v, want an unnamed rule only", resource, unnamed, named)
						}
					case "deletecollection":
						if unnamed || named {
							t.Errorf("%s deletecollection: the role holds it", resource)
						}
					default:
						if unnamed || !named {
							t.Errorf("%s %s: unnamed %v, named %v, want a rule with the two names only", resource, verb, unnamed, named)
						}
					}
				}
			}
			for _, resource := range []string{"validatingwebhookconfigurations", "mutatingwebhookconfigurations"} {
				for _, verb := range writes {
					held := false
					for _, rule := range r.Rules {
						held = held || slices.Contains(rule.APIGroups, "admissionregistration.k8s.io") && slices.Contains(rule.Resources, resource) &&
							slices.Contains(rule.Verbs, verb) && len(rule.ResourceNames) == 0
					}
					if !held {
						t.Errorf("%s %s: the role does not hold the verb", resource, verb)
					}
				}
			}
		})
	}
}

func TestControllerRoleOpenKeepsEveryGroup(t *testing.T) {
	r := printRole(t, "open")
	var wide bool
	for _, rule := range r.Rules {
		if slices.Equal(rule.APIGroups, []string{"*"}) && slices.Contains(rule.Verbs, "create") && slices.Contains(rule.Verbs, "deletecollection") {
			wide = true
		}
	}
	if !wide {
		t.Error("role open has no rule with every group and the write verbs")
	}
	if code, _ := runCLI(t, "", "controller-role", "--role", "nope"); code == 0 {
		t.Error("an unknown role prints a role")
	}
	if code, _ := runCLI(t, "", "controller-role"); code == 0 {
		t.Error("no role prints a role")
	}
}
