package main

import (
	"bytes"
	"fmt"
	"io"
	"sort"

	"sigs.k8s.io/yaml"
)

const (
	controllerRoleName = "argocd-application-controller"
	admissionGroup     = "admissionregistration.k8s.io"
)

var (
	controllerReadVerbs  = []string{"get", "list", "watch"}
	controllerWriteVerbs = []string{"create", "update", "patch", "delete", "deletecollection"}
	// controllerPolicyNames are the two policies of argocd that the controller may change and delete.
	controllerPolicyNames = []string{"argocd-cell-project", "argocd-secrets-allowed"}
)

// platformWriteGroups are the API groups that a platform bundle of a cell writes, or whose objects a
// ClusterRole of such a bundle grants write verbs on. The controller holds every verb that it grants,
// because the API server refuses a role that grants more than its writer holds. The admission group is
// not here: it has its own rules.
var platformWriteGroups = []string{
	"", "apiextensions.k8s.io", "apps", "argoproj.io", "authentication.k8s.io", "authorization.k8s.io", "autoscaling",
	"coordination.k8s.io", "gateway.networking.k8s.io", "gateway.networking.x-k8s.io", "inference.networking.k8s.io",
	"multicluster.x-k8s.io", "networking.istio.io", "networking.k8s.io", "policy", "rbac.authorization.k8s.io",
	"security.istio.io", "telemetry.istio.io",
}

// controllerWriteGroups returns the groups of the write rule of a role. A cp cluster also runs the
// bundle of external-secrets.
func controllerWriteGroups(role string) []string {
	out := append([]string{}, platformWriteGroups...)
	if role == "cp" {
		out = append(out, "external-secrets.io", "generators.external-secrets.io")
	}
	sort.Strings(out)
	return out
}

func anyStrings(in ...string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// controllerRole returns the ClusterRole of the Argo CD application controller for a cluster role. Role
// open keeps every group, with the same explicit verbs.
func controllerRole(role string) (map[string]any, error) {
	var rules []any
	rules = append(rules, map[string]any{"apiGroups": anyStrings("*"), "resources": anyStrings("*"), "verbs": anyStrings(controllerReadVerbs...)})
	switch role {
	case "open":
		rules = append(rules, map[string]any{"apiGroups": anyStrings("*"), "resources": anyStrings("*"), "verbs": anyStrings(controllerWriteVerbs...)})
	case "cell", "cp":
		rules = append(rules,
			map[string]any{"apiGroups": anyStrings(controllerWriteGroups(role)...), "resources": anyStrings("*"), "verbs": anyStrings(controllerWriteVerbs...)},
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("mutatingwebhookconfigurations", "validatingwebhookconfigurations"), "verbs": anyStrings(controllerWriteVerbs...)},
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("validatingadmissionpolicies", "validatingadmissionpolicybindings"), "verbs": anyStrings("create")},
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("validatingadmissionpolicies", "validatingadmissionpolicybindings"),
				"resourceNames": anyStrings(controllerPolicyNames...), "verbs": anyStrings("update", "patch", "delete")},
			map[string]any{"apiGroups": anyStrings("networking.k8s.io"), "resources": anyStrings("ingresses/status"), "verbs": anyStrings("*")},
		)
	default:
		return nil, fmt.Errorf("unknown role %q", role)
	}
	rules = append(rules, map[string]any{"nonResourceURLs": anyStrings("*"), "verbs": anyStrings("get")})
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{"name": controllerRoleName, "labels": map[string]any{
			"app.kubernetes.io/component": "application-controller",
			"app.kubernetes.io/name":      controllerRoleName,
			"app.kubernetes.io/part-of":   "argocd",
		}},
		"rules": rules,
	}, nil
}

// cmdControllerRole prints the ClusterRole of the Argo CD application controller as one YAML document, with no leading separator, as projects does.
func cmdControllerRole(f flags, out io.Writer) error {
	if len(f.entries) != 0 {
		return fmt.Errorf("controller-role takes no arguments")
	}
	doc, err := controllerRole(f.role)
	if err != nil {
		return err
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = out.Write(bytes.TrimLeft(raw, "\n"))
	return err
}
