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

// platformWriteGroups are the API groups, other than the core group, that a platform bundle of a cell
// writes, or whose objects a ClusterRole of such a bundle grants write verbs on. The controller holds every
// verb that it grants, because the API server refuses a role that grants more than its writer holds. The
// admission group is not here: it has its own rules.
var platformWriteGroups = []string{
	"apiextensions.k8s.io", "apps", "argoproj.io", "authentication.k8s.io", "authorization.k8s.io", "autoscaling",
	"coordination.k8s.io", "gateway.networking.k8s.io", "gateway.networking.x-k8s.io", "inference.networking.k8s.io",
	"multicluster.x-k8s.io", "networking.istio.io", "networking.k8s.io", "policy", "rbac.authorization.k8s.io",
	"security.istio.io", "telemetry.istio.io",
}

// coreWriteResources are the core resources that a platform bundle writes. The write rule of the core group
// leaves out every other resource, among them pods, nodes, persistentvolumes, endpoints and serviceaccounts/token.
var coreWriteResources = []string{"configmaps", "events", "namespaces", "secrets", "serviceaccounts", "services", "services/status"}

// coreReadResources are the core resources that the controller reads: the top-level resources of the core
// group and the subresources that a bundle role grants. It leaves out nodes/proxy, pods/exec, pods/attach,
// pods/portforward, pods/proxy, services/proxy and serviceaccounts/token.
var coreReadResources = []string{
	"bindings", "componentstatuses", "configmaps", "endpoints", "events", "limitranges", "namespaces", "nodes",
	"persistentvolumeclaims", "persistentvolumes", "pods", "podtemplates", "replicationcontrollers", "resourcequotas",
	"secrets", "serviceaccounts", "services", "services/status",
}

// readGroups are the groups other than the core group that the controller reads with every resource: the
// groups that the clusters serve, and the groups of the CRDs that a bundle role names. A rule with the group *
// would reach the core subresources, so a new CRD group needs an entry here.
var readGroups = []string{
	"admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io", "apps", "argoproj.io",
	"authentication.istio.io", "authentication.k8s.io", "authorization.k8s.io", "autoscaling", "batch",
	"certificates.k8s.io", "config.istio.io", "coordination.k8s.io", "discovery.k8s.io", "events.k8s.io",
	"extensions.istio.io", "external-secrets.io", "flowcontrol.apiserver.k8s.io", "gateway.networking.k8s.io",
	"gateway.networking.x-k8s.io", "generators.external-secrets.io", "inference.networking.k8s.io", "multicluster.x-k8s.io",
	"networking.istio.io", "networking.k8s.io", "networking.x-k8s.io", "node.k8s.io", "policy", "rbac.authorization.k8s.io",
	"rbac.istio.io", "resource.k8s.io", "scheduling.k8s.io", "security.istio.io", "storage.k8s.io", "storagemigration.k8s.io",
	"telemetry.istio.io",
}

// controllerWriteGroups returns the non-core groups of the write rule of a role. A cp cluster also runs the
// bundle of external-secrets, and role open also writes the admission group.
func controllerWriteGroups(role string) []string {
	out := append([]string{}, platformWriteGroups...)
	switch role {
	case "cp", "open":
		out = append(out, "external-secrets.io", "generators.external-secrets.io")
	}
	if role == "open" {
		out = append(out, admissionGroup)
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
// open writes the admission group in full, because management has no policy of its own to protect there.
func controllerRole(role string) (map[string]any, error) {
	if role != "cell" && role != "cp" && role != "open" {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	read, write := anyStrings(controllerReadVerbs...), anyStrings(controllerWriteVerbs...)
	rules := []any{
		map[string]any{"apiGroups": anyStrings(""), "resources": anyStrings(coreReadResources...), "verbs": read},
		map[string]any{"apiGroups": anyStrings(readGroups...), "resources": anyStrings("*"), "verbs": read},
		map[string]any{"apiGroups": anyStrings(""), "resources": anyStrings(coreWriteResources...), "verbs": write},
		map[string]any{"apiGroups": anyStrings(controllerWriteGroups(role)...), "resources": anyStrings("*"), "verbs": write},
	}
	if role != "open" {
		rules = append(rules,
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("mutatingwebhookconfigurations", "validatingwebhookconfigurations"), "verbs": write},
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("validatingadmissionpolicies", "validatingadmissionpolicybindings"), "verbs": anyStrings("create")},
			map[string]any{"apiGroups": anyStrings(admissionGroup), "resources": anyStrings("validatingadmissionpolicies", "validatingadmissionpolicybindings"),
				"resourceNames": anyStrings(controllerPolicyNames...), "verbs": anyStrings("update", "patch", "delete")},
		)
	}
	rules = append(rules, map[string]any{"apiGroups": anyStrings("networking.k8s.io"), "resources": anyStrings("ingresses/status"), "verbs": anyStrings("*")})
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
