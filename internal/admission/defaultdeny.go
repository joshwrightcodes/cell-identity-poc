package admission

const (
	stageLabelKey   = "cell.poc.internal/admission-stage"
	stageLabelValue = "after-check"
)

const (
	kubeSystemNamespace = "kube-system"

	kubeSystemSelectorClause = "(params.metadata.namespace == 'kube-system' && size(params.spec.podSelector.matchExpressions) == 2 && " +
		"params.spec.podSelector.matchExpressions.exists(e, e.key == 'tier' && e.operator == 'DoesNotExist' && (!has(e.values) || size(e.values) == 0)) && " +
		"params.spec.podSelector.matchExpressions.exists(e, e.key == 'k8s-app' && e.operator == 'NotIn' && has(e.values) && size(e.values) == 1 && e.values[0] == 'kube-proxy'))"
)

const kubeSystemPodClause = "request.namespace != 'kube-system' || (has(object.spec.hostNetwork) && object.spec.hostNetwork) || !has(object.metadata.labels) || " +
	"(!('tier' in object.metadata.labels) && (!('k8s-app' in object.metadata.labels) || object.metadata.labels['k8s-app'] != 'kube-proxy'))"

const defaultDenyShape = "(!has(params.spec.podSelector.matchLabels) || size(params.spec.podSelector.matchLabels) == 0) && " +
	"((!has(params.spec.podSelector.matchExpressions) || size(params.spec.podSelector.matchExpressions) == 0) || " + kubeSystemSelectorClause + ") && " +
	"has(params.spec.policyTypes) && 'Ingress' in params.spec.policyTypes && 'Egress' in params.spec.policyTypes && " +
	"(!has(params.spec.ingress) || size(params.spec.ingress) == 0) && (!has(params.spec.egress) || size(params.spec.egress) == 0)"

// DefaultDenyNetworkPolicy returns the NetworkPolicy default-deny of a namespace in the shape that
// namespace-default-deny requires: Ingress and Egress, no rule. It selects every pod, except in kube-system,
// where it selects the pods that are not hostNetwork pods of the control plane, kindnet or kube-proxy.
func DefaultDenyNetworkPolicy(ns string) map[string]any {
	selector := map[string]any{}
	if ns == kubeSystemNamespace {
		selector = map[string]any{"matchExpressions": []any{
			map[string]any{"key": "tier", "operator": "DoesNotExist"},
			map[string]any{"key": "k8s-app", "operator": "NotIn", "values": []any{"kube-proxy"}},
		}}
	}
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "default-deny", "namespace": ns},
		"spec": map[string]any{
			"podSelector": selector,
			"policyTypes": []any{"Ingress", "Egress"},
		},
	}
}

func namespaceDefaultDeny(r Rules, in Inputs) []map[string]any {
	spec := map[string]any{
		"paramKind": map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy"},
		"matchConstraints": map[string]any{"resourceRules": []any{
			resourceRule("", "pods", "CREATE"),
		}},
		// A mirror pod still gets the "no params found" refusal, because the API server resolves params
		// before it evaluates match conditions.
		"matchConditions": []any{map[string]any{
			"name":       "not-a-mirror-pod",
			"expression": "!(" + celStr(r.Controllers.MirrorGroup) + " in request.userInfo.groups)",
		}},
		"validations": []any{
			validation(defaultDenyShape, "namespace-default-deny: the policy default-deny of this namespace must select every pod (podSelector {}), or in kube-system only the pods without a tier label that are not k8s-app=kube-proxy (matchExpressions tier DoesNotExist, k8s-app NotIn [kube-proxy]), list Ingress and Egress and hold no rule"),
			validation(kubeSystemPodClause, "namespace-default-deny: in kube-system a pod that the selector of default-deny leaves out (a tier label, or k8s-app=kube-proxy) must be a hostNetwork pod"),
		},
	}
	docs := policyAndBinding("namespace-default-deny", spec, in)
	binding := docs[1]
	labels := map[string]any{}
	for k, v := range binding["metadata"].(map[string]any)["labels"].(map[string]any) {
		labels[k] = v
	}
	labels[stageLabelKey] = stageLabelValue
	binding["metadata"].(map[string]any)["labels"] = labels
	binding["spec"].(map[string]any)["paramRef"] = map[string]any{
		"name":                    "default-deny",
		"parameterNotFoundAction": "Deny",
	}
	return docs
}
