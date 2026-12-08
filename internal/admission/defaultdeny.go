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
			validation(defaultDenyShape, "namespace-default-deny: the policy default-deny of this namespace must select every pod, list Ingress and Egress and hold no rule"),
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
