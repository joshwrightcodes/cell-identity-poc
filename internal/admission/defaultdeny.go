package admission

const (
	stageLabelKey   = "cell.poc.internal/admission-stage"
	stageLabelValue = "after-check"
)

const defaultDenyShape = "(!has(params.spec.podSelector.matchLabels) || size(params.spec.podSelector.matchLabels) == 0) && " +
	"(!has(params.spec.podSelector.matchExpressions) || size(params.spec.podSelector.matchExpressions) == 0) && " +
	"has(params.spec.policyTypes) && 'Ingress' in params.spec.policyTypes && 'Egress' in params.spec.policyTypes && " +
	"(!has(params.spec.ingress) || size(params.spec.ingress) == 0) && (!has(params.spec.egress) || size(params.spec.egress) == 0)"

// DefaultDenyNetworkPolicy returns the NetworkPolicy default-deny of a namespace in the shape that
// namespace-default-deny requires: every pod, Ingress and Egress, no rule.
func DefaultDenyNetworkPolicy(ns string) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "default-deny", "namespace": ns},
		"spec": map[string]any{
			"podSelector": map[string]any{},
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
