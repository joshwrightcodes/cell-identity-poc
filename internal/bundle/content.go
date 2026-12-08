package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// ContentDigest returns the pinned content digest of a cluster object that allow.json lists, or "" for
// a kind that has none. A ClusterRole is pinned by its rules. A webhook configuration is pinned by,
// for each webhook in order, its name, rules, selectors, failure policy, match policy, side effects
// and the Service of its client config (namespace, name, path and port). The Rego policy computes
// the same digest with json.marshal and crypto.sha256.
func ContentDigest(obj map[string]any) (string, error) {
	kind, _ := obj["kind"].(string)
	var v any
	switch kind {
	case "ClusterRole":
		v = obj["rules"]
	case "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
		list := []any{}
		hooks, _ := obj["webhooks"].([]any)
		for _, h := range hooks {
			w, _ := h.(map[string]any)
			cc, _ := w["clientConfig"].(map[string]any)
			svc, _ := cc["service"].(map[string]any)
			var target any
			if cc != nil && cc["service"] != nil {
				target = map[string]any{"namespace": svc["namespace"], "name": svc["name"], "path": svc["path"], "port": svc["port"]}
			}
			list = append(list, map[string]any{
				"name": w["name"], "rules": w["rules"], "namespaceSelector": w["namespaceSelector"], "objectSelector": w["objectSelector"],
				"failurePolicy": w["failurePolicy"], "matchPolicy": w["matchPolicy"], "sideEffects": w["sideEffects"], "service": target,
				"reinvocationPolicy": w["reinvocationPolicy"], "timeoutSeconds": w["timeoutSeconds"], "matchConditions": w["matchConditions"],
			})
		}
		v = list
	default:
		return "", nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("encode the content of %s: %w", kind, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
