package admission

import (
	"maps"
	"strings"
	"testing"
)

const (
	extSecretsCert = "system:serviceaccount:external-secrets:external-secrets-cert-controller"
	istioReader    = "system:serviceaccount:istio-system:istio-reader-service-account"
)

func webhookObject(kind, name string, edit func(w map[string]any)) map[string]any {
	w := map[string]any{
		"name": "rev.validation.istio.io", "admissionReviewVersions": []any{"v1"}, "sideEffects": "None",
		"failurePolicy": "Ignore", "rules": []any{map[string]any{"apiGroups": []any{"networking.istio.io"}, "operations": []any{"CREATE"}, "resources": []any{"*"}}},
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"a": "b"}},
		"clientConfig":      map[string]any{"service": map[string]any{"namespace": "istio-system", "name": "istiod", "path": "/validate"}, "caBundle": "AAAA"},
	}
	if edit != nil {
		edit(w)
	}
	return map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": kind,
		"metadata": map[string]any{"name": name, "labels": map[string]any{"app": "istiod"}, "resourceVersion": "1", "generation": 1, "managedFields": []any{}},
		"webhooks": []any{w},
	}
}

func webhookRequest(op, user, kind, name string, old, obj map[string]any) request {
	resource := strings.ToLower(kind) + "s"
	r := request{op: op, user: user, name: name, kind: kind, resource: resource}
	if op == "DELETE" {
		r.old = old
	} else {
		r.object, r.old = obj, old
	}
	return r
}

func webhookPolicies(t *testing.T) map[string]testPolicy {
	t.Helper()
	out := map[string]testPolicy{}
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		p, ok := renderTest(t, role, false)["ValidatingAdmissionPolicy/platform-cluster-objects"]
		if !ok {
			t.Fatalf("role %s renders no platform-cluster-objects", role)
		}
		out[role] = p
	}
	return out
}

func refusesWebhook(t *testing.T, p testPolicy, r request) bool {
	t.Helper()
	matched, refused := p.evaluate(t, r)
	return matched && len(refused) > 0
}

func TestWebhookWritersIstiodMayChangeOnlyCABundle(t *testing.T) {
	validating := "istio-validator-istio-system"
	for role, p := range webhookPolicies(t) {
		old := webhookObject("ValidatingWebhookConfiguration", validating, nil)
		cases := []struct {
			name   string
			edit   func(w map[string]any)
			refuse bool
		}{
			{"caBundle", func(w map[string]any) { w["clientConfig"].(map[string]any)["caBundle"] = "BBBB" }, false},
			{"failurePolicy of a validating configuration", func(w map[string]any) { w["failurePolicy"] = "Fail" }, false},
			{"nothing", func(w map[string]any) {}, false},
			{"url", func(w map[string]any) {
				c := w["clientConfig"].(map[string]any)
				delete(c, "service")
				c["url"] = "https://rogue.invalid/x"
			}, true},
			{"url beside the service", func(w map[string]any) { w["clientConfig"].(map[string]any)["url"] = "https://rogue.invalid/x" }, true},
			{"service", func(w map[string]any) {
				w["clientConfig"].(map[string]any)["service"].(map[string]any)["name"] = "rogue"
			}, true},
			{"service path", func(w map[string]any) {
				w["clientConfig"].(map[string]any)["service"].(map[string]any)["path"] = "/other"
			}, true},
			{"namespaceSelector", func(w map[string]any) { w["namespaceSelector"] = map[string]any{} }, true},
			{"objectSelector", func(w map[string]any) { w["objectSelector"] = map[string]any{} }, true},
			{"rules", func(w map[string]any) { w["rules"] = []any{} }, true},
			{"sideEffects", func(w map[string]any) { w["sideEffects"] = "Some" }, true},
			{"matchPolicy", func(w map[string]any) { w["matchPolicy"] = "Equivalent" }, true},
			{"matchConditions", func(w map[string]any) {
				w["matchConditions"] = []any{map[string]any{"name": "x", "expression": "true"}}
			}, true},
			{"timeoutSeconds", func(w map[string]any) { w["timeoutSeconds"] = 1 }, true},
			{"webhook name", func(w map[string]any) { w["name"] = "other.istio.io" }, true},
		}
		for _, c := range cases {
			t.Run(role+"/"+c.name, func(t *testing.T) {
				obj := webhookObject("ValidatingWebhookConfiguration", validating, c.edit)
				got := refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, "ValidatingWebhookConfiguration", validating, old, obj))
				if got != c.refuse {
					t.Errorf("refused = %v, want %v", got, c.refuse)
				}
			})
		}
	}
}

func TestWebhookWritersMutatingKeepsFailurePolicy(t *testing.T) {
	name := "istio-sidecar-injector"
	for role, p := range webhookPolicies(t) {
		old := webhookObject("MutatingWebhookConfiguration", name, nil)
		same := webhookObject("MutatingWebhookConfiguration", name, func(w map[string]any) { w["clientConfig"].(map[string]any)["caBundle"] = "BBBB" })
		if refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, "MutatingWebhookConfiguration", name, old, same)) {
			t.Errorf("role %s: istiod caBundle change is refused", role)
		}
		fp := webhookObject("MutatingWebhookConfiguration", name, func(w map[string]any) { w["failurePolicy"] = "Fail" })
		if !refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, "MutatingWebhookConfiguration", name, old, fp)) {
			t.Errorf("role %s: istiod failurePolicy change of a mutating configuration is admitted", role)
		}
	}
}

func TestWebhookWritersMetadataAndTopLevel(t *testing.T) {
	name := "istio-sidecar-injector"
	for role, p := range webhookPolicies(t) {
		old := webhookObject("MutatingWebhookConfiguration", name, nil)
		edits := map[string]func(o map[string]any){
			"labels":      func(o map[string]any) { o["metadata"].(map[string]any)["labels"] = map[string]any{"app": "x"} },
			"annotations": func(o map[string]any) { o["metadata"].(map[string]any)["annotations"] = map[string]any{"a": "b"} },
			"ownerReferences": func(o map[string]any) {
				o["metadata"].(map[string]any)["ownerReferences"] = []any{map[string]any{"name": "x"}}
			},
			"finalizers":  func(o map[string]any) { o["metadata"].(map[string]any)["finalizers"] = []any{"x"} },
			"extra field": func(o map[string]any) { o["extra"] = "x" },
			"added webhook": func(o map[string]any) {
				w := maps.Clone(o["webhooks"].([]any)[0].(map[string]any))
				w["name"] = "second.istio.io"
				o["webhooks"] = append(o["webhooks"].([]any), w)
			},
			"removed webhooks": func(o map[string]any) { o["webhooks"] = []any{} },
			"no webhooks":      func(o map[string]any) { delete(o, "webhooks") },
		}
		for n, edit := range edits {
			obj := webhookObject("MutatingWebhookConfiguration", name, nil)
			edit(obj)
			if !refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, "MutatingWebhookConfiguration", name, old, obj)) {
				t.Errorf("role %s: istiod change of %s is admitted", role, n)
			}
		}
		managed := webhookObject("MutatingWebhookConfiguration", name, nil)
		md := managed["metadata"].(map[string]any)
		md["resourceVersion"], md["generation"], md["managedFields"] = "2", 2, []any{map[string]any{"manager": "pilot-discovery"}}
		if refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, "MutatingWebhookConfiguration", name, old, managed)) {
			t.Errorf("role %s: a change of resourceVersion, generation and managedFields is refused", role)
		}
	}
}

func TestWebhookWritersRefuseEveryOtherWriter(t *testing.T) {
	for role, p := range webhookPolicies(t) {
		for _, kind := range []string{"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"} {
			name := "istio-sidecar-injector"
			if kind[0] == 'V' {
				name = "istio-validator-istio-system"
			}
			old := webhookObject(kind, name, nil)
			caOnly := webhookObject(kind, name, func(w map[string]any) { w["clientConfig"].(map[string]any)["caBundle"] = "BBBB" })
			for _, user := range []string{stranger, istioReader, extSecrets, extSecretsCert, celldUser, "system:serviceaccount:kube-system:generic-garbage-collector"} {
				for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
					if !refusesWebhook(t, p, webhookRequest(op, user, kind, name, old, caOnly)) {
						t.Errorf("role %s: %s of %s by %s is admitted", role, op, kind, user)
					}
				}
			}
			for _, op := range []string{"CREATE", "DELETE"} {
				if !refusesWebhook(t, p, webhookRequest(op, istiodUser, kind, name, old, caOnly)) {
					t.Errorf("role %s: %s of %s by istiod is admitted", role, op, kind)
				}
			}
			other := webhookObject(kind, "m12-other", func(w map[string]any) { w["clientConfig"].(map[string]any)["caBundle"] = "BBBB" })
			if !refusesWebhook(t, p, webhookRequest("UPDATE", istiodUser, kind, "m12-other", webhookObject(kind, "m12-other", nil), other)) {
				t.Errorf("role %s: istiod updates the configuration m12-other of kind %s", role, kind)
			}
			harness := request{op: "UPDATE", user: "kubernetes-admin", groups: []string{"kubeadm:cluster-admins"}, kind: kind, resource: strings.ToLower(kind) + "s", name: name, object: caOnly, old: old}
			if matched, _ := p.evaluate(t, harness); matched {
				t.Errorf("role %s: the policy matches a write of the harness", role)
			}
		}
	}
}

func TestWebhookWritersKeepArgoControllerScope(t *testing.T) {
	cell := webhookPolicies(t)[RoleCell]
	name := "istio-sidecar-injector"
	old := webhookObject("MutatingWebhookConfiguration", name, nil)
	if refusesWebhook(t, cell, webhookRequest("UPDATE", argocdController, "MutatingWebhookConfiguration", name, old, webhookObject("MutatingWebhookConfiguration", name, func(w map[string]any) { w["namespaceSelector"] = map[string]any{} }))) {
		t.Error("the Argo CD controller may not widen a selector of a listed configuration, and the old policy allowed it")
	}
	if !refusesWebhook(t, cell, webhookRequest("CREATE", argocdController, "MutatingWebhookConfiguration", "m12-unlisted", nil, webhookObject("MutatingWebhookConfiguration", "m12-unlisted", nil))) {
		t.Error("the Argo CD controller creates an unlisted configuration")
	}
	url := webhookObject("MutatingWebhookConfiguration", name, func(w map[string]any) {
		w["clientConfig"] = map[string]any{"url": "https://rogue.invalid/x"}
	})
	if !refusesWebhook(t, cell, webhookRequest("UPDATE", argocdController, "MutatingWebhookConfiguration", name, old, url)) {
		t.Error("the Argo CD controller sets a url")
	}
	open := webhookPolicies(t)[RoleOpen]
	if refusesWebhook(t, open, webhookRequest("CREATE", argocdController, "MutatingWebhookConfiguration", "m12-unlisted", nil, webhookObject("MutatingWebhookConfiguration", "m12-unlisted", nil))) {
		t.Error("role open limits the Argo CD controller")
	}
}

func TestWebhookWritersIstiodNamesAreListedByEveryRole(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP} {
		pins, ok, err := pinsOf(role)
		if err != nil || !ok {
			t.Fatalf("role %s: %v %v", role, ok, err)
		}
		for _, n := range istiodWebhooks {
			if got := pins.webhooks[n]; len(got) != 1 || got[0] != "istio-system/istiod" {
				t.Errorf("role %s: allow.json pins %s to %v", role, n, got)
			}
		}
	}
}

func TestClusterRoleAggregateToLabelRefused(t *testing.T) {
	p := webhookPolicies(t)[RoleCell]
	role := func(labels map[string]any) map[string]any {
		meta := map[string]any{"name": "argocd-application-controller"}
		if labels != nil {
			meta["labels"] = labels
		}
		return map[string]any{"metadata": meta, "rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": []any{"get"}}}}
	}
	do := func(labels map[string]any) []string {
		return refusedBy(t, p, request{op: "UPDATE", user: argocdController, name: "argocd-application-controller", kind: "ClusterRole", resource: "clusterroles", object: role(labels), old: role(nil)})
	}
	if got := do(nil); len(got) != 0 {
		t.Errorf("a role with no label is refused: %v", got)
	}
	if got := do(map[string]any{"app": "x"}); len(got) != 0 {
		t.Errorf("a role with a plain label is refused: %v", got)
	}
	for _, k := range []string{"rbac.authorization.k8s.io/aggregate-to-admin", "rbac.authorization.k8s.io/aggregate-to-edit", "rbac.authorization.k8s.io/aggregate-to-view", "rbac.authorization.k8s.io/aggregate-to-custom"} {
		if got := do(map[string]any{k: "true"}); len(got) == 0 {
			t.Errorf("the label %s is admitted", k)
		}
	}
}
