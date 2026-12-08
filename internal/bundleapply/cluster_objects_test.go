package bundleapply

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// decodeOne decodes one YAML document into an object.
func decodeOne(t *testing.T, doc string) Object {
	t.Helper()
	objs, err := Decode([]byte(doc), 10)
	if err != nil || len(objs) != 1 {
		t.Fatalf("decode: %d objects, %v\n%s", len(objs), err, doc)
	}
	return objs[0]
}

func checkOne(t *testing.T, role, component string, o Object, denies ...string) error {
	t.Helper()
	c := newTestChecker(t, role, HarnessRefs{})
	c.AddDefaultDenies(denies)
	return c.Check(context.Background(), component, []Object{o})
}

func clusterRole(name, rules string) string {
	return fmt.Sprintf("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: %s}\nrules: %s\n", name, rules)
}

func binding(name, roleRef, subjects string) string {
	return fmt.Sprintf("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: %s}\nroleRef: %s\nsubjects: %s\n", name, roleRef, subjects)
}

func webhookConfig(kind, name, webhooks string) string {
	return fmt.Sprintf("apiVersion: admissionregistration.k8s.io/v1\nkind: %s\nmetadata: {name: %s}\nwebhooks: %s\n", kind, name, webhooks)
}

func TestClusterObjectNameRefused(t *testing.T) {
	runCases(t, "cell", "platform", "argocd", HarnessRefs{}, []tcase{
		{name: "clusterrole", want: not("cluster_object")},
		{name: "clusterrole_pinned"},
		{name: "clusterrolebinding_new", want: not("cluster_object")},
		{name: "webhook_new", want: not("cluster_object")},
	})
	vap := func(kind, name string) string {
		return fmt.Sprintf("apiVersion: admissionregistration.k8s.io/v1\nkind: %s\nmetadata: {name: %s}\nspec: {}\n", kind, name)
	}
	spire := clusterRole("spire-server-psat", "[]")
	for _, tc := range []struct {
		role, doc string
		want      want
	}{
		{"cell", vap("ValidatingAdmissionPolicy", "new-policy"), not("cluster_object")},
		{"cell", vap("ValidatingAdmissionPolicyBinding", "new-policy"), not("cluster_object")},
		{"cell", vap("ValidatingAdmissionPolicy", "argocd-cell-project"), pass()},
		{"cell", vap("ValidatingAdmissionPolicyBinding", "argocd-secrets-allowed"), pass()},
		{"cell", vap("ValidatingAdmissionPolicy", "argocd-secrets-allowed-x"), not("cluster_object")},
		{"cell", spire, not("cluster_object")},
		{"cp", spire, pass()},
		{"cp", clusterRole("not-listed", "[]"), not("cluster_object")},
		{"cell", clusterRole("OTEL-COLLECTOR", "[]"), not("cluster_object")},
		{"cell", binding("otel-collector-apiserver-metrics", "{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: otel-collector-apiserver-metrics}",
			"[{kind: ServiceAccount, name: otel-collector, namespace: observability-system}]"), pass()},
		{"cell", clusterRole("otel-collector-apiserver-metrics", `[{nonResourceURLs: ["/metrics"], verbs: [get]}]`), pass()},
	} {
		o := decodeOne(t, tc.doc)
		t.Run(tc.role+"/"+o.Kind+"/"+o.Name+"/"+tc.want.detail, func(t *testing.T) {
			expect(t, checkOne(t, tc.role, "argocd", o), tc.want, "")
		})
	}
}

func TestClusterBindingPinned(t *testing.T) {
	const ref = "{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: otel-collector}"
	const sa = "{kind: ServiceAccount, name: otel-collector, namespace: observability-system}"
	cases := []struct {
		name, ref, subjects string
		want                want
	}{
		{"pinned", ref, "[" + sa + "]", pass()},
		{"role name", "{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}", "[" + sa + "]", not("cluster_binding")},
		{"role kind", "{apiGroup: rbac.authorization.k8s.io, kind: Role, name: otel-collector}", "[" + sa + "]", not("cluster_binding")},
		{"role group", "{apiGroup: example.invalid, kind: ClusterRole, name: otel-collector}", "[" + sa + "]", not("cluster_binding")},
		{"role group missing", "{kind: ClusterRole, name: otel-collector}", "[" + sa + "]", not("cluster_binding")},
		{"extra subject", ref, "[" + sa + ", {kind: ServiceAccount, name: default, namespace: apps-demo}]", not("cluster_binding")},
		{"other subject", ref, "[{kind: ServiceAccount, name: other, namespace: observability-system}]", not("cluster_binding")},
		{"other namespace", ref, "[{kind: ServiceAccount, name: otel-collector, namespace: argocd}]", not("cluster_binding")},
		{"user subject", ref, "[{kind: User, name: otel-collector}]", not("cluster_binding")},
		{"group subject", ref, "[{kind: Group, name: system:authenticated, apiGroup: rbac.authorization.k8s.io}]", not("cluster_binding")},
		{"no subjects", ref, "[]", not("cluster_binding")},
		{"duplicate subject", ref, "[" + sa + ", " + sa + "]", not("cluster_binding")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expect(t, checkOne(t, "cell", "observability-system", decodeOne(t, binding("otel-collector", tc.ref, tc.subjects))), tc.want, "")
		})
	}
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "observability-system", HarnessRefs{}, []tcase{
			{name: "clusterrolebinding_pinned"},
			{name: "clusterrolebinding_rebound", want: not("cluster_binding")},
			{name: "clusterrolebinding_subject", want: not("cluster_binding")},
		})
	})
	t.Run("bundle-store-auth-delegator", func(t *testing.T) {
		ok := binding("bundle-store-auth-delegator", "{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:auth-delegator}",
			"[{kind: ServiceAccount, name: bundle-store, namespace: cell-system}]")
		expect(t, checkOne(t, "cell", "cell-system", decodeOne(t, ok)), pass(), "")
		bad := strings.Replace(ok, "system:auth-delegator", "cluster-admin", 1)
		expect(t, checkOne(t, "cell", "cell-system", decodeOne(t, bad)), not("cluster_binding"), "")
	})
	t.Run("only in the role that lists it", func(t *testing.T) {
		doc := binding("spire-server-psat", "{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: spire-server-psat}",
			"[{kind: ServiceAccount, name: spire-server, namespace: spire-system}]")
		expect(t, checkOne(t, "cp", "spire-server", decodeOne(t, doc)), pass(), "")
		expect(t, checkOne(t, "cell", "spire-server", decodeOne(t, doc)), not("component_unknown"), "")
	})
}

func TestWebhookTargetPinned(t *testing.T) {
	const svc = "clientConfig: {service: {name: istiod, namespace: istio-system, path: /validate}}"
	hook := func(name, cc string) string {
		return fmt.Sprintf("{name: %s, %s, admissionReviewVersions: [v1], sideEffects: None}", name, cc)
	}
	good := hook("a.istio.io", svc)
	cases := []struct {
		name, kind, cfg, webhooks string
		want                      want
	}{
		{"pinned", "ValidatingWebhookConfiguration", "istio-validator-istio-system", "[" + good + "]", pass()},
		{"url", "ValidatingWebhookConfiguration", "istio-validator-istio-system", "[" + hook("a.istio.io", `clientConfig: {url: "https://x.invalid/v"}`) + "]", not("webhook_target")},
		{"url and service", "ValidatingWebhookConfiguration", "istio-validator-istio-system",
			"[" + hook("a.istio.io", `clientConfig: {url: "https://x.invalid/v", service: {name: istiod, namespace: istio-system}}`) + "]", not("webhook_target")},
		{"service namespace", "ValidatingWebhookConfiguration", "istio-validator-istio-system",
			"[" + hook("a.istio.io", "clientConfig: {service: {name: istiod, namespace: apps-demo}}") + "]", not("webhook_target")},
		{"service name", "ValidatingWebhookConfiguration", "istio-validator-istio-system",
			"[" + hook("a.istio.io", "clientConfig: {service: {name: other, namespace: istio-system}}") + "]", not("webhook_target")},
		{"no client config", "ValidatingWebhookConfiguration", "istio-validator-istio-system", "[{name: a.istio.io, sideEffects: None}]", not("webhook_target")},
		{"empty client config", "ValidatingWebhookConfiguration", "istio-validator-istio-system", "[" + hook("a.istio.io", "clientConfig: {}") + "]", not("webhook_target")},
		{"second webhook foreign", "ValidatingWebhookConfiguration", "istio-validator-istio-system",
			"[" + good + ", " + hook("b.istio.io", `clientConfig: {url: "https://x.invalid/v"}`) + "]", not("webhook_target")},
		{"webhooks not a list", "ValidatingWebhookConfiguration", "istio-validator-istio-system", "{a: b}", not("webhook_target")},
		{"mutating pinned", "MutatingWebhookConfiguration", "istio-sidecar-injector", "[" + good + ", " + hook("b.istio.io", svc) + "]", pass()},
		{"mutating url", "MutatingWebhookConfiguration", "istio-sidecar-injector", "[" + good + ", " + hook("b.istio.io", `clientConfig: {url: "https://x.invalid/v"}`) + "]", not("webhook_target")},
		{"none", "ValidatingWebhookConfiguration", "istiod-default-validator", "[]", pass()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expect(t, checkOne(t, "cell", "istiod", decodeOne(t, webhookConfig(tc.kind, tc.cfg, tc.webhooks))), tc.want, "")
		})
	}
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "istiod", HarnessRefs{}, []tcase{
			{name: "webhook_pinned"},
			{name: "webhook_url", want: not("webhook_target")},
			{name: "webhook_foreign", want: not("webhook_target")},
			{name: "webhook_new", want: not("cluster_object")},
		})
	})
}

func TestCRDConversionPinned(t *testing.T) {
	crd := func(conversion string) string {
		return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.example.invalid}\n" +
			"spec:\n  group: example.invalid\n  scope: Namespaced\n  names: {kind: Widget, plural: widgets}\n" + conversion
	}
	webhook := func(cc string) string {
		return "  conversion:\n    strategy: Webhook\n    webhook:\n      conversionReviewVersions: [v1]\n      clientConfig: " + cc + "\n"
	}
	cases := []struct {
		name, doc string
		want      want
	}{
		{"pinned", crd(webhook("{service: {name: istiod, namespace: istio-system}}")), pass()},
		{"foreign service", crd(webhook("{service: {name: converter, namespace: apps-demo}}")), not("webhook_target")},
		{"service name only", crd(webhook("{service: {name: istiod, namespace: apps-demo}}")), not("webhook_target")},
		{"url", crd(webhook(`{url: "https://x.invalid/convert"}`)), not("webhook_target")},
		{"url and service", crd(webhook(`{url: "https://x.invalid/c", service: {name: istiod, namespace: istio-system}}`)), not("webhook_target")},
		{"no client config", crd("  conversion:\n    strategy: Webhook\n    webhook: {conversionReviewVersions: [v1]}\n"), not("webhook_target")},
		{"no webhook", crd("  conversion:\n    strategy: Webhook\n"), not("webhook_target")},
		{"strategy none", crd("  conversion:\n    strategy: None\n"), pass()},
		{"no conversion", crd(""), pass()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expect(t, checkOne(t, "cell", "istio-base", decodeOne(t, tc.doc)), tc.want, "")
		})
	}
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "istio-base", HarnessRefs{}, []tcase{
			{name: "crd_conversion_pinned"},
			{name: "crd_conversion_foreign", want: not("webhook_target")},
			{name: "crd_conversion_url", want: not("webhook_target")},
		})
	})
}

func TestClusterRoleVerbRefused(t *testing.T) {
	cases := []struct {
		name, rules string
		want        want
	}{
		{"read only", `[{apiGroups: [""], resources: [pods], verbs: [get, list, watch]}]`, pass()},
		{"no rules", `[]`, pass()},
		{"star", `[{apiGroups: [""], resources: [pods], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"star second rule", `[{apiGroups: [""], resources: [pods], verbs: [get]}, {apiGroups: [""], resources: [pods], verbs: [get, "*"]}]`, not("cluster_role_verb")},
		{"bind", `[{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind]}]`, not("cluster_role_verb")},
		{"escalate", `[{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate]}]`, not("cluster_role_verb")},
		{"impersonate", `[{apiGroups: [""], resources: [users], verbs: [impersonate]}]`, not("cluster_role_verb")},
		{"non resource star", `[{nonResourceURLs: ["*"], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"write verbs", `[{apiGroups: [""], resources: [configmaps], verbs: [create, update, patch, delete]}]`, pass()},
	}
	for _, role := range []string{"cell", "cp"} {
		for _, tc := range cases {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				expect(t, checkOne(t, role, "observability-system", decodeOne(t, clusterRole("otel-collector", tc.rules))), tc.want, "")
			})
		}
	}
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "observability-system", HarnessRefs{}, []tcase{
			{name: "clusterrole_impersonate", want: not("cluster_role_verb")},
			{name: "clusterrole_wildcard", want: not("cluster_role_verb")},
			{name: "clusterrole_pinned"},
		})
	})
}

func TestClusterRoleVerbException(t *testing.T) {
	const exact = `{apiGroups: [networking.k8s.io], resources: [ingresses/status], verbs: ["*"]}`
	cases := []struct {
		name, role, rules string
		want              want
	}{
		{"exact entry", "istiod-clusterrole-istio-system", "[" + exact + "]", pass()},
		{"exact entry with read rules", "istiod-clusterrole-istio-system", `[{apiGroups: [""], resources: [secrets], verbs: [get]}, ` + exact + "]", pass()},
		{"second verb", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io], resources: [ingresses/status], verbs: ["*", bind]}]`, not("cluster_role_verb")},
		{"second resource", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io], resources: [ingresses/status, ingresses], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"second group", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io, ""], resources: [ingresses/status], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"other resource", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io], resources: [ingresses], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"other group", "istiod-clusterrole-istio-system", `[{apiGroups: [extensions], resources: [ingresses/status], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"other verb", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io], resources: [ingresses/status], verbs: [impersonate]}]`, not("cluster_role_verb")},
		{"non resource", "istiod-clusterrole-istio-system", `[{apiGroups: [networking.k8s.io], resources: [ingresses/status], nonResourceURLs: ["*"], verbs: ["*"]}]`, not("cluster_role_verb")},
		{"another role", "otel-collector", "[" + exact + "]", not("cluster_role_verb")},
		{"one rule wide, one exact", "istiod-clusterrole-istio-system", `[` + exact + `, {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]`, not("cluster_role_verb")},
	}
	for _, role := range []string{"cell", "cp"} {
		for _, tc := range cases {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				expect(t, checkOne(t, role, "istiod", decodeOne(t, clusterRole(tc.role, tc.rules))), tc.want, "")
			})
		}
	}
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "istiod", HarnessRefs{}, []tcase{
			{name: "clusterrole_istiod_exception"},
			{name: "clusterrole_istiod_second_verb", want: not("cluster_role_verb")},
			{name: "clusterrole_istiod_second_resource", want: not("cluster_role_verb")},
			{name: "clusterrole_other_exception_name", want: not("cluster_role_verb")},
		})
	})
}

func TestNamespaceNeedsDefaultDeny(t *testing.T) {
	ns := decodeOne(t, "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: apps-demo\n  labels: {istio-injection: enabled}\n")
	deny := func(t *testing.T, doc string) []Object {
		return []Object{decodeOne(t, doc)}
	}
	np := func(name, namespace, spec string) string {
		return fmt.Sprintf("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: %s, namespace: %s}\nspec: %s\n", name, namespace, spec)
	}
	shape := "{podSelector: {}, policyTypes: [Ingress, Egress]}"
	t.Run("none", func(t *testing.T) {
		expect(t, checkOne(t, "cell", "namespaces", ns), not("namespace_default_deny"), "")
		expect(t, checkOne(t, "cp", "namespaces", ns), not("namespace_default_deny"), "")
	})
	t.Run("another component of the set", func(t *testing.T) {
		c := newTestChecker(t, "cell", HarnessRefs{})
		c.AddDefaultDenies(DefaultDenyNamespaces(deny(t, np("default-deny", "apps-demo", shape))))
		if err := c.Check(context.Background(), "namespaces", []Object{ns}); err != nil {
			t.Fatalf("a default-deny in another component of the set: %v", err)
		}
		other := decodeOne(t, strings.Replace("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: apps-demo\n", "apps-demo", "istio-egress", 1))
		expect(t, c.Check(context.Background(), "namespaces", []Object{other}), not("namespace_default_deny"), "")
	})
	t.Run("the same component", func(t *testing.T) {
		c := newTestChecker(t, "cell", HarnessRefs{})
		objs := []Object{ns, decodeOne(t, np("default-deny", "apps-demo", shape))}
		if err := c.Check(context.Background(), "namespaces", objs); err != nil {
			t.Fatalf("a default-deny in the same component: %v", err)
		}
	})
	t.Run("harness policy", func(t *testing.T) {
		h := HarnessRefs{NetworkPolicies: []ObjectRef{{"apps-demo", "default-deny"}}}
		if err := newTestChecker(t, "cell", h).Check(context.Background(), "namespaces", []Object{ns}); err != nil {
			t.Fatalf("a harness default-deny: %v", err)
		}
		h = HarnessRefs{NetworkPolicies: []ObjectRef{{"apps-demo", "other"}, {"argocd", "default-deny"}}}
		expect(t, newTestChecker(t, "cell", h).Check(context.Background(), "namespaces", []Object{ns}), not("namespace_default_deny"), "")
	})
	t.Run("shape", func(t *testing.T) {
		for name, spec := range map[string]string{
			"ingress only": "{podSelector: {}, policyTypes: [Ingress]}",
			"egress only":  "{podSelector: {}, policyTypes: [Egress]}",
			"no types":     "{podSelector: {}}",
			"selector":     "{podSelector: {matchLabels: {app: a}}, policyTypes: [Ingress, Egress]}",
			"expression":   "{podSelector: {matchExpressions: [{key: a, operator: Exists}]}, policyTypes: [Ingress, Egress]}",
			"ingress rule": "{podSelector: {}, policyTypes: [Ingress, Egress], ingress: [{}]}",
			"egress rule":  "{podSelector: {}, policyTypes: [Ingress, Egress], egress: [{to: [{podSelector: {}}]}]}",
			"no spec":      "{}",
		} {
			if got := DefaultDenyNamespaces(deny(t, np("default-deny", "apps-demo", spec))); len(got) != 0 {
				t.Errorf("%s: DefaultDenyNamespaces = %v", name, got)
			}
		}
		for name, spec := range map[string]string{
			"plain":        shape,
			"empty rules":  "{podSelector: {}, policyTypes: [Egress, Ingress], ingress: [], egress: []}",
			"empty labels": "{podSelector: {matchLabels: {}}, policyTypes: [Ingress, Egress]}",
		} {
			if got := DefaultDenyNamespaces(deny(t, np("default-deny", "apps-demo", spec))); len(got) != 1 || got[0] != "apps-demo" {
				t.Errorf("%s: DefaultDenyNamespaces = %v", name, got)
			}
		}
		if got := DefaultDenyNamespaces(deny(t, np("other", "apps-demo", shape))); len(got) != 0 {
			t.Errorf("a policy that is not called default-deny counts: %v", got)
		}
	})
	t.Run("fixtures", func(t *testing.T) {
		runCases(t, "cell", "platform", "namespaces", HarnessRefs{}, []tcase{
			{name: "namespace_no_default_deny", noDeny: true, want: not("namespace_default_deny")},
			{name: "namespace_no_default_deny"},
			{name: "namespace_kube_system", noDeny: true, want: not("namespace")},
		})
	})
}
