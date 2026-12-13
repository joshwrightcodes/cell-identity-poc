package bundle

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExpectedAppProjectSpec(t *testing.T) {
	p := DefaultPolicy()
	app, err := ExpectedAppProjectSpec("cell", "cell-app", p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(app)
	for _, frag := range []string{
		`"namespace":"apps-sample"`, `"kind":"Deployment"`, `"group":"apps"`, `"kind":"ConfigMap"`,
		`"name":"bundles-app-limits"`, `"name":"bundles-spare-harness"`, `oci://127.0.0.1:5000/bundles/*`,
	} {
		if !strings.Contains(string(b), frag) {
			t.Errorf("cell-app spec lacks %s: %s", frag, b)
		}
	}
	if strings.Contains(string(b), `"namespace":"argocd"`) || strings.Contains(string(b), `"namespace":"apps-demo"`) {
		t.Errorf("cell-app reaches argocd or apps-demo: %s", b)
	}
	plat, err := ExpectedAppProjectSpec("cell", "cell", p)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := plat["destinations"].([]any); len(d) != len(p.Classes["platform"].DestinationNamespaces) {
		t.Errorf("destinations = %v", plat["destinations"])
	}
	cp, err := ExpectedAppProjectSpec("cp", "cell", p)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := json.Marshal(cp)
	if strings.Contains(string(cb), "bundles-app-limits") || !strings.Contains(string(cb), "spire-system") {
		t.Errorf("cp spec = %s", cb)
	}
	for _, c := range [][2]string{{"cp", "cell-app"}, {"cell", "default"}, {"open", "cell"}, {"nope", "cell"}} {
		if _, err := ExpectedAppProjectSpec(c[0], c[1], p); err == nil {
			t.Errorf("%v has an expected spec", c)
		}
	}
}

// The specs are written out in full, so that a change to the function or to allow.json shows here.
// Each was checked by hand against the class table of the plan.
func TestExpectedAppProjectSpecGolden(t *testing.T) {
	golden := []struct{ role, project, spec string }{
		{"cell", "cell", `{"clusterResourceBlacklist":[{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"argocd-agent-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"celld-netpol-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"mesh-view-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"argocd-agent-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"celld-netpol-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"mesh-view-read"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-agent-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"bundles-app-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"celld-owner-restart-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"mesh-view-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"platform-cluster-objects"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-agent-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"bundles-app-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"celld-owner-restart-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"mesh-view-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"platform-cluster-objects"}],"clusterResourceWhitelist":[{"group":"","kind":"Namespace"},{"group":"apiextensions.k8s.io","kind":"CustomResourceDefinition"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"argocd-application-controller"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-cni"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-cni-repair-role"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-reader-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istiod-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istiod-gateway-controller-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"otel-collector"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"otel-collector-apiserver-metrics"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"argocd-application-controller"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"bundle-store-auth-delegator"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-cni"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-cni-repair-rolebinding"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-reader-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istiod-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istiod-gateway-controller-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"otel-collector"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"otel-collector-apiserver-metrics"},{"group":"admissionregistration.k8s.io","kind":"ValidatingWebhookConfiguration","name":"istio-validator-istio-system"},{"group":"admissionregistration.k8s.io","kind":"ValidatingWebhookConfiguration","name":"istiod-default-validator"},{"group":"admissionregistration.k8s.io","kind":"MutatingWebhookConfiguration","name":"istio-sidecar-injector"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-cell-project"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-secrets-allowed"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-cell-project"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-secrets-allowed"}],"destinations":[{"namespace":"argocd","server":"https://kubernetes.default.svc"},{"namespace":"cell-system","server":"https://kubernetes.default.svc"},{"namespace":"istio-system","server":"https://kubernetes.default.svc"},{"namespace":"istio-egress","server":"https://kubernetes.default.svc"},{"namespace":"observability-system","server":"https://kubernetes.default.svc"},{"namespace":"apps-demo","server":"https://kubernetes.default.svc"},{"namespace":"apps-sample","server":"https://kubernetes.default.svc"},{"namespace":"default","server":"https://kubernetes.default.svc"}],"namespaceResourceWhitelist":[{"group":"*","kind":"*"}],"sourceRepos":["oci://127.0.0.1:5000/bundles/*"]}`},
		{"cell", "cell-app", `{"clusterResourceBlacklist":[{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"argocd-agent-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"celld-netpol-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"mesh-view-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"argocd-agent-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"celld-netpol-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"mesh-view-read"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-agent-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"bundles-app-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"celld-owner-restart-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"mesh-view-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"platform-cluster-objects"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-agent-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"bundles-app-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"celld-owner-restart-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"mesh-view-read-only"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"platform-cluster-objects"}],"destinations":[{"namespace":"apps-sample","server":"https://kubernetes.default.svc"}],"namespaceResourceWhitelist":[{"group":"","kind":"ConfigMap"},{"group":"","kind":"Secret"},{"group":"","kind":"ServiceAccount"},{"group":"","kind":"Service"},{"group":"apps","kind":"Deployment"}],"sourceRepos":["oci://127.0.0.1:5000/bundles/*"]}`},
		{"cp", "cell", `{"clusterResourceBlacklist":[{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"envd-netpol-read"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"envd-netpol-read"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"platform-cluster-objects"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"bundles-spare-harness"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"exposure-limits"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"harness-writers"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-connect"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-pods"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"identity-tokens"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"namespace-default-deny"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"platform-cluster-objects"}],"clusterResourceWhitelist":[{"group":"","kind":"Namespace"},{"group":"apiextensions.k8s.io","kind":"CustomResourceDefinition"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"argocd-application-controller"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-cni"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-cni-repair-role"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istio-reader-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istiod-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"istiod-gateway-controller-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"otel-collector"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"otel-collector-apiserver-metrics"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"spire-server-psat"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"argocd-application-controller"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"bundle-store-auth-delegator"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-cni"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-cni-repair-rolebinding"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istio-reader-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istiod-clusterrole-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"istiod-gateway-controller-istio-system"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"otel-collector"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"otel-collector-apiserver-metrics"},{"group":"rbac.authorization.k8s.io","kind":"ClusterRoleBinding","name":"spire-server-psat"},{"group":"admissionregistration.k8s.io","kind":"ValidatingWebhookConfiguration","name":"istio-validator-istio-system"},{"group":"admissionregistration.k8s.io","kind":"ValidatingWebhookConfiguration","name":"istiod-default-validator"},{"group":"admissionregistration.k8s.io","kind":"MutatingWebhookConfiguration","name":"istio-sidecar-injector"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-cell-project"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicy","name":"argocd-secrets-allowed"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-cell-project"},{"group":"admissionregistration.k8s.io","kind":"ValidatingAdmissionPolicyBinding","name":"argocd-secrets-allowed"}],"destinations":[{"namespace":"argocd","server":"https://kubernetes.default.svc"},{"namespace":"cell-system","server":"https://kubernetes.default.svc"},{"namespace":"istio-system","server":"https://kubernetes.default.svc"},{"namespace":"istio-egress","server":"https://kubernetes.default.svc"},{"namespace":"observability-system","server":"https://kubernetes.default.svc"},{"namespace":"apps-demo","server":"https://kubernetes.default.svc"},{"namespace":"apps-sample","server":"https://kubernetes.default.svc"},{"namespace":"default","server":"https://kubernetes.default.svc"},{"namespace":"external-secrets","server":"https://kubernetes.default.svc"},{"namespace":"spire-system","server":"https://kubernetes.default.svc"},{"namespace":"relay-system","server":"https://kubernetes.default.svc"}],"namespaceResourceWhitelist":[{"group":"*","kind":"*"}],"sourceRepos":["oci://127.0.0.1:5000/bundles/*"]}`},
	}
	for _, g := range golden {
		spec, err := ExpectedAppProjectSpec(g.role, g.project, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != g.spec {
			t.Errorf("%s/%s spec changed:\n got %s\nwant %s", g.role, g.project, got, g.spec)
		}
	}
}

// TestExpectedAppProjectSpecOneClassPerProject checks that two classes of one role that name the same
// project give an error, not the spec of whichever class a map walk meets first.
func TestExpectedAppProjectSpecOneClassPerProject(t *testing.T) {
	raw, err := json.Marshal(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	wide := p.Classes["app"]
	wide.DestinationNamespaces = append([]string{"argocd"}, wide.DestinationNamespaces...)
	p.Classes["app-wide"] = wide
	p.Roles["cell"].Components["extra"] = "app-wide"
	for range 20 {
		if spec, err := ExpectedAppProjectSpec("cell", "cell-app", p); err == nil {
			t.Fatalf("two classes for project cell-app gave a spec: %v", spec["destinations"])
		}
	}
	if _, err := ExpectedAppProjectSpec("cell", "cell", p); err != nil {
		t.Fatalf("project cell has one class: %v", err)
	}
}

// TestAppProjectWhitelistNames checks that the whitelist of each platform AppProject names every
// listed cluster object, keeps a bare entry only for the kinds that have no named objects, and holds
// no name that allow.json lacks.
func TestAppProjectWhitelistNames(t *testing.T) {
	p := DefaultPolicy()
	for _, role := range []string{"cell", "cp"} {
		spec, err := ExpectedAppProjectSpec(role, "cell", p)
		if err != nil {
			t.Fatal(err)
		}
		white, _ := spec["clusterResourceWhitelist"].([]any)
		type entry struct{ group, kind, name string }
		got := map[entry]bool{}
		for _, e := range white {
			m := e.(map[string]any)
			n, _ := m["name"].(string)
			got[entry{m["group"].(string), m["kind"].(string), n}] = true
		}
		class := p.Classes[map[string]string{"cell": "platform", "cp": "cp-platform"}[role]]
		named := map[string]bool{}
		for _, o := range class.ClusterObjects {
			named[o.Kind] = true
			g := clusterGroups[o.Kind]
			if !got[entry{g, o.Kind, o.Name}] {
				t.Errorf("%s: the whitelist lacks %s %s", role, o.Kind, o.Name)
			}
			if got[entry{g, o.Kind, ""}] {
				t.Errorf("%s: the whitelist also holds every %s", role, o.Kind)
			}
			delete(got, entry{g, o.Kind, o.Name})
		}
		for e := range got {
			if named[e.kind] || e.name != "" {
				t.Errorf("%s: the whitelist holds %+v, which allow.json does not list", role, e)
			}
		}
		for _, k := range []string{"Namespace", "CustomResourceDefinition"} {
			found := false
			for e := range got {
				found = found || e.kind == k
			}
			if !found {
				t.Errorf("%s: the whitelist lost the kind %s", role, k)
			}
		}
	}
}
