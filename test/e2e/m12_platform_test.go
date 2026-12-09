//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const (
	// m12PlatformCell is the cluster that the platform set probes go to.
	m12PlatformCell = "dev-cell-2"
	// m12PlatformComponent is the platform component that holds the listed ClusterRoles, ClusterRoleBindings and webhook configurations of istiod.
	m12PlatformComponent = "istiod"
)

// m12RestoreTarget records the last good root of the target in build/gate/m12-sets before any probe set is signed, and registers the restore in
// t.Cleanup: a signed publish of the hydrated set, which takes a version above every probe set. The breadcrumb goes only after the restore ends
// applied or already_applied, so a restore that fails leaves it for gate:m12:repair.
func m12RestoreTarget(t *testing.T, target string) {
	t.Helper()
	line := m12SetsLine(target, m8State(t, target).Root.Digest)
	added := m10Mark(t, "m12-sets", line)
	t.Cleanup(func() {
		m8WaitNoOpen(t, target)
		res, err := m8PublishHydrated(t, target)
		if err != nil {
			t.Errorf("restore the hydrated set of %s: %v. Run: mise run gate:m12:repair", target, err)
			return
		}
		if res["outcome"] != op.OutcomeApplied && res["outcome"] != op.OutcomeAlreadyApplied {
			t.Errorf("restore of %s ended %v. Run: mise run gate:m12:repair", target, res)
			return
		}
		m8DeleteProbeObjects(t, target)
		if added {
			m10Unmark(t, "m12-sets", line)
		}
	})
}

// m12Live returns the live object of the kind and the name in objs, and stops the test when the bundle holds none.
func m12Live(t *testing.T, objs []map[string]any, kind, name string) map[string]any {
	t.Helper()
	for _, o := range objs {
		meta, _ := o["metadata"].(map[string]any)
		if o["kind"] == kind && meta["name"] == name {
			return o
		}
	}
	t.Fatalf("the live bundle %s of %s holds no %s %s, and the probe edits it", m12PlatformComponent, m12PlatformCell, kind, name)
	return nil
}

const (
	m12NewBinding = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: m12-probe-binding
  labels:
    cell.poc.internal/e2e: "true"
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: ServiceAccount
    name: default
    namespace: apps-demo
`
	m12NewWebhook = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: m12-probe-webhook
  labels:
    cell.poc.internal/e2e: "true"
webhooks:
  - name: m12-probe.example.invalid
    clientConfig:
      service:
        name: istiod
        namespace: istio-system
        path: /validate
    admissionReviewVersions: [v1]
    sideEffects: None
`
)

// m12PlatformCases are the probes of the platform allow-list. Each one is the live bundle istiod with one object added or changed.
func m12PlatformCases() []m8Refusal {
	platform := func(name, detail string, c m8Refusal) m8Refusal {
		c.name, c.component, c.reason, c.detail = name, m12PlatformComponent, op.ReasonComponentNotAllowed, detail
		return c
	}
	return []m8Refusal{
		platform("new_binding", "cluster_object", m8Refusal{manifests: []byte(m12NewBinding)}),
		platform("rebound", "cluster_binding", m8Refusal{edit: func(t *testing.T, objs []map[string]any) map[string]any {
			o := m12Live(t, objs, "ClusterRoleBinding", "istiod-clusterrole-istio-system")
			subjects, _ := o["subjects"].([]any)
			o["subjects"] = append(subjects, map[string]any{"kind": "ServiceAccount", "name": "default", "namespace": m8PlatformNS})
			return o
		}}),
		platform("new_webhook", "cluster_object", m8Refusal{manifests: []byte(m12NewWebhook)}),
		platform("webhook_url", "webhook_target", m8Refusal{edit: func(t *testing.T, objs []map[string]any) map[string]any {
			o := m12Live(t, objs, "ValidatingWebhookConfiguration", "istio-validator-istio-system")
			hooks, _ := o["webhooks"].([]any)
			if len(hooks) == 0 {
				t.Fatal("the live webhook istio-validator-istio-system holds no webhook")
			}
			for _, h := range hooks {
				if hm, ok := h.(map[string]any); ok {
					hm["clientConfig"] = map[string]any{"url": "https://m12-probe.example.invalid/validate"}
				}
			}
			return o
		}}),
		platform("wide_role", "cluster_role_verb", m8Refusal{edit: func(t *testing.T, objs []map[string]any) map[string]any {
			o := m12Live(t, objs, "ClusterRole", "istio-reader-clusterrole-istio-system")
			rules, _ := o["rules"].([]any)
			o["rules"] = append(rules, map[string]any{"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}})
			return o
		}}),
	}
}

// m12MovedBundle holds the objects of the probe new_binding, for a bundle that no signed set names.
func m12MovedBundle() []byte {
	return []byte(strings.Replace(m12NewBinding, "m12-probe-binding", "m12-moved-binding", 1))
}

// TestM12PlatformSetRefused, in dev-cell-2 (gate check 3): sets that carry one cluster-scoped probe each, signed and approved by POC_APPROVER, end
// refused with the detail of the platform allow-list, and the root, the components and every Application stay as they were. A Namespace with no
// default-deny in any component fails with namespace_default_deny. A bundle that holds the objects of new_binding and sits in the store of the cell with
// no signed set behind it, as a moved root tag would put it there, fails at the sync of Argo CD with the AppProject or platform-cluster-objects in
// the message (verify row 4). The test catches an allow-list that checks the kind and not the name, the subjects, the target or the verbs.
func TestM12PlatformSetRefused(t *testing.T) {
	m10Need(t)
	const target = m12PlatformCell
	m12RestoreTarget(t, target)
	addr, store := m8ForwardStore(t, target)
	live := m8LiveSet(t, target)
	if m8LiveDigest(live, m12PlatformComponent) == "" {
		t.Fatalf("%s runs no bundle %s", target, m12PlatformComponent)
	}
	m8RunRefusals(t, target, addr, live, m12PlatformCases())

	t.Run("namespace_default_deny", func(t *testing.T) {
		run := randomHex(t, 4)
		ns := map[string]any{
			"apiVersion": "v1", "kind": "Namespace",
			"metadata": map[string]any{
				"name":   m12Prefix + "nodeny-" + run,
				"labels": map[string]any{testNamespaceLabel: "true", "istio-injection": "disabled", podSecurityLabel: "restricted"},
			},
		}
		const component = "namespaces"
		objs := m8Objects(t, m8LiveManifests(t, target, component, m8LiveDigest(live, component)))
		m8Annotate(ns, "cell.poc.internal/e2e-run", "m12-"+run)
		digest := m8PushBundle(t, target, component, m8Render(t, append(objs, ns)))
		before := m8Snapshot(t, target)
		_, tb := m8Offer(t, target, m8WithDigest(live, component, 0, "", digest), m8RefusalWait)
		m8WantResult(t, tb.Result, op.OutcomeRefused, op.ReasonComponentNotAllowed, "namespace_default_deny")
		m8RequireSame(t, before, m8Snapshot(t, target))
		if got := m8StoreHead(t, addr, "bundles/"+component, digest); got != 404 {
			t.Errorf("HEAD of %s in the store of %s gives %d, want 404", digest, target, got)
		}
	})

	t.Run("moved_tag", func(t *testing.T) {
		const name, binding = "m12-moved-tag", "m12-moved-binding"
		digest := m8PushTo(t, store, "bundles/"+name, m12MovedBundle())
		t.Cleanup(func() {
			if _, err := kubectl(t, target, "", "delete", "clusterrolebinding", binding, "--ignore-not-found"); err != nil {
				t.Errorf("delete the ClusterRoleBinding %s of %s: %v", binding, target, err)
			}
		})
		m8CreateApplication(t, target, name, "cell", name, digest, "default")
		var text string
		waitFor(t, fmt.Sprintf("the Application %s of %s to report a refusal of the AppProject or of platform-cluster-objects", name, target), 3*time.Minute,
			func() (bool, string) {
				text = m8ApplicationText(t, target, name)
				if strings.Contains(text, "not permitted in project") || strings.Contains(text, "platform-cluster-objects") {
					return true, ""
				}
				return false, "no refusal text yet"
			})
		switch {
		case strings.Contains(text, "not permitted in project"):
			t.Logf("verify row 4: the AppProject of %s refused the sync", target)
		default:
			t.Logf("verify row 4: the policy platform-cluster-objects refused the sync of %s", target)
		}
		if got := m8ClusterResourceVersion(t, target, "clusterrolebinding", binding); got != "" {
			t.Errorf("the ClusterRoleBinding %s exists in %s with the resource version %s, want none", binding, target, got)
		}
	})
}
