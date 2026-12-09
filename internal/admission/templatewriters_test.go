package admission

import (
	"testing"
)

const (
	deploymentCtl = "system:serviceaccount:kube-system:deployment-controller"
	replicaSetCtl = "system:serviceaccount:kube-system:replicaset-controller"
)

func workloadObject(kind, name, ns, account, image string, owners ...map[string]any) map[string]any {
	tpl := map[string]any{"spec": map[string]any{"serviceAccountName": account, "containers": []any{map[string]any{"name": "c", "image": image}}}}
	meta := map[string]any{"name": name, "namespace": ns, "resourceVersion": "1"}
	if len(owners) > 0 {
		o := make([]any, len(owners))
		for i, v := range owners {
			o[i] = v
		}
		meta["ownerReferences"] = o
	}
	return map[string]any{"metadata": meta, "spec": map[string]any{"template": tpl}}
}

func workloadRequest(op, user, kind, ns, name string, old, obj map[string]any) request {
	return request{op: op, user: user, ns: ns, name: name, kind: kind, resource: kind + "s", object: obj, old: old}
}

func refusedBy(t *testing.T, p testPolicy, r request) []string {
	t.Helper()
	matched, refused := p.evaluate(t, r)
	if !matched {
		return nil
	}
	return refused
}

func TestPinnedTemplatesCameFromTrustedWriters(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		p := renderTest(t, role, false)["ValidatingAdmissionPolicy/identity-pods"]
		r, _ := Load()
		var pinned []Privileged
		for _, v := range r.Roles[role].Privileged {
			if len(v.Workloads) > 0 {
				pinned = append(pinned, v)
			}
		}
		if len(pinned) == 0 {
			t.Fatalf("role %s: no pinned workload", role)
		}
		for _, v := range pinned {
			w := v.Workloads[0]
			old := workloadObject(w.Kind, w.Name, v.Namespace, v.Account, "image:1")
			upd := workloadObject(w.Kind, w.Name, v.Namespace, v.Account, "image:2")
			id := role + " " + v.Namespace + "/" + w.Kind + "/" + w.Name
			for _, user := range []string{istiodUser, stranger, extSecrets, celldUser, "system:serviceaccount:istio-system:istio-reader-service-account", "system:serviceaccount:kube-system:generic-garbage-collector"} {
				if got := refusedBy(t, p, workloadRequest("UPDATE", user, w.Kind, v.Namespace, w.Name, old, upd)); len(got) == 0 {
					t.Errorf("%s: an image change by %s is admitted", id, user)
				}
			}
			for _, user := range []string{argocdController} {
				if got := refusedBy(t, p, workloadRequest("UPDATE", user, w.Kind, v.Namespace, w.Name, old, upd)); len(got) != 0 {
					t.Errorf("%s: an image change by %s is refused: %v", id, user, got)
				}
			}
			harness := request{op: "UPDATE", user: "kubernetes-admin", groups: []string{"kubeadm:cluster-admins"}, ns: v.Namespace, name: w.Name, kind: w.Kind, resource: w.Kind + "s", object: upd, old: old}
			if got := refusedBy(t, p, harness); len(got) != 0 {
				t.Errorf("%s: an image change by the harness is refused: %v", id, got)
			}
			meta := workloadObject(w.Kind, w.Name, v.Namespace, v.Account, "image:1")
			meta["metadata"].(map[string]any)["resourceVersion"] = "2"
			meta["metadata"].(map[string]any)["annotations"] = map[string]any{"deployment.kubernetes.io/revision": "3"}
			for _, user := range []string{deploymentCtl, stranger} {
				if got := refusedBy(t, p, workloadRequest("UPDATE", user, w.Kind, v.Namespace, w.Name, old, meta)); len(got) != 0 {
					t.Errorf("%s: an update of the metadata by %s is refused: %v", id, user, got)
				}
			}
		}
	}
}

func TestPinnedTemplateReplicaSetFromItsController(t *testing.T) {
	p := renderTest(t, RoleCell, false)["ValidatingAdmissionPolicy/identity-pods"]
	owner := map[string]any{"kind": "Deployment", "name": "coredns", "apiVersion": "apps/v1"}
	rs := workloadObject("ReplicaSet", "coredns-abc", "kube-system", "coredns", "image:1", owner)
	if got := refusedBy(t, p, workloadRequest("CREATE", deploymentCtl, "ReplicaSet", "kube-system", "coredns-abc", nil, rs)); len(got) != 0 {
		t.Errorf("the deployment controller is refused: %v", got)
	}
	if got := refusedBy(t, p, workloadRequest("CREATE", istiodUser, "ReplicaSet", "kube-system", "coredns-abc", nil, rs)); len(got) == 0 {
		t.Error("istiod creates a ReplicaSet of coredns")
	}
	if got := refusedBy(t, p, workloadRequest("CREATE", stranger, "ReplicaSet", "kube-system", "coredns-abc", nil, rs)); len(got) == 0 {
		t.Error("a stranger creates a ReplicaSet of coredns")
	}
}

func TestIstiodWritesOnlyGatewayDeployments(t *testing.T) {
	gateway := map[string]any{"kind": "Gateway", "name": "egress", "apiVersion": "gateway.networking.k8s.io/v1"}
	fake := map[string]any{"kind": "Gateway", "name": "egress", "apiVersion": "example.com/v1"}
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		p := renderTest(t, role, false)["ValidatingAdmissionPolicy/identity-pods"]
		dep := func(ns, account string, owners ...map[string]any) map[string]any {
			return workloadObject("Deployment", "egress-istio", ns, account, "image:1", owners...)
		}
		cases := []struct {
			name   string
			ns     string
			kind   string
			obj    map[string]any
			refuse bool
		}{
			{"gateway deployment in a free namespace", "istio-egress", "Deployment", dep("istio-egress", "egress-istio", gateway), false},
			{"deployment without an owner", "istio-egress", "Deployment", dep("istio-egress", "egress-istio"), true},
			{"deployment of another owner group", "istio-egress", "Deployment", dep("istio-egress", "egress-istio", fake), true},
			{"gateway deployment in kube-system", "kube-system", "Deployment", dep("kube-system", "egress-istio", gateway), true},
			{"gateway deployment in istio-system", "istio-system", "Deployment", dep("istio-system", "egress-istio", gateway), true},
			{"gateway deployment in argocd", "argocd", "Deployment", dep("argocd", "egress-istio", gateway), true},
			{"gateway deployment in local-path-storage", "local-path-storage", "Deployment", dep("local-path-storage", "egress-istio", gateway), true},
			{"daemon set with a gateway owner", "istio-egress", "DaemonSet", workloadObject("DaemonSet", "egress-istio", "istio-egress", "egress-istio", "image:1", gateway), true},
		}
		for _, c := range cases {
			for _, op := range []string{"CREATE", "UPDATE"} {
				old := c.obj
				if op == "CREATE" {
					old = nil
				}
				got := refusedBy(t, p, workloadRequest(op, istiodUser, c.kind, c.ns, "egress-istio", old, c.obj))
				if (len(got) > 0) != c.refuse {
					t.Errorf("role %s: %s %s: refused = %v, want %v (%v)", role, op, c.name, len(got) > 0, c.refuse, got)
				}
			}
		}
	}
}

func TestIstiodGatewayRuleLeavesOtherWritersAlone(t *testing.T) {
	p := renderTest(t, RoleCell, false)["ValidatingAdmissionPolicy/identity-pods"]
	obj := workloadObject("Deployment", "plain", "apps-demo", "default", "image:1")
	if got := refusedBy(t, p, workloadRequest("CREATE", stranger, "Deployment", "apps-demo", "plain", nil, obj)); len(got) != 0 {
		t.Errorf("a stranger is refused a Deployment of a plain account: %v", got)
	}
}
