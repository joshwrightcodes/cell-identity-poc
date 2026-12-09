//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	m12IdentityCell = "dev-cell-1"
	m12SystemCell   = "dev-cell-2"
	m12CurlImage    = "docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"
	m12ProbeBox     = "c"
	m12SystemWait   = 2 * time.Minute
)

// m12CanI reports whether a user may do what args name, as kubectl auth can-i answers it.
func m12CanI(t *testing.T, cluster, user string, args ...string) bool {
	t.Helper()
	out, _ := kubectl(t, cluster, "", append(append([]string{"auth", "can-i"}, args...), "--as", user)...)
	switch got := strings.TrimSpace(out); got {
	case "yes":
		return true
	case "no":
		return false
	default:
		t.Fatalf("kubectl auth can-i %s as %s gave %q, want yes or no", strings.Join(args, " "), user, got)
		return false
	}
}

// m12Refused fails the test unless err is a refusal by the first policy or, where the request can match another, by one of the others.
func m12Refused(t *testing.T, err error, policies ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want a refusal by %s, got allowed", strings.Join(policies, " or "))
	}
	if refusedBy(err, policies[0], policies[0]+": ", policies[1:]...) == "" {
		t.Errorf("want a refusal by %s, got: %v", strings.Join(policies, " or "), err)
	}
}

func m12Rule(group, resource string, verbs ...string) map[string]any {
	return map[string]any{"apiGroups": []string{group}, "resources": []string{resource}, "verbs": verbs}
}

// m12ProbePod starts a pod in a new namespace of a cluster, as a new service account. The account holds the Role rules in cell-identity-system
// and the ClusterRole rules, where given. The pod has curl, and m12Inside sends requests from it.
func m12ProbePod(t *testing.T, cluster string, roleRules, clusterRules []map[string]any) (ns, pod string) {
	t.Helper()
	ns = m12Namespace(t, cluster)
	ensureDefaultDeny(t, cluster, ns, true)
	account := "p-" + randomHex(t, 4)
	if _, err := kubectl(t, cluster, "", "-n", ns, "create", "serviceaccount", account); err != nil {
		t.Fatal(err)
	}
	if roleRules != nil {
		tempRole(t, cluster, celldNamespace, ns, account, roleRules)
	}
	if clusterRules != nil {
		tempClusterRole(t, cluster, ns, account, clusterRules)
	}
	pod = "m12-" + randomHex(t, 4)
	obj := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": pod, "namespace": ns, "annotations": map[string]any{"sidecar.istio.io/inject": "false"}},
		"spec": map[string]any{
			"serviceAccountName": account, "automountServiceAccountToken": true,
			"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 100, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
			"containers": []any{map[string]any{
				"name": m12ProbeBox, "image": m12CurlImage, "command": []any{"sleep", "3600"},
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
					"capabilities": map[string]any{"drop": []any{"ALL"}},
				},
			}},
		},
	}
	if _, err := kubectl(t, cluster, m12JSON(t, obj), "create", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if _, err := kubectl(t, cluster, "", "-n", ns, "wait", "--for=condition=Ready", "pod/"+pod, "--timeout=180s"); err != nil {
		t.Fatal(err)
	}
	return ns, pod
}

// m12Inside sends a request from the probe pod to the API server, as the service account of the pod, or with the Authorization header of r when own is false.
// It returns nil for a 2xx reply, and the refusal otherwise.
func m12Inside(t *testing.T, cluster, ns, pod string, own bool, r m12Request) error {
	t.Helper()
	const script = `d=/var/run/secrets/kubernetes.io/serviceaccount; { [ "$1" = own ] && printf 'header = "Authorization: Bearer %s"\n' "$(cat $d/token)"; cat; } | curl -sS --max-time 20 --cacert $d/ca.crt -w '\n%{http_code}' -K -`
	mode := "other"
	if own {
		mode = "own"
	}
	out, err := kubectl(t, cluster, m12CurlConfig(r), "-n", ns, "exec", "-i", pod, "-c", m12ProbeBox, "--", "sh", "-c", script, "sh", mode)
	if err != nil {
		t.Fatalf("request %s %s from the probe pod %s/%s: %v", r.method, r.path, ns, pod, err)
	}
	return m12ParseReply(out)
}

func m12JSONRequest(t *testing.T, method, path string, body map[string]any) m12Request {
	t.Helper()
	return m12Request{method: method, path: path, contentType: "application/json", body: m12JSON(t, body)}
}

func m12Path(parts ...string) string { return "/" + strings.Join(parts, "/") }

// m12LiveCelld returns the one celld pod that is not ending.
func m12LiveCelld(t *testing.T, cell string) podInfo {
	t.Helper()
	pods := celldPods(t, cell)
	if len(pods) != 1 {
		t.Fatalf("want one celld pod in %s, got %d", cell, len(pods))
	}
	return pods[0]
}

func m12TokenRequest(boundPod, uid string) map[string]any {
	spec := map[string]any{"audiences": []any{"m12-probe"}, "expirationSeconds": 600}
	if boundPod != "" {
		spec["boundObjectRef"] = map[string]any{"apiVersion": "v1", "kind": "Pod", "name": boundPod, "uid": uid}
	}
	return map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": spec}
}

func TestM12PodAsCelld(t *testing.T) {
	cell := m12IdentityCell
	t.Run("rbac_still_allows", func(t *testing.T) {
		for _, user := range []string{m12IstiodUser, m12ArgoUser} {
			if !m12CanI(t, cell, user, "create", "deployments", "-n", celldNamespace) {
				t.Errorf("%s cannot create Deployments in %s, so the next rows would prove RBAC and not admission", user, celldNamespace)
			}
		}
	})
	create := func(t *testing.T, user string) error {
		name := "m12-" + randomHex(t, 4)
		t.Cleanup(func() {
			if _, err := kubectl(t, cell, "", "-n", celldNamespace, "delete", "deployment", name, "--ignore-not-found"); err != nil {
				t.Errorf("cleanup of Deployment %s: %v", name, err)
			}
		})
		obj := m12Object("Deployment", name, celldNamespace, m12PodSpec(celldAccount, nil))
		_, err := kubectl(t, cell, m12JSON(t, obj), append(asUser(user), "create", "-f", "-")...)
		return err
	}
	t.Run("istiod_refused", func(t *testing.T) { m12Refused(t, create(t, m12IstiodUser), "identity-pods") })
	t.Run("argocd_refused", func(t *testing.T) {
		err := create(t, m12ArgoUser)
		if err == nil {
			t.Fatal("want a refusal by bundles-spare-harness or identity-pods, got allowed")
		}
		if refusedBy(err, "bundles-spare-harness", "Argo CD may not ", "identity-pods") == "" {
			t.Errorf("want a refusal by bundles-spare-harness or identity-pods, got: %v", err)
		}
	})

	ns, pod := m12ProbePod(t, cell, []map[string]any{
		m12Rule("", "pods", "create"), m12Rule("apps", "deployments", "create"), m12Rule("batch", "jobs", "create"),
	}, nil)
	t.Run("probe_pod_refused", func(t *testing.T) {
		for _, c := range []struct{ kind, path string }{
			{"Pod", m12Path("api", "v1", "namespaces", celldNamespace, "pods")},
			{"Deployment", m12Path("apis", "apps", "v1", "namespaces", celldNamespace, "deployments")},
			{"Job", m12Path("apis", "batch", "v1", "namespaces", celldNamespace, "jobs")},
		} {
			t.Run(strings.ToLower(c.kind), func(t *testing.T) {
				body := m12Object(c.kind, "m12-"+randomHex(t, 4), celldNamespace, m12PodSpec(celldAccount, nil))
				m12Refused(t, m12Inside(t, cell, ns, pod, true, m12JSONRequest(t, "POST", c.path, body)), "identity-pods")
			})
		}
	})
	t.Run("harness_allowed", func(t *testing.T) {
		needProbeImage(t)
		res := runAttestProbe(t, probe{cell: cell, namespace: celldNamespace, account: celldAccount, variant: "good"})
		if !strings.HasPrefix(res.out, "issued:") {
			t.Errorf("the harness Job as %s printed %q, want issued:", celldAccount, res.out)
		}
	})
	t.Run("gc_revision_ownerreferences_allowed", func(t *testing.T) {
		for _, rev := range m12ListLive(t, cell, "get", "controllerrevisions", "-A", "-o", "json") {
			meta, _ := rev["metadata"].(map[string]any)
			revNs, _ := meta["namespace"].(string)
			if revNs != "istio-system" {
				continue
			}
			name, _ := meta["name"].(string)
			err := m12Patch(t, cell, m12As(m12GCUser), "controllerrevision", revNs, name, map[string]any{"metadata": map[string]any{"ownerReferences": nil}})
			if err != nil {
				t.Errorf("the garbage collector cannot clear ownerReferences of ControllerRevision %s/%s: %v", revNs, name, err)
			}
			return
		}
		t.Skip("no ControllerRevision in istio-system")
	})
	t.Run("gc_revision_changes_revision_refused", func(t *testing.T) {
		for _, rev := range m12ListLive(t, cell, "get", "controllerrevisions", "-A", "-o", "json") {
			meta, _ := rev["metadata"].(map[string]any)
			revNs, _ := meta["namespace"].(string)
			if revNs != "istio-system" {
				continue
			}
			name, _ := meta["name"].(string)
			n, _ := rev["revision"].(float64)
			err := m12Patch(t, cell, m12As(m12GCUser), "controllerrevision", revNs, name, map[string]any{"revision": int64(n) + 1})
			m12Refused(t, err, "identity-pods")
			return
		}
		t.Skip("no ControllerRevision in istio-system")
	})
}

func TestM12TokenPaths(t *testing.T) {
	cell := m12IdentityCell
	nodeName, err := kubectl(t, cell, "", "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
	if err != nil || strings.TrimSpace(nodeName) == "" {
		t.Fatalf("no node in %s: %v", cell, err)
	}
	nodeName = strings.TrimSpace(nodeName)
	ns, pod := m12ProbePod(t, cell, []map[string]any{
		m12Rule("", "serviceaccounts/token", "create"),
		m12Rule("", "secrets", "create"),
		m12Rule("", "pods/exec", "create", "get"),
		m12Rule("", "pods/portforward", "create", "get"),
		m12Rule("", "pods/ephemeralcontainers", "update", "patch"),
	}, []map[string]any{m12Rule("", "nodes/proxy", "get", "create")})
	celld := m12LiveCelld(t, cell).Metadata
	podPath := m12Path("api", "v1", "namespaces", celldNamespace, "pods", celld.Name)
	send := func(r m12Request) error { return m12Inside(t, cell, ns, pod, true, r) }

	t.Run("token_refused", func(t *testing.T) {
		path := m12Path("api", "v1", "namespaces", celldNamespace, "serviceaccounts", celldAccount, "token")
		m12Refused(t, send(m12JSONRequest(t, "POST", path, m12TokenRequest("", ""))), "identity-tokens")
	})
	t.Run("legacy_secret_refused", func(t *testing.T) {
		secret := map[string]any{
			"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
			"metadata": map[string]any{"name": "m12-" + randomHex(t, 4), "namespace": celldNamespace,
				"annotations": map[string]any{"kubernetes.io/service-account.name": celldAccount}},
		}
		path := m12Path("api", "v1", "namespaces", celldNamespace, "secrets")
		m12Refused(t, send(m12JSONRequest(t, "POST", path, secret)), "identity-tokens", "harness-writers")
	})
	t.Run("exec_refused", func(t *testing.T) {
		r := m12Request{method: "POST", path: podPath + "/exec?container=" + celldContainer + "&command=id&stdout=true&stderr=true"}
		m12Refused(t, send(r), "identity-connect")
	})
	t.Run("portforward_refused", func(t *testing.T) {
		m12Refused(t, send(m12Request{method: "POST", path: podPath + "/portforward?ports=8080"}), "identity-connect")
	})
	t.Run("ephemeral_refused", func(t *testing.T) {
		patch := map[string]any{"spec": map[string]any{"ephemeralContainers": []any{map[string]any{
			"name": "m12-debug", "image": m12PauseImage,
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []any{"ALL"}},
				"runAsNonRoot": true, "runAsUser": 65534, "seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
		}}}}
		r := m12JSONRequest(t, "PATCH", podPath+"/ephemeralcontainers", patch)
		r.contentType = "application/strategic-merge-patch+json"
		m12Refused(t, send(r), "identity-connect")
	})
	t.Run("node_proxy_refused", func(t *testing.T) {
		m12Refused(t, send(m12Request{method: "GET", path: m12Path("api", "v1", "nodes", nodeName, "proxy", "healthz")}), "identity-connect")
	})

	// celld passes RBAC through its own grant of serviceaccounts/token for the account celld, so that only admission answers.
	tokenURL := m12Path("api", "v1", "namespaces", celldNamespace, "serviceaccounts", celldAccount, "token") + "?dryRun=All"
	celldAsk := func(t *testing.T, body map[string]any, extra ...string) error {
		args := append(asUser(m12CelldUser), extra...)
		_, err := kubectl(t, cell, m12JSON(t, body), append(args, "create", "--raw", tokenURL, "-f", "-")...)
		return err
	}
	t.Run("unbound_own_token_refused", func(t *testing.T) {
		m12Refused(t, celldAsk(t, m12TokenRequest("", "")), "identity-tokens")
	})
	t.Run("own_token_renews", func(t *testing.T) {
		live := m12LiveCelld(t, cell).Metadata
		err := celldAsk(t, m12TokenRequest(live.Name, live.UID),
			"--as-user-extra", "authentication.kubernetes.io/pod-name="+live.Name, "--as-user-extra", "authentication.kubernetes.io/pod-uid="+live.UID)
		if err != nil {
			t.Errorf("a bound token request of %s for itself: %v", celldAccount, err)
		}
	})
	t.Run("kubelet_token_works", func(t *testing.T) {
		old := map[string]bool{}
		for _, p := range celldPods(t, cell) {
			old[p.Metadata.UID] = true
		}
		t.Cleanup(func() {
			_, err := kubectl(t, cell, "", "-n", celldNamespace, "patch", "deployment", celldDeployment, "--type=json",
				"-p", `[{"op":"remove","path":"/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt"}]`)
			if err != nil && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "NotFound") {
				t.Errorf("remove the restart annotation of %s: %v", celldDeployment, err)
				return
			}
			if _, err := kubectl(t, cell, "", "-n", celldNamespace, "rollout", "status", "deployment/"+celldDeployment, "--timeout=300s"); err != nil {
				t.Errorf("rollout of %s after the cleanup: %v", celldDeployment, err)
			}
		})
		if _, err := kubectl(t, cell, "", "-n", celldNamespace, "rollout", "restart", "deployment/"+celldDeployment); err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(t, cell, "", "-n", celldNamespace, "rollout", "status", "deployment/"+celldDeployment, "--timeout=300s"); err != nil {
			t.Fatal(err)
		}
		var fresh podInfo
		waitFor(t, "a new celld pod after the restart in "+cell, newPodWait, func() (bool, string) {
			for _, p := range celldPods(t, cell) {
				if !old[p.Metadata.UID] && p.Status.Phase == "Running" {
					fresh = p
					return true, ""
				}
			}
			return false, "no new Running pod"
		})
		waitCelldSVID(t, cell, fresh)
	})
}

func TestM12ControllerRole(t *testing.T) {
	cell := m12IdentityCell
	t.Run("removed_verbs", func(t *testing.T) {
		for _, args := range [][]string{
			{"impersonate", "users"}, {"impersonate", "groups"}, {"impersonate", "serviceaccounts"},
			{"escalate", "roles"}, {"escalate", "clusterroles"}, {"bind", "roles"}, {"bind", "clusterroles"},
		} {
			if m12CanI(t, cell, m12ArgoUser, args...) {
				t.Errorf("the Argo CD controller can %s", strings.Join(args, " "))
			}
		}
	})
	t.Run("own_guards", func(t *testing.T) {
		for _, name := range []string{"bundles-spare-harness", m12PolicyCelld} {
			if m12CanI(t, cell, m12ArgoUser, "delete", "validatingadmissionpolicies/"+name) {
				t.Errorf("the Argo CD controller can delete validatingadmissionpolicies/%s", name)
			}
		}
		if !m12CanI(t, cell, m12ArgoUser, "update", "validatingadmissionpolicies/argocd-cell-project") {
			t.Error("the Argo CD controller cannot update validatingadmissionpolicies/argocd-cell-project")
		}
	})
	t.Run("impersonation_refused", func(t *testing.T) {
		ns, pod := m12ProbePod(t, cell, nil, nil)
		token, err := kubectl(t, cell, "", "-n", "argocd", "create", "token", "argocd-application-controller", "--duration", "10m")
		if err != nil || strings.TrimSpace(token) == "" {
			t.Fatalf("the harness could not mint a token for the Argo CD controller: %v", err)
		}
		auth := "Authorization: Bearer " + strings.TrimSpace(token)
		list := m12Request{method: "GET", path: "/api/v1/namespaces", headers: []string{auth}}
		if err := m12Inside(t, cell, ns, pod, false, list); err != nil {
			t.Fatalf("the token of the Argo CD controller does not list namespaces: %v", err)
		}
		list.headers = append(list.headers, "Impersonate-User: kubernetes-admin", "Impersonate-Group: "+m12Masters)
		err = m12Inside(t, cell, ns, pod, false, list)
		if err == nil || !strings.Contains(err.Error(), "status 403") || !strings.Contains(err.Error(), m12ArgoUser) || !strings.Contains(err.Error(), "cannot impersonate") {
			t.Errorf("the controller impersonates kubernetes-admin: want a 403 that names the controller and cannot impersonate, got: %v", err)
		}
	})
}

type m12SystemPod struct {
	Metadata struct {
		Name              string  `json:"name"`
		UID               string  `json:"uid"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

func (p m12SystemPod) ready() bool {
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

func m12SystemPods(t *testing.T, cluster, ns, selector string) []m12SystemPod {
	t.Helper()
	out, err := kubectl(t, cluster, "", "-n", ns, "get", "pods", "-l", selector, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []m12SystemPod `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("decode the pods of %s in %s: %v", selector, ns, err)
	}
	return list.Items
}

func TestM12SystemPods(t *testing.T) {
	cell := m12SystemCell
	for _, c := range []struct {
		name, ns, selector string
		one                bool
	}{
		{"coredns", "kube-system", "k8s-app=kube-dns", false},
		{"istio_cni_node", "istio-system", "k8s-app=istio-cni-node", true},
		{"local_path_provisioner", "local-path-storage", "app=local-path-provisioner", false},
		{"kms_plugin_mirror_pod", "kube-system", "component=kms-plugin", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pods := m12SystemPods(t, cell, c.ns, c.selector)
			if len(pods) == 0 {
				t.Fatalf("no pod of %s in %s of %s", c.selector, c.ns, cell)
			}
			victims := pods
			if c.one {
				victims = pods[:1]
			}
			gone := map[string]bool{}
			for _, p := range victims {
				gone[p.Metadata.UID] = true
				if _, err := kubectl(t, cell, "", "-n", c.ns, "delete", "pod", p.Metadata.Name, "--wait=false"); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, c.name+" pods to come back Ready in "+cell, m12SystemWait, func() (bool, string) {
				cur := m12SystemPods(t, cell, c.ns, c.selector)
				if len(cur) != len(pods) {
					return false, fmt.Sprintf("%d pods, want %d", len(cur), len(pods))
				}
				for _, p := range cur {
					if gone[p.Metadata.UID] || p.Metadata.DeletionTimestamp != nil || !p.ready() {
						return false, fmt.Sprintf("pod %s is not a new Ready pod", p.Metadata.Name)
					}
				}
				return true, ""
			})
		})
	}
	t.Run("system_pods_restart", func(t *testing.T) {
		ns := m12Namespace(t, cell)
		claim := map[string]any{
			"apiVersion": "v1", "kind": "PersistentVolumeClaim",
			"metadata": map[string]any{"name": "data", "namespace": ns},
			"spec": map[string]any{"accessModes": []any{"ReadWriteOnce"},
				"resources": map[string]any{"requests": map[string]any{"storage": "10Mi"}}},
		}
		holder := m12Object("Pod", "m12-"+randomHex(t, 4), ns, m12PodSpec("", func(spec, c map[string]any) {
			spec["volumes"] = []any{map[string]any{"name": "d", "persistentVolumeClaim": map[string]any{"claimName": "data"}}}
			c["volumeMounts"] = []any{map[string]any{"name": "d", "mountPath": "/data"}}
		}))
		for _, obj := range []map[string]any{claim, holder} {
			if _, err := kubectl(t, cell, m12JSON(t, obj), "create", "-f", "-"); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, "the new PVC to bind in "+cell, m12SystemWait, func() (bool, string) {
			phase, err := kubectl(t, cell, "", "-n", ns, "get", "pvc", "data", "-o", "jsonpath={.status.phase}")
			return err == nil && phase == "Bound", phase
		})
		want := randomHex(t, 8)
		if _, err := kubectl(t, cell, "", "-n", ns, "create", "secret", "generic", "m12-secret", "--from-literal=k="+want); err != nil {
			t.Fatal(err)
		}
		enc, err := kubectl(t, cell, "", "-n", ns, "get", "secret", "m12-secret", "-o", "jsonpath={.data.k}")
		if err != nil {
			t.Fatal(err)
		}
		got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
		if err != nil || string(got) != want {
			t.Errorf("the new Secret reads back differently: %v", err)
		}
	})
}
