package render

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func renderAdmission(t *testing.T, cluster string, env ...string) result {
	t.Helper()
	return renderScript(t, "admission", "/ko-app/stub", append(append([]string{"STUB_CELL=" + cluster}, bundleFacts...), env...)...)
}

func mustRenderAdmission(t *testing.T, cluster string, env ...string) map[string]object {
	t.Helper()
	r := renderAdmission(t, cluster, env...)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	return objectsIn(t, r.stdout)
}

var admissionNamespaces = []string{"default", "kube-public", "kube-node-lease", "kube-system", "local-path-storage"}

// TestAdmissionRenderEachRole: each cluster gets six policies and six bindings of its role, and the default-deny policies.
func TestAdmissionRenderEachRole(t *testing.T) {
	t.Parallel()
	for cluster, role := range roleOf {
		t.Run(cluster, func(t *testing.T) {
			t.Parallel()
			objs := mustRenderAdmission(t, cluster)
			var policies, bindings int
			for key := range objs {
				switch {
				case strings.HasPrefix(key, "ValidatingAdmissionPolicy "):
					policies++
				case strings.HasPrefix(key, "ValidatingAdmissionPolicyBinding "):
					bindings++
				}
			}
			if policies != 6 || bindings != 6 {
				t.Errorf("%s (role %s) has %d policies and %d bindings, want 6 and 6: %v", cluster, role, policies, bindings, keysOfObjects(objs))
			}
			for _, ns := range admissionNamespaces {
				if objs["NetworkPolicy "+ns+"/default-deny"] == nil {
					t.Errorf("%s has no default-deny in %s", cluster, ns)
				}
			}
			binding := objs["ValidatingAdmissionPolicyBinding namespace-default-deny"]
			if binding == nil {
				t.Fatalf("no binding namespace-default-deny in %v", keysOfObjects(objs))
			}
			if got := lookupOr(binding, "metadata", "labels", "cell.poc.internal/admission-stage"); got != "after-check" {
				t.Errorf("binding namespace-default-deny has stage label %v, want after-check", got)
			}
			for key, o := range objs {
				if strings.HasPrefix(key, "ValidatingAdmissionPolicyBinding ") && key != "ValidatingAdmissionPolicyBinding namespace-default-deny" {
					if got := lookupOr(o, "metadata", "labels", "cell.poc.internal/admission-stage"); got != nil {
						t.Errorf("%s has the stage label %v, want none", key, got)
					}
				}
			}
		})
	}
	t.Run("a cell without SPIRE_SERVER_CLUSTER", func(t *testing.T) {
		t.Parallel()
		r := renderAdmission(t, "dev-cell-1", "SPIRE_SERVER_CLUSTER=")
		if r.err == nil {
			t.Errorf("render succeeded, want a failure for a cell with no SPIRE_SERVER_CLUSTER")
		}
	})
	t.Run("a cell that names an unknown server cluster", func(t *testing.T) {
		t.Parallel()
		r := renderAdmission(t, "dev-cell-1", "SPIRE_SERVER_CLUSTER=nosuch")
		if r.err == nil || !strings.Contains(r.stderr, "cells/nosuch.env") {
			t.Errorf("err %v, stderr %q, want a failure that names cells/nosuch.env", r.err, r.stderr)
		}
	})
}

// policyText prints the objects of one kind as text, for a search of account names.
func policyText(objs map[string]object, kind string) string {
	var b strings.Builder
	for key, o := range objs {
		if strings.HasPrefix(key, kind+" ") {
			fmt.Fprint(&b, jsonOf2(o))
		}
	}
	return b.String()
}

func jsonOf2(o object) string { return fmt.Sprintf("%v", map[string]any(o)) }

// TestAdmissionRenderSubjectsFromEnv: role cell reads SPIRE_CELL_SUBJECTS of cells/<SPIRE_SERVER_CLUSTER>.env, and roles cp and open read
// SPIRE_LOCAL_WORKLOADS of the cluster.
func TestAdmissionRenderSubjectsFromEnv(t *testing.T) {
	t.Parallel()
	t.Run("role cell takes the subjects of the server cluster", func(t *testing.T) {
		t.Parallel()
		text := policyText(mustRenderAdmission(t, "dev-cell-1"), "ValidatingAdmissionPolicy")
		for _, want := range []string{"cell-identity-system", "celld", "argocd-agent", "otel-uplink", "mesh-view"} {
			if !strings.Contains(text, want) {
				t.Errorf("the policies of dev-cell-1 do not mention %q", want)
			}
		}
		if strings.Contains(text, "cell-gateway") {
			t.Errorf("the policies of dev-cell-1 mention cell-gateway, a local workload of dev-cp")
		}
	})
	t.Run("a cell env file does not hold the list", func(t *testing.T) {
		t.Parallel()
		for _, cell := range []string{"dev-cell-1", "dev-cell-2"} {
			b, err := os.ReadFile(filepath.Join("..", "..", "cells", cell+".env"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "SPIRE_CELL_SUBJECTS") {
				t.Errorf("cells/%s.env holds SPIRE_CELL_SUBJECTS", cell)
			}
		}
	})
	t.Run("role cp takes the local workloads", func(t *testing.T) {
		t.Parallel()
		text := policyText(mustRenderAdmission(t, "dev-cp", "SPIRE_LOCAL_WORKLOADS=zz/probe=probe-system/probe-account"), "ValidatingAdmissionPolicy")
		if !strings.Contains(text, "probe-account") {
			t.Errorf("the policies of dev-cp do not follow SPIRE_LOCAL_WORKLOADS")
		}
	})
	t.Run("role open takes the local workloads", func(t *testing.T) {
		t.Parallel()
		text := policyText(mustRenderAdmission(t, "management", "SPIRE_LOCAL_WORKLOADS=zz/probe=probe-system/probe-account"), "ValidatingAdmissionPolicy")
		if !strings.Contains(text, "probe-account") {
			t.Errorf("the policies of management do not follow SPIRE_LOCAL_WORKLOADS")
		}
	})
	t.Run("role cp with no local workload fails", func(t *testing.T) {
		t.Parallel()
		if r := renderAdmission(t, "dev-cp", "SPIRE_LOCAL_WORKLOADS="); r.err == nil {
			t.Errorf("render succeeded with an empty SPIRE_LOCAL_WORKLOADS")
		}
	})
}

// TestAdmissionRenderWarnOnly: ADMISSION_WARN_ONLY=1 binds with Warn, and the default is Deny.
func TestAdmissionRenderWarnOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{{"default", nil, "[Deny]"}, {"set to 1", []string{"ADMISSION_WARN_ONLY=1"}, "[Warn]"}, {"set to 0", []string{"ADMISSION_WARN_ONLY=0"}, "[Deny]"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			objs := mustRenderAdmission(t, "dev-cell-1", tc.env...)
			n := 0
			for key, o := range objs {
				if !strings.HasPrefix(key, "ValidatingAdmissionPolicyBinding ") {
					continue
				}
				n++
				if got := fmt.Sprint(get[[]any](t, o, "spec", "validationActions")); got != tc.want {
					t.Errorf("%s has validationActions %s, want %s", key, got, tc.want)
				}
			}
			if n != 6 {
				t.Errorf("found %d bindings, want 6", n)
			}
		})
	}
}

// flowRules prints the rules of a policy direction as "<peers> <protocol/port list>".
func flowRules(t *testing.T, objs map[string]object, key, direction, peerKey string) []string {
	t.Helper()
	var out []string
	for _, rule := range get[[]any](t, objs[key], "spec", direction) {
		var ports []string
		for _, p := range get[[]any](t, rule, "ports") {
			ports = append(ports, fmt.Sprintf("%v/%v", get[string](t, p, "protocol"), get[float64](t, p, "port")))
		}
		peers := "any"
		if ps := get[[]any](t, rule, peerKey); len(ps) > 0 {
			if _, ok := lookup(ps[0], "ipBlock"); ok {
				peers = peerList(t, rule, peerKey)
			}
		}
		out = append(out, peers+" "+strings.Join(ports, ","))
	}
	return out
}

// TestKubeSystemDefaultDenyFlows: flows N49 to N52 of the policies of kube-system and local-path-storage, with the exact peers.
func TestKubeSystemDefaultDenyFlows(t *testing.T) {
	t.Parallel()
	objs := mustRenderAdmission(t, "dev-cell-1", "NODE_IPS=172.18.0.4 172.18.0.5", "API_SERVER_IPS=172.18.0.4")
	deny := objs["NetworkPolicy kube-system/default-deny"]
	if deny == nil || len(get[[]any](t, deny, "spec", "policyTypes")) != 2 || len(get[map[string]any](t, deny, "spec", "podSelector")) != 0 {
		t.Errorf("kube-system/default-deny is %v, want every pod, Ingress and Egress, no rule", deny)
	}
	if _, ok := lookup(deny, "spec", "ingress"); ok {
		t.Errorf("kube-system/default-deny holds an ingress rule")
	}
	if _, ok := lookup(deny, "spec", "egress"); ok {
		t.Errorf("kube-system/default-deny holds an egress rule")
	}
	key := "NetworkPolicy kube-system/coredns"
	if sel := get[string](t, objs[key], "spec", "podSelector", "matchLabels", "k8s-app"); sel != "kube-dns" {
		t.Errorf("coredns selects k8s-app=%s, want kube-dns", sel)
	}
	t.Run("N49 and N52 ingress", func(t *testing.T) {
		want := []string{"any TCP/53,UDP/53", "172.18.0.4/32,172.18.0.5/32 TCP/8080,TCP/8181"}
		got := flowRules(t, objs, key, "ingress", "from")
		for i := range got {
			got[i] = sortPorts(got[i])
		}
		if !slices.Equal(got, want) && !slices.Equal(got, []string{"any UDP/53,TCP/53", want[1]}) {
			t.Errorf("ingress rules are %q, want %q", got, want)
		}
	})
	t.Run("N50 and N51 egress", func(t *testing.T) {
		want := []string{"192.168.5.2/32 TCP/53,UDP/53", "172.18.0.4/32 TCP/6443"}
		got := flowRules(t, objs, key, "egress", "to")
		for i := range got {
			got[i] = sortPorts(got[i])
		}
		if !slices.Equal(got, want) {
			t.Errorf("egress rules are %q, want %q", got, want)
		}
	})
	t.Run("no rule for 9153", func(t *testing.T) {
		if strings.Contains(fmt.Sprint(objs[key]), "9153") {
			t.Errorf("coredns has a rule for port 9153")
		}
	})
	t.Run("N51 of the provisioner", func(t *testing.T) {
		pkey := "NetworkPolicy local-path-storage/local-path-provisioner"
		got := flowRules(t, objs, pkey, "egress", "to")
		if !slices.Equal(got, []string{"172.18.0.4/32 TCP/6443"}) {
			t.Errorf("provisioner egress is %q, want the API server on 6443", got)
		}
		if _, ok := lookup(objs[pkey], "spec", "ingress"); ok {
			t.Errorf("provisioner policy holds an ingress rule")
		}
	})
}

func sortPorts(s string) string {
	peers, ports, _ := strings.Cut(s, " ")
	list := strings.Split(ports, ",")
	slices.Sort(list)
	return peers + " " + strings.Join(list, ",")
}

// TestAdmissionHarnessLabel: every object carries the harness label admission.
func TestAdmissionHarnessLabel(t *testing.T) {
	t.Parallel()
	for cluster := range roleOf {
		objs := mustRenderAdmission(t, cluster)
		if len(objs) == 0 {
			t.Fatalf("%s renders no object", cluster)
		}
		for key, o := range objs {
			if got := lookupOr(o, "metadata", "labels", "cell.poc.internal/harness"); got != "admission" {
				t.Errorf("%s %s has harness label %v, want admission", cluster, key, got)
			}
		}
	}
}
