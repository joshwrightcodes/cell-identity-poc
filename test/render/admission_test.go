package render

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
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

// cellsEnvValue reads KEY="value" from cells/<file>.env.
func cellsEnvValue(t *testing.T, file, key string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "cells", file+".env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(v, `"`)
		}
	}
	t.Fatalf("cells/%s.env sets no %s", file, key)
	return ""
}

// expectedAdmission is the output of bundlectl admission for the role, keyed like objectsIn.
func expectedAdmission(t *testing.T, cluster, role string) map[string]object {
	t.Helper()
	rules, err := admission.Load()
	if err != nil {
		t.Fatal(err)
	}
	cell, local := "", ""
	if role == admission.RoleCell {
		cell = cellsEnvValue(t, "dev-cp", "SPIRE_CELL_SUBJECTS")
	} else {
		local = cellsEnvValue(t, cluster, "SPIRE_LOCAL_WORKLOADS")
	}
	subjects, err := admission.ParseSubjects(cell, local)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := admission.Render(rules, admission.Inputs{Role: role, Cluster: cluster, Subjects: subjects})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]object{}
	for _, d := range docs {
		out[objName(object(d))] = object(d)
	}
	return out
}

var admissionNamespaces = []string{"default", "kube-public", "kube-node-lease", "kube-system", "local-path-storage"}

// TestAdmissionRenderEachRole: each cluster gets the policies and bindings of its role, seven for cell and cp and six for open, and the default-deny policies.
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
			want := 7
			if role == admission.RoleOpen {
				want = 6
			}
			if policies != want || bindings != want {
				t.Errorf("%s (role %s) has %d policies and %d bindings, want %d each: %v", cluster, role, policies, bindings, want, keysOfObjects(objs))
			}
			for key, want := range expectedAdmission(t, cluster, role) {
				got := objs[key]
				if got == nil {
					t.Errorf("%s: the render has no %s", cluster, key)
					continue
				}
				if jsonOf(t, got) != jsonOf(t, want) {
					t.Errorf("%s: %s differs from the output of bundlectl admission for role %s", cluster, key, role)
				}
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
func policyText(t *testing.T, objs map[string]object, kind string) string {
	var b strings.Builder
	for key, o := range objs {
		if strings.HasPrefix(key, kind+" ") {
			fmt.Fprint(&b, jsonOf(t, o))
		}
	}
	return b.String()
}

// TestAdmissionRenderSubjectsFromEnv: role cell reads SPIRE_CELL_SUBJECTS of cells/<SPIRE_SERVER_CLUSTER>.env, and roles cp and open read
// SPIRE_LOCAL_WORKLOADS of the cluster.
func TestAdmissionRenderSubjectsFromEnv(t *testing.T) {
	t.Parallel()
	t.Run("role cell takes the subjects of the server cluster", func(t *testing.T) {
		t.Parallel()
		text := policyText(t, mustRenderAdmission(t, "dev-cell-1"), "ValidatingAdmissionPolicy")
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
		text := policyText(t, mustRenderAdmission(t, "dev-cp", "SPIRE_LOCAL_WORKLOADS=zz/probe=probe-system/probe-account"), "ValidatingAdmissionPolicy")
		if !strings.Contains(text, "probe-account") {
			t.Errorf("the policies of dev-cp do not follow SPIRE_LOCAL_WORKLOADS")
		}
	})
	t.Run("role open takes the local workloads", func(t *testing.T) {
		t.Parallel()
		text := policyText(t, mustRenderAdmission(t, "management", "SPIRE_LOCAL_WORKLOADS=zz/probe=probe-system/probe-account"), "ValidatingAdmissionPolicy")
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
			if n != 7 {
				t.Errorf("found %d bindings, want 7", n)
			}
		})
	}
}

// flow is one rule of a NetworkPolicy: the exact JSON of its peers, and its ports in order.
type flow struct{ peers, ports string }

func flowsOf(t *testing.T, objs map[string]object, key, direction, peerKey string) []flow {
	t.Helper()
	var out []flow
	for _, rule := range get[[]any](t, objs[key], "spec", direction) {
		out = append(out, flow{jsonOf(t, lookupOr(rule, peerKey)), jsonOf(t, lookupOr(rule, "ports"))})
	}
	return out
}

func ipBlocks(t *testing.T, cidrs ...string) string {
	t.Helper()
	var peers []any
	for _, c := range cidrs {
		peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": c}})
	}
	return jsonOf(t, peers)
}

func portsOf(t *testing.T, ports ...any) string {
	t.Helper()
	var out []any
	for i := 0; i < len(ports); i += 2 {
		out = append(out, map[string]any{"protocol": ports[i], "port": ports[i+1]})
	}
	return jsonOf(t, out)
}

func policyTypes(t *testing.T, objs map[string]object, key string) string {
	t.Helper()
	return jsonOf(t, get[[]any](t, objs[key], "spec", "policyTypes"))
}

// TestKubeSystemDefaultDenyFlows: flows N49 to N52 of the policies of kube-system and local-path-storage, with the exact peers, ports and policy types.
func TestKubeSystemDefaultDenyFlows(t *testing.T) {
	t.Parallel()
	objs := mustRenderAdmission(t, "dev-cell-1", "NODE_IPS=172.18.0.4 172.18.0.5", "API_SERVER_IPS=172.18.0.4", "NODE_DNS_UDP_PORT=49560", "NODE_DNS_TCP_PORT=38155")
	t.Run("the NetworkPolicies are exactly seven", func(t *testing.T) {
		var got []string
		for key := range objs {
			if strings.HasPrefix(key, "NetworkPolicy ") {
				got = append(got, key)
			}
		}
		slices.Sort(got)
		want := []string{"NetworkPolicy default/default-deny", "NetworkPolicy kube-node-lease/default-deny", "NetworkPolicy kube-public/default-deny",
			"NetworkPolicy kube-system/coredns", "NetworkPolicy kube-system/default-deny", "NetworkPolicy local-path-storage/default-deny",
			"NetworkPolicy local-path-storage/local-path-provisioner"}
		if !slices.Equal(got, want) {
			t.Errorf("NetworkPolicies are %q, want %q", got, want)
		}
	})
	deny := objs["NetworkPolicy kube-system/default-deny"]
	if deny == nil || policyTypes(t, objs, "NetworkPolicy kube-system/default-deny") != jsonOf(t, []any{"Ingress", "Egress"}) {
		t.Errorf("kube-system/default-deny is %v, want Ingress and Egress, no rule", deny)
	}
	wantSelector := jsonOf(t, map[string]any{"matchExpressions": []any{
		map[string]any{"key": "tier", "operator": "DoesNotExist"},
		map[string]any{"key": "k8s-app", "operator": "NotIn", "values": []any{"kube-proxy"}}}})
	if got := jsonOf(t, get[map[string]any](t, deny, "spec", "podSelector")); got != wantSelector {
		t.Errorf("kube-system/default-deny selects %s, want %s", got, wantSelector)
	}
	for _, ns := range []string{"default", "kube-public", "kube-node-lease", "local-path-storage"} {
		if got := jsonOf(t, get[map[string]any](t, objs["NetworkPolicy "+ns+"/default-deny"], "spec", "podSelector")); got != "{}" {
			t.Errorf("%s/default-deny selects %s, want every pod", ns, got)
		}
	}
	if _, ok := lookup(deny, "spec", "ingress"); ok {
		t.Errorf("kube-system/default-deny holds an ingress rule")
	}
	if _, ok := lookup(deny, "spec", "egress"); ok {
		t.Errorf("kube-system/default-deny holds an egress rule")
	}
	key := "NetworkPolicy kube-system/coredns"
	if sel := jsonOf(t, get[map[string]any](t, objs[key], "spec", "podSelector")); sel != jsonOf(t, map[string]any{"matchLabels": map[string]any{"k8s-app": "kube-dns"}}) {
		t.Errorf("coredns selects %s, want k8s-app=kube-dns", sel)
	}
	if got := policyTypes(t, objs, key); got != jsonOf(t, []any{"Ingress", "Egress"}) {
		t.Errorf("coredns policy types are %s, want Ingress and Egress", got)
	}
	t.Run("N49 and N52 ingress", func(t *testing.T) {
		want := []flow{
			{jsonOf(t, []any{map[string]any{"namespaceSelector": map[string]any{}}}), portsOf(t, "UDP", 53, "TCP", 53)},
			{ipBlocks(t, "172.18.0.4/32", "172.18.0.5/32"), portsOf(t, "TCP", 8080, "TCP", 8181)},
		}
		if got := flowsOf(t, objs, key, "ingress", "from"); !slices.Equal(got, want) {
			t.Errorf("ingress rules are %q, want %q", got, want)
		}
	})
	t.Run("N50 and N51 egress", func(t *testing.T) {
		want := []flow{
			{ipBlocks(t, "192.168.5.2/32"), portsOf(t, "UDP", 53, "TCP", 53)},
			{ipBlocks(t, "127.0.0.11/32"), portsOf(t, "UDP", 49560, "TCP", 38155)},
			{ipBlocks(t, "172.18.0.4/32"), portsOf(t, "TCP", 6443)},
		}
		if got := flowsOf(t, objs, key, "egress", "to"); !slices.Equal(got, want) {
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
		want := []flow{{ipBlocks(t, "172.18.0.4/32"), portsOf(t, "TCP", 6443)}}
		if got := flowsOf(t, objs, pkey, "egress", "to"); !slices.Equal(got, want) {
			t.Errorf("provisioner egress is %q, want %q", got, want)
		}
		if got := policyTypes(t, objs, pkey); got != jsonOf(t, []any{"Egress"}) {
			t.Errorf("provisioner policy types are %s, want Egress", got)
		}
		if _, ok := lookup(objs[pkey], "spec", "ingress"); ok {
			t.Errorf("provisioner policy holds an ingress rule")
		}
	})
}

// TestAdmissionRenderNamesMissingDnsPort: a facts.env with no DNS port stops the render with the key and the command that writes it.
func TestAdmissionRenderNamesMissingDnsPort(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"NODE_DNS_UDP_PORT", "NODE_DNS_TCP_PORT"} {
		r := renderScript(t, "admission", "/ko-app/stub", append([]string{"STUB_CELL=dev-cell-1"}, withoutFact(key)...)...)
		if r.err == nil || !strings.Contains(r.stderr, key+" is not set") || !strings.Contains(r.stderr, "mise run cell:up") {
			t.Errorf("%s: err %v, stderr %q, want the key and the command", key, r.err, r.stderr)
		}
	}
}

func withoutFact(key string) []string {
	var out []string
	for _, f := range bundleFacts {
		if !strings.HasPrefix(f, key+"=") {
			out = append(out, f)
		}
	}
	return append(out, key+"=")
}

// TestAdmissionRenderDnsPorts: the node DNS ports must be port numbers.
func TestAdmissionRenderDnsPorts(t *testing.T) {
	t.Parallel()
	for _, env := range []string{"NODE_DNS_UDP_PORT=", "NODE_DNS_UDP_PORT=0", "NODE_DNS_UDP_PORT=70000", "NODE_DNS_TCP_PORT=x", "NODE_DNS_TCP_PORT=1-2"} {
		if r := renderAdmission(t, "dev-cell-1", env); r.err == nil {
			t.Errorf("render succeeded with %s", env)
		}
	}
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
