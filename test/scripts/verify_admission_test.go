package scripts

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// admissionVerifyKubectl serves the reads of the checks of the least privilege policies from the files of STUB_DIR.
const admissionVerifyKubectl = `#!/usr/bin/env bash
args=" $* "
serve() { if [[ -f "$STUB_DIR/$1" ]]; then cat "$STUB_DIR/$1"; else echo '{"items":[]}'; fi; }
case "$args" in
  *" get validatingadmissionpolicybindings "*) [[ ! -f "$STUB_DIR/bindings.fail" ]] || { echo "refused" >&2; exit 1; }; serve bindings.json ;;
  *" get secrets "*) [[ ! -f "$STUB_DIR/secrets.fail" ]] || { echo "refused" >&2; exit 1; }; serve secrets.json ;;
  *" get namespaces "*) serve namespaces.json ;;
  *" get nodes "*) [[ ! -f "$STUB_DIR/nodes.fail" ]] || { echo "refused" >&2; exit 1; }; serve nodes.json ;;
  *" get networkpolicies -A "*) [[ ! -f "$STUB_DIR/netpol.fail" ]] || { echo "refused" >&2; exit 1; }; serve netpol.json ;;
  *" get clusterrolebindings "*) serve crb.json ;;
  *" get rolebindings -A "*) serve rb.json ;;
  *" get clusterroles "*) serve cr.json ;;
  *" get roles -A "*) serve roles.json ;;
  *" get services -A "*) serve svcs.json ;;
  *" get pods -A "*) [[ ! -f "$STUB_DIR/pods.fail" ]] || { echo "refused" >&2; exit 1; }; serve pods.json ;;
  *" get replicasets -A "*) serve rs.json ;;
  *" run "*) echo "${STUB_RUN_ERR:-}" >&2; exit 1 ;;
  *" auth can-i "*)
    verb="${5:-}"; res="${6:-}"
    case "$res" in
      uids.authentication.k8s.io) echo "Warning: the server doesn't have a resource type 'uids'" >&2 ;;
      clusterroles) echo "Warning: resource 'clusterroles' is not namespace scoped in group 'rbac.authorization.k8s.io'" >&2 ;;
    esac
    [[ " ${STUB_CAN_I_YES:-} " == *" $verb:$res "* ]] && echo yes || echo no ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// admissionVerifyDocker answers docker exec <node> nft -j list set inet kindnet-network-policies podips-v4 from STUB_DIR/nft.json.
const admissionVerifyDocker = `#!/usr/bin/env bash
case "$*" in
  "exec "*" nft -j list set inet kindnet-network-policies podips-v4")
    [[ ! -f "$STUB_DIR/docker.fail" ]] || { echo "Error response from daemon: No such container" >&2; exit 1; }
    echo "$2" >>"$STUB_DIR/docker.calls"
    if [[ -f "$STUB_DIR/nft.json" ]]; then cat "$STUB_DIR/nft.json"; else echo '{"nftables":[{"metainfo":{}},{"set":{"name":"podips-v4","elem":[]}}]}'; fi ;;
  *) echo "unexpected docker call: $*" >&2; exit 2 ;;
esac
`

// admissionVerifyMise answers mise run kms:encrypt -- status with STUB_ENCRYPTION_STATUS after a line of trace.
const admissionVerifyMise = `#!/usr/bin/env bash
case "$*" in
  "run kms:encrypt -- status --cluster management") [[ -z "${STUB_ENCRYPTION_FAIL:-}" ]] || exit 1; printf 'trace\n%s\n' "$STUB_ENCRYPTION_STATUS" ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

const admissionBindingsRender = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: alpha
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: namespace-default-deny
`

const bindingsAllDeny = `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}},{"metadata":{"name":"namespace-default-deny"},"spec":{"validationActions":["Deny","Audit"]}}]}`

// verifyRig is a directory with the files that the stub kubectl serves, and the render of admission.
type verifyRig struct {
	t   *testing.T
	dir string
	env []string
}

func newVerifyRig(t *testing.T) *verifyRig {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash")
	dir := t.TempDir()
	r := &verifyRig{t: t, dir: dir}
	r.write("bin/kubectl", admissionVerifyKubectl)
	r.write("bin/mise", admissionVerifyMise)
	r.write("bin/docker", admissionVerifyDocker)
	r.write("build/management/bundles/admission/manifests.yaml", admissionBindingsRender)
	r.write("stub/bindings.json", bindingsAllDeny)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}}]}`)
	r.write("stub/netpol.json", verifyDenyList("default"))
	r.write("stub/pods.json", `{"items":[]}`)
	r.write("stub/nodes.json", nodesJSON("management-control-plane", "172.18.0.4"))
	return r
}

func (r *verifyRig) write(name, body string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

// run sources the libraries as CELL=management (the role open) and runs the call. It returns the output and the exit error.
func (r *verifyRig) run(call string, env ...string) (string, error) {
	r.t.Helper()
	lib, _ := filepath.Abs("../../scripts/lib.sh")
	verifyLib, _ := filepath.Abs("../../scripts/verify-lib.sh")
	cmd := exec.Command("bash", "-c", `source "$1"; source "$2"; `+call, "_", lib, verifyLib)
	cmd.Env = append([]string{"PATH=" + filepath.Join(r.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"CELL=management", "POC_BUILD_ROOT=" + filepath.Join(r.dir, "build"), "STUB_DIR=" + filepath.Join(r.dir, "stub"),
		"POC_ENVRC_LOCAL=/dev/null"}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func verifyDenyList(ns string) string {
	return `{"items":[{"metadata":{"name":"default-deny","namespace":"` + ns + `"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}]}`
}

// expect fails the test unless the call fails and its output holds each text, or the call passes and want is empty.
func (r *verifyRig) expect(call string, want ...string) {
	r.t.Helper()
	out, err := r.run(call)
	if len(want) == 0 {
		if err != nil {
			r.t.Errorf("%s failed: %v\n%s", call, err, out)
		}
		return
	}
	if err == nil {
		r.t.Errorf("%s passed, want a failure that names %q:\n%s", call, want, out)
		return
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			r.t.Errorf("%s output lacks %q:\n%s", call, w, out)
		}
	}
}

func TestVerifyAdmissionBound(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_admission_bound")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}}]}`)
	r.expect("check_admission_bound", "binding namespace-default-deny is missing", "break glass", "second stage")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Warn"]}},{"metadata":{"name":"namespace-default-deny"},"spec":{"validationActions":["Deny"]}}]}`)
	r.expect("check_admission_bound", "binding alpha has the actions Warn")

	r.write("stub/bindings.fail", "")
	r.expect("check_admission_bound", "could not list the admission bindings")
}

func TestVerifyAdmissionWarnOnly(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_admission_warn_only")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny","Warn"]}}]}`)
	r.expect("check_admission_warn_only", "bindings alpha warn")
}

func TestVerifyDefaultDenyEverywhere(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_default_deny_everywhere")

	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}},{"metadata":{"name":"apps-demo"},"status":{"phase":"Active"}},{"metadata":{"name":"gone"},"status":{"phase":"Terminating"}}]}`)
	r.expect("check_default_deny_everywhere", "namespace apps-demo has no default-deny", "podSelector {}", "kube-system", "tier DoesNotExist", "k8s-app NotIn [kube-proxy]")
	if out, _ := r.run("check_default_deny_everywhere"); strings.Contains(out, "namespace gone") {
		t.Errorf("a namespace in deletion needs no default-deny:\n%s", out)
	}

	r.write("stub/netpol.json", `{"items":[{"metadata":{"name":"default-deny","namespace":"default"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}},
{"metadata":{"name":"default-deny","namespace":"apps-demo"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{}]}}]}`)
	r.expect("check_default_deny_everywhere", "namespace apps-demo has no default-deny")
}

func hostPod(ns, name, labels string) string {
	return `{"metadata":{"name":"` + name + `","namespace":"` + ns + `","labels":` + labels + `},"spec":{"hostNetwork":true}}`
}

func selectPolicy(ns, name, selector string) string {
	return `{"metadata":{"name":"` + name + `","namespace":"` + ns + `"},"spec":{"podSelector":` + selector + `,"policyTypes":["Ingress","Egress"]}}`
}

const kubeSystemExactSelector = `{"matchExpressions":[{"key":"tier","operator":"DoesNotExist"},{"key":"k8s-app","operator":"NotIn","values":["kube-proxy"]}]}`

func TestVerifyHostNetworkNotInPolicy(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	pods := func(items ...string) { r.write("stub/pods.json", `{"items":[`+strings.Join(items, ",")+`]}`) }
	policies := func(items ...string) { r.write("stub/netpol.json", `{"items":[`+strings.Join(items, ",")+`]}`) }
	plain := `{"metadata":{"name":"coredns-1","namespace":"kube-system","labels":{"k8s-app":"kube-dns"}},"spec":{}}`

	r.expect("check_hostnetwork_not_in_policy")

	policies(selectPolicy("kube-system", "default-deny", "{}"))
	pods(plain)
	r.expect("check_hostnetwork_not_in_policy")

	pods(plain, hostPod("kube-system", "etcd-x", `{"tier":"control-plane"}`))
	r.expect("check_hostnetwork_not_in_policy", "NetworkPolicy kube-system/default-deny selects the hostNetwork pod kube-system/etcd-x")

	policies(selectPolicy("kube-system", "default-deny", kubeSystemExactSelector))
	pods(plain,
		hostPod("kube-system", "etcd-x", `{"tier":"control-plane"}`),
		hostPod("kube-system", "kindnet-x", `{"tier":"node","app":"kindnet"}`),
		hostPod("kube-system", "kube-proxy-x", `{"k8s-app":"kube-proxy"}`))
	r.expect("check_hostnetwork_not_in_policy")

	pods(hostPod("kube-system", "bare-x", `{}`))
	r.expect("check_hostnetwork_not_in_policy", "NetworkPolicy kube-system/default-deny selects the hostNetwork pod kube-system/bare-x")
	pods(`{"metadata":{"name":"nolabels","namespace":"kube-system"},"spec":{"hostNetwork":true}}`)
	r.expect("check_hostnetwork_not_in_policy", "kube-system/nolabels")

	pods(hostPod("other", "far", `{}`), `{"metadata":{"name":"nothost","namespace":"kube-system","labels":{}},"spec":{"hostNetwork":false}}`)
	r.expect("check_hostnetwork_not_in_policy")

	pods(hostPod("kube-system", "web-x", `{"app":"web","tier":"node"}`))
	for _, c := range []struct{ selector, hit string }{
		{`{"matchLabels":{"app":"web"}}`, "kube-system/web-x"},
		{`{"matchLabels":{"app":"db"}}`, ""},
		{`{"matchExpressions":[{"key":"app","operator":"In","values":["web","db"]}]}`, "kube-system/web-x"},
		{`{"matchExpressions":[{"key":"app","operator":"In","values":["db"]}]}`, ""},
		{`{"matchExpressions":[{"key":"missing","operator":"NotIn","values":["x"]}]}`, "kube-system/web-x"},
		{`{"matchExpressions":[{"key":"app","operator":"NotIn","values":["web"]}]}`, ""},
		{`{"matchExpressions":[{"key":"tier","operator":"Exists"}]}`, "kube-system/web-x"},
		{`{"matchExpressions":[{"key":"nope","operator":"Exists"}]}`, ""},
		{`{"matchExpressions":[{"key":"tier","operator":"DoesNotExist"}]}`, ""},
		{`{"matchExpressions":[{"key":"nope","operator":"DoesNotExist"}]}`, "kube-system/web-x"},
		{`{"matchLabels":{"app":"web"},"matchExpressions":[{"key":"nope","operator":"Exists"}]}`, ""},
	} {
		policies(selectPolicy("kube-system", "p", c.selector))
		if c.hit == "" {
			r.expect("check_hostnetwork_not_in_policy")
		} else {
			r.expect("check_hostnetwork_not_in_policy", "NetworkPolicy kube-system/p selects the hostNetwork pod "+c.hit)
		}
	}

	policies(selectPolicy("default", "default-deny", "{}"))
	r.expect("check_hostnetwork_not_in_policy")

	policies(selectPolicy("kube-system", "p", "{}"))
	pods(hostPod("kube-system", "web-x", `{}`))
	r.write("stub/pods.fail", "")
	r.expect("check_hostnetwork_not_in_policy", "could not list the pods")
	os.Remove(filepath.Join(r.dir, "stub", "pods.fail"))
	r.write("stub/netpol.fail", "")
	r.expect("check_hostnetwork_not_in_policy", "could not list the NetworkPolicies")
	os.Remove(filepath.Join(r.dir, "stub", "netpol.fail"))

	filler := strings.Repeat("x", 600)
	policies(selectPolicy("kube-system", "p", `{"matchLabels":{"app":"web"}}`))
	r.write("stub/pods.json", bigItems(2500, func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"p%d","namespace":"apps","annotations":{"a":"%s"}},"spec":{"containers":[{"name":"c"}]}}`, i, filler)
	}))
	r.expect("check_hostnetwork_not_in_policy")

	r.write("stub/pods.json", bigItems(2500, func(i int) string {
		if i == 2499 {
			return fmt.Sprintf(`{"metadata":{"name":"last","namespace":"kube-system","labels":{"app":"web"},"annotations":{"a":"%s"}},"spec":{"hostNetwork":true}}`, filler)
		}
		return fmt.Sprintf(`{"metadata":{"name":"p%d","namespace":"apps","annotations":{"a":"%s"}},"spec":{"containers":[{"name":"c"}]}}`, i, filler)
	}))
	r.write("stub/netpol.json", bigItems(2500, func(i int) string {
		if i == 2499 {
			return selectPolicy("kube-system", "hit", `{"matchLabels":{"app":"web"}}`)
		}
		return fmt.Sprintf(`{"metadata":{"name":"other-%d","namespace":"default","annotations":{"a":"%s"}},"spec":{"podSelector":{}}}`, i, filler)
	}))
	if fi, err := os.Stat(filepath.Join(r.dir, "stub", "pods.json")); err != nil || fi.Size() < 1<<20 {
		t.Fatalf("the payload is too small: %v %v", fi, err)
	}
	r.expect("check_hostnetwork_not_in_policy", "NetworkPolicy kube-system/hit selects the hostNetwork pod kube-system/last")
}

func nodesJSON(nameAndIPs ...string) string {
	var items []string
	for i := 0; i+1 < len(nameAndIPs); i += 2 {
		items = append(items, `{"metadata":{"name":"`+nameAndIPs[i]+`"},"status":{"addresses":[{"type":"Hostname","address":"`+nameAndIPs[i]+`"},{"type":"InternalIP","address":"`+nameAndIPs[i+1]+`"}]}}`)
	}
	return `{"items":[` + strings.Join(items, ",") + `]}`
}

func nftSet(elems ...string) string {
	quoted := make([]string, len(elems))
	for i, e := range elems {
		quoted[i] = `"` + e + `"`
	}
	return `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"set":{"family":"inet","name":"podips-v4","table":"kindnet-network-policies","type":"ipv4_addr","elem":[` + strings.Join(quoted, ",") + `]}}]}`
}

func TestVerifyNodeIPNotInPodips(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/nodes.json", nodesJSON("management-control-plane", "172.18.0.4"))
	r.expect("check_node_ip_not_in_podips")

	r.write("stub/nft.json", nftSet("10.244.0.5", "10.244.0.7"))
	r.expect("check_node_ip_not_in_podips")

	r.write("stub/nft.json", nftSet("10.244.0.5", "172.18.0.4"))
	r.expect("check_node_ip_not_in_podips", "172.18.0.4", "management-control-plane", "podips-v4")

	r.write("stub/nft.json", `{"nftables":[{"set":{"name":"podips-v4","elem":[{"prefix":{"addr":"172.18.0.4","len":32}}]}}]}`)
	r.expect("check_node_ip_not_in_podips", "172.18.0.4")

	r.write("stub/nft.json", `{"nftables":[{"set":{"name":"podips-v4"}}]}`)
	r.expect("check_node_ip_not_in_podips")

	r.write("stub/nodes.json", nodesJSON("management-control-plane", "172.18.0.4", "management-worker", "172.18.0.5"))
	r.write("stub/nft.json", nftSet("172.18.0.5"))
	r.expect("check_node_ip_not_in_podips", "172.18.0.5")
	if calls, _ := os.ReadFile(filepath.Join(r.dir, "stub", "docker.calls")); !strings.Contains(string(calls), "management-worker") {
		t.Errorf("docker exec ran on %q, want each node", calls)
	}

	r.write("stub/docker.fail", "")
	r.expect("check_node_ip_not_in_podips", "could not read the set podips-v4", "management-control-plane")
	os.Remove(filepath.Join(r.dir, "stub", "docker.fail"))

	r.write("stub/nodes.fail", "")
	r.expect("check_node_ip_not_in_podips", "could not list the nodes")
	os.Remove(filepath.Join(r.dir, "stub", "nodes.fail"))

	r.write("stub/nodes.json", `{"items":[]}`)
	r.expect("check_node_ip_not_in_podips", "no nodes")
}

func TestVerifyDefaultDenyKubeSystemSelector(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"kube-system"},"status":{"phase":"Active"}},{"metadata":{"name":"default"},"status":{"phase":"Active"}}]}`)
	deny := func(ns, selector string) string { return selectPolicy(ns, "default-deny", selector) }
	r.write("stub/netpol.json", `{"items":[`+deny("kube-system", kubeSystemExactSelector)+`,`+deny("default", "{}")+`]}`)
	r.expect("check_default_deny_everywhere")

	r.write("stub/netpol.json", `{"items":[`+deny("kube-system", kubeSystemExactSelector)+`,`+deny("default", kubeSystemExactSelector)+`]}`)
	r.expect("check_default_deny_everywhere", "namespace default has no default-deny")

	changed := `{"matchExpressions":[{"key":"tier","operator":"DoesNotExist"},{"key":"k8s-app","operator":"NotIn","values":["kube-proxy","kube-dns"]}]}`
	r.write("stub/netpol.json", `{"items":[`+deny("kube-system", changed)+`,`+deny("default", "{}")+`]}`)
	r.expect("check_default_deny_everywhere", "namespace kube-system has no default-deny")

	r.write("stub/netpol.json", `{"items":[`+deny("kube-system", `{"matchLabels":{"a":"b"}}`)+`,`+deny("default", "{}")+`]}`)
	r.expect("check_default_deny_everywhere", "namespace kube-system has no default-deny")
}

func TestVerifyPrivilegedListed(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/cr.json", `{"items":[{"metadata":{"name":"power"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}]},
{"metadata":{"name":"reader"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}]}`)
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"reader-bind"},"roleRef":{"kind":"ClusterRole","name":"reader"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"viewer"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"builder"}]}]}`)
	r.expect("check_privileged_listed", "apps/builder holds a strong right through ClusterRoleBinding/power-bind")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"system:power","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"kube-system","name":"builder"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"argocd","name":"argocd-application-controller"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"mgmt-system","name":"mgmtd"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/rb.json", `{"items":[{"metadata":{"name":"wild","namespace":"apps"},"roleRef":{"kind":"Role","name":"all"},"subjects":[{"kind":"ServiceAccount","name":"runner"}]}]}`)
	r.write("stub/roles.json", `{"items":[{"metadata":{"name":"all","namespace":"apps"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`)
	r.write("stub/crb.json", `{"items":[]}`)
	r.expect("check_privileged_listed", "apps/runner holds a strong right through RoleBinding/apps/wild")

	r.write("stub/cr.json", `{"items":[{"metadata":{"name":"secrets"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}]}`)
	r.write("stub/rb.json", `{"items":[{"metadata":{"name":"s","namespace":"apps"},"roleRef":{"kind":"ClusterRole","name":"secrets"},"subjects":[{"kind":"ServiceAccount","name":"runner"}]}]}`)
	r.expect("check_privileged_listed")
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"s"},"roleRef":{"kind":"ClusterRole","name":"secrets"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"runner"}]}]}`)
	r.expect("check_privileged_listed", "apps/runner holds a strong right through ClusterRoleBinding/s")
}

func TestVerifyExposureListed(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"apps"}},{"metadata":{"name":"e2e-1","labels":{"cell.poc.internal/e2e":"true"}}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"mgmt-api","namespace":"mgmt-system"},"spec":{"type":"NodePort","ports":[{"nodePort":31446}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"mgmt-api","namespace":"mgmt-system"},"spec":{"type":"NodePort","ports":[{"nodePort":31999}]}}]}`)
	r.expect("check_exposure_listed", "Service mgmt-system/mgmt-api uses a node port that its entry does not list")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"extra","namespace":"apps"},"spec":{"type":"NodePort","ports":[{"nodePort":31001}]}}]}`)
	r.expect("check_exposure_listed", "Service apps/extra is a NodePort and the exposure list has no entry for it")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"lb","namespace":"apps"},"spec":{"type":"LoadBalancer"}},{"metadata":{"name":"ext","namespace":"apps"},"spec":{"type":"ClusterIP","externalIPs":["10.0.0.1"]}}]}`)
	r.expect("check_exposure_listed", "Service apps/lb is a LoadBalancer", "Service apps/ext sets externalIPs")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"extra","namespace":"e2e-1"},"spec":{"type":"NodePort","ports":[{"nodePort":31001}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[]}`)
	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"rogue-1","namespace":"apps"},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod apps/rogue-1 uses host fields")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"kp","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"kube-proxy","controller":true}]},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"kp","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"kube-proxy","controller":true}]},"spec":{"hostNetwork":true,"volumes":[{"name":"v","hostPath":{"path":"/etc/shadow"}}],"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod kube-system/kp mounts the host path /etc/shadow")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"hp","namespace":"apps"},"spec":{"hostPID":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod apps/hp uses hostPID or hostIPC")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"helper","namespace":"local-path-storage"},"spec":{"volumes":[{"name":"v","hostPath":{"path":"/var/local-path-provisioner/pvc-1"}}],"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"mirror","namespace":"kube-system","ownerReferences":[{"kind":"Node","name":"n"}]},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")
}

func TestVerifyControllerRoleNarrow(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	if out, err := r.run("check_controller_role_narrow"); err != nil {
		t.Errorf("a narrow controller failed, with the warnings of kubectl on standard error: %v\n%s", err, out)
	}
	for _, c := range []struct{ verb, res string }{
		{"impersonate", "users"}, {"impersonate", "groups"}, {"impersonate", "serviceaccounts"}, {"impersonate", "uids.authentication.k8s.io"},
		{"escalate", "clusterroles"}, {"escalate", "roles"}, {"bind", "clusterroles"}, {"bind", "roles"},
	} {
		out, err := r.run("check_controller_role_narrow", "STUB_CAN_I_YES="+c.verb+":"+c.res)
		if err == nil || !strings.Contains(out, "may "+c.verb+" "+c.res) {
			t.Errorf("a controller that may %s %s: err %v, output:\n%s", c.verb, c.res, err, out)
		}
	}
	out, err := r.run("check_controller_role_narrow", "STUB_CAN_I_YES=impersonate:uids")
	if err != nil {
		t.Errorf("the core resource uids is not asked, yet the check failed: %v\n%s", err, out)
	}
}

func TestVerifyEncryptionActive(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	for _, c := range []struct {
		name, status, fail string
		want               []string
	}{
		{"active", `{"key_id":"K1","plain":0,"by_key_id":{"K1":5},"plugin":true}`, "", nil},
		{"plain secrets", `{"key_id":"K1","plain":2,"by_key_id":{"K1":3},"plugin":true}`, "", []string{"plain Secrets 2"}},
		{"no plugin", `{"key_id":"","plain":0,"by_key_id":{},"plugin":false}`, "", []string{"not connected", "unknown"}},
		{"no JSON", `not json`, "", []string{"printed no JSON object"}},
		{"command fails", ``, "1", []string{"kms:encrypt -- status failed for management"}},
	} {
		env := []string{"STUB_ENCRYPTION_STATUS=" + c.status}
		if c.fail != "" {
			env = append(env, "STUB_ENCRYPTION_FAIL=1")
		}
		out, err := r.run("check_encryption_active", env...)
		if len(c.want) == 0 {
			if err != nil {
				t.Errorf("%s: failed: %v\n%s", c.name, err, out)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: passed, want a failure:\n%s", c.name, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", c.name, w, out)
			}
		}
	}
}

func TestVerifyStoreSettingsLegacyIsAWarningOnly(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	for _, c := range []struct {
		name, value string
		warn        bool
	}{
		{"unset", "", false},
		{"one block", `{"kind":"x"}`, true},
		{"one block for each cluster", `{"management":{"kind":"x"},"dev-cp":{"kind":"y"}}`, false},
	} {
		out, err := r.run("store_settings_legacy_warning", "POC_SECRET_STORE_PROVIDER="+c.value)
		if err != nil {
			t.Errorf("%s: the warning function failed, and a warning must not fail: %v\n%s", c.name, err, out)
		}
		if got := strings.Contains(out, "store_settings_legacy"); got != c.warn {
			t.Errorf("%s: warning printed %v, want %v:\n%s", c.name, got, c.warn, out)
		}
		if strings.Contains(out, `"kind"`) {
			t.Errorf("%s: the warning prints the value:\n%s", c.name, out)
		}
	}
}

func TestVerifyShShowsTheAdmissionChecks(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"check_admission_bound", "check_admission_warn_only", "check_no_bootstrap_token", "check_default_deny_everywhere", "check_hostnetwork_not_in_policy", "check_node_ip_not_in_podips", "check_privileged_listed",
		"check_exposure_listed", "check_controller_role_narrow", "check_encryption_active", "store_settings_legacy_warning", "check_harness_objects admission"} {
		if !strings.Contains(string(src), fn) {
			t.Errorf("scripts/verify.sh does not run %s", fn)
		}
	}
}

func TestAdmissionNamespacesCoverEveryOwnedNamespace(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("build/management/bundles/admission/manifests.yaml", `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: default
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: local-path-storage
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: local-path-provisioner
  namespace: local-path-storage
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: alpha
`)
	out, err := r.run("admission_namespaces")
	if err != nil {
		t.Fatalf("admission_namespaces failed: %v\n%s", err, out)
	}
	if got, want := strings.Fields(out), []string{"default", "kube-system", "local-path-storage"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("namespaces %v, want %v", got, want)
	}
}

// TestProbePodRefusalNamesNamespaceDefaultDeny: when the create of a probe pod fails with the client error text "no params found for policy binding",
// expect_dial_blocked prints that namespace-default-deny refused the pod and the repair. Any other error prints the error text only.
func TestProbePodRefusalNamesNamespaceDefaultDeny(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("build/images.env", "IMAGE_NETPROBE=localhost:5001/netprobe:test\n")
	verify, _ := filepath.Abs("../../scripts/verify.sh")
	call := `eval "$(sed -n '/^expect_dial_blocked()/,/^}/p' ` + verify + `)"; probe_records=/dev/null; max_first_block=1; expect_dial_blocked management apps 10.0.0.1:80`
	out, err := r.run(call, "STUB_RUN_ERR=Error from server (Invalid): admission webhook: ValidatingAdmissionPolicy 'namespace-default-deny' denied request: no params found for policy binding 'namespace-default-deny'")
	if err == nil {
		t.Fatalf("a refused probe pod passed:\n%s", out)
	}
	for _, want := range []string{"could not start a probe pod in management/apps", "no params found for policy binding", "namespace-default-deny refused the pod in management/apps", "HARNESS_ONLY=admission CELL=management mise run cell:up"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out, err = r.run(call, "STUB_RUN_ERR=Error from server (Forbidden): quota exceeded")
	if err == nil || !strings.Contains(out, "quota exceeded") || strings.Contains(out, "namespace-default-deny refused") {
		t.Errorf("another error: err %v, output:\n%s", err, out)
	}
}

// bigItems returns a JSON list of n items that each carry a filler annotation, so that the list passes the limit of arguments of one command.
func bigItems(n int, item func(i int) string) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = item(i)
	}
	return `{"items":[` + strings.Join(parts, ",") + `]}`
}

// TestVerifyChecksReadLargeListsThroughFiles: lists above 1 MiB must not pass through the argument list of jq (argument list too long), so each
// check that reads a live list still gives its answer.
func TestVerifyChecksReadLargeListsThroughFiles(t *testing.T) {
	t.Parallel()
	filler := strings.Repeat("x", 600)
	r := newVerifyRig(t)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}},{"metadata":{"name":"apps"},"status":{"phase":"Active"}}]}`)
	r.write("stub/netpol.json", bigItems(2500, func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"other-%d","namespace":"default","annotations":{"a":"%s"}},"spec":{"podSelector":{}}}`, i, filler)
	}))
	if fi, err := os.Stat(filepath.Join(r.dir, "stub", "netpol.json")); err != nil || fi.Size() < 1<<20 {
		t.Fatalf("the payload is too small: %v %v", fi, err)
	}
	r.expect("check_default_deny_everywhere", "namespace default has no default-deny", "namespace apps has no default-deny")

	r.write("stub/pods.json", bigItems(2500, func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"p%d","namespace":"apps","annotations":{"a":"%s"}},"spec":{"containers":[{"name":"c"}]}}`, i, filler)
	}))
	r.write("stub/rs.json", bigItems(2500, func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"rs%d","namespace":"apps","annotations":{"a":"%s"}}}`, i, filler)
	}))
	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"extra","namespace":"apps"},"spec":{"type":"NodePort","ports":[{"nodePort":31001}]}}]}`)
	r.expect("check_exposure_listed", "Service apps/extra is a NodePort")
	r.write("stub/svcs.json", `{"items":[]}`)
	r.expect("check_exposure_listed")

	r.write("stub/cr.json", bigItems(2500, func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"role%d","annotations":{"a":"%s"}},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]}`, i, filler)
	}))
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"role7"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"viewer"}]}]}`)
	r.expect("check_privileged_listed")
	r.write("stub/cr.json", bigItems(2500, func(i int) string {
		verbs := `["get"]`
		if i == 7 {
			verbs = `["*"]`
		}
		return fmt.Sprintf(`{"metadata":{"name":"role%d","annotations":{"a":"%s"}},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":%s}]}`, i, filler, verbs)
	}))
	r.expect("check_privileged_listed", "apps/viewer holds a strong right through ClusterRoleBinding/b")
}

// TestVerifyPrivilegedListedBootstrapAndGroups: a binding that the bootstrap policy labels rbac-defaults is skipped, a binding with another label or
// none is not, whatever its name, and a Group subject of service accounts is a finding.
func TestVerifyPrivilegedListedBootstrapAndGroups(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/cr.json", `{"items":[{"metadata":{"name":"power"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}]}]}`)
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"cluster-admin-ish","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"kube-system","name":"builder"}]}]}`)
	r.expect("check_privileged_listed")
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"cluster-admin-ish","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"kube-system","name":"builder"},{"kind":"ServiceAccount","namespace":"apps","name":"forged"}]}]}`)
	r.expect("check_privileged_listed", "apps/forged holds a strong right through ClusterRoleBinding/cluster-admin-ish")
	r.write("stub/crb.json", `{"items":[]}`)
	r.write("stub/rb.json", `{"items":[{"metadata":{"name":"forged","namespace":"apps","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","name":"builder"}]}]}`)
	r.expect("check_privileged_listed", "apps/builder holds a strong right through RoleBinding/apps/forged")
	r.write("stub/rb.json", `{"items":[]}`)
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"system:sneaky"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"builder"}]}]}`)
	r.expect("check_privileged_listed", "apps/builder holds a strong right through ClusterRoleBinding/system:sneaky")
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"grp"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"Group","name":"system:serviceaccounts:apps"}]}]}`)
	r.expect("check_privileged_listed", "group system:serviceaccounts:apps holds a strong right through ClusterRoleBinding/grp")
}

func TestVerifyNoBootstrapToken(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_no_bootstrap_token")
	r.write("stub/secrets.json", `{"items":[{"metadata":{"name":"bootstrap-token-abcdef"},"type":"bootstrap.kubernetes.io/token"}]}`)
	r.expect("check_no_bootstrap_token", "bootstrap-token-abcdef", "mise run hostsvc -- up --only management")
	r.write("stub/secrets.json", `{"items":[]}`)
	r.write("stub/secrets.fail", "")
	r.expect("check_no_bootstrap_token", "could not list the bootstrap token Secrets")
}

func TestVerifyRunsTheBootstrapTokenRowForEveryAdmissionCluster(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `check "Namespace kube-system holds no bootstrap token Secret of kubeadm" check_no_bootstrap_token`) {
		t.Error("scripts/verify.sh has no row for the bootstrap token")
	}
}
