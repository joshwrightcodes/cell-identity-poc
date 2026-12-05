package scripts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readdressDocker answers docker inspect of a node container with the address in stub/ip-<cluster> (default: management 172.18.0.2, dev-cp 172.18.0.3,
// dev-cell-1 172.18.0.5, dev-cell-2 172.18.0.6, rogue 172.18.0.9), and the registry mirror with 172.18.0.7.
const readdressDocker = `#!/usr/bin/env bash
echo "docker $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
if [[ "$1 $2" == "container inspect" ]]; then echo 172.18.0.7; exit 0; fi
[[ "$1" == inspect ]] || { echo "unexpected docker call: $*" >&2; exit 2; }
name="${*: -1}"
cell="${name%-control-plane}"
if [[ -f "$d/ip-$cell" ]]; then cat "$d/ip-$cell"; exit 0; fi
case "$cell" in
  management) echo 172.18.0.2 ;;
  dev-cp) echo 172.18.0.3 ;;
  dev-cell-1) echo 172.18.0.5 ;;
  dev-cell-2) echo 172.18.0.6 ;;
  *) echo 172.18.0.9 ;;
esac
`

// readdressKubectl answers the NetworkPolicies of a cluster with stub/np-<cluster> (default none), and keeps what an apply reads in stub/applied-<cluster>.
const readdressKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
ctx="" prev=""
for a in "$@"; do
  [[ "$prev" == --context ]] && ctx="${a#kind-}"
  prev="$a"
done
case " $* " in
  *" get networkpolicy -A -o json "*) cat "$d/np-$ctx" 2>/dev/null || echo '{"items":[]}' ;;
  *" apply "*) cat >"$d/applied-$ctx" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// readdressMise logs each call with CELL.
const readdressMise = `#!/usr/bin/env bash
echo "mise $* CELL=${CELL:-}" >>"$STUB_DIR/calls"
case "$1 $2" in
  "run images"|"run cell:up"|"run cell:link") ;;
  "run harness:status") [[ ! -e "$STUB_DIR/status-fail" ]] || exit 1; echo '{"cluster":"management","ok":true}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// readdressFacts logs the call. readdressHydrate logs it with HYDRATE_ONLY and HARNESS_ONLY, and writes a bundle with a NetworkPolicy and a Deployment.
const (
	readdressFacts   = "#!/usr/bin/env bash\necho \"facts CELL=${CELL:-}\" >>\"$STUB_DIR/calls\"\n"
	readdressHydrate = `#!/usr/bin/env bash
echo "hydrate CELL=${CELL:-} only=${HYDRATE_ONLY:-} harness=${HARNESS_ONLY:-}" >>"$STUB_DIR/calls"
mkdir -p "$POC_BUILD_ROOT/$CELL/bundles/network-policy" "$POC_BUILD_ROOT/$CELL/bundles/istiod"
printf 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-one\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: keep-out\n' >"$POC_BUILD_ROOT/$CELL/bundles/network-policy/manifests.yaml"
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: keep-out-too\n' >"$POC_BUILD_ROOT/$CELL/bundles/istiod/manifests.yaml"
`
)

// newReaddressRig is an m9Rig with the stubs that readdress.sh calls. scripts/lib.sh of the rig has a harness_apply that only logs. facts.env of each
// cluster holds the default address, and the image stamp is newer than the code.
func newReaddressRig(t *testing.T) *m9Rig {
	t.Helper()
	r := newM9Rig(t)
	for name, body := range map[string]string{"docker": readdressDocker, "kubectl": readdressKubectl, "mise": readdressMise, "oras": "#!/usr/bin/env bash\nexit 0\n"} {
		r.write("bin/"+name, body)
	}
	r.write("scripts/facts.sh", readdressFacts)
	r.write("scripts/hydrate.sh", readdressHydrate)
	lib := r.read("scripts/lib.sh") + "\nharness_apply() { echo \"harness_apply $CELL $1\" >>\"$STUB_DIR/calls\"; }\n"
	r.write("scripts/lib.sh", lib)
	for c, ip := range map[string]string{"management": "172.18.0.2", "dev-cp": "172.18.0.3", "dev-cell-1": "172.18.0.5", "dev-cell-2": "172.18.0.6"} {
		r.write("build/"+c+"/facts.env", "NODE_IPS='"+ip+"'\n")
	}
	r.write("build/images.stamp", "")
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(r.root, "build/images.stamp"), future, future); err != nil {
		t.Fatal(err)
	}
	return r
}

// np is a NetworkPolicies list with one policy, ns/name, whose rules name the addresses as /32 blocks.
func np(ns, name string, ips ...string) string {
	var peers []map[string]any
	for _, ip := range ips {
		peers = append(peers, map[string]any{"ipBlock": map[string]string{"cidr": ip + "/32"}})
	}
	b, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
		"metadata": map[string]string{"namespace": ns, "name": name},
		"spec":     map[string]any{"egress": []any{map[string]any{"to": peers}}},
	}}})
	return string(b)
}

// checkOut runs readdress.sh --check and decodes its one JSON line.
func checkOut(t *testing.T, r *m9Rig, args ...string) (map[string]any, int) {
	t.Helper()
	out, errOut, code := r.run("readdress.sh", nil, append([]string{"--check"}, args...)...)
	if strings.TrimSpace(out) == "" {
		t.Fatalf("no output, exit %d, stderr %s", code, errOut)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil {
		t.Fatalf("not one JSON line: %q (%v)", out, err)
	}
	return m, code
}

// TestReaddressCheckFindsMove: management took a new address, and rogue took the old one. A policy of dev-cp still names the old address. --check exits 1
// and names management, the policy and the cluster that holds the address now.
func TestReaddressCheckFindsMove(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("ip-management", "172.18.0.4\n")
	r.state("ip-rogue", "172.18.0.2\n")
	r.state("np-dev-cp", np("relay-system", "plane-upstream", "172.18.0.2", "172.18.0.7"))
	m, code := checkOut(t, r)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %v", code, m)
	}
	moved := m["moved"].([]any)
	if len(moved) != 1 || moved[0].(map[string]any)["cluster"] != "management" || moved[0].(map[string]any)["from"] != "172.18.0.2" || moved[0].(map[string]any)["to"] != "172.18.0.4" {
		t.Errorf("moved = %v, want management from 172.18.0.2 to 172.18.0.4", moved)
	}
	stale := m["stale"].([]any)
	if len(stale) != 1 {
		t.Fatalf("stale = %v, want the one policy that names the old address (the registry address is current)", stale)
	}
	s := stale[0].(map[string]any)
	if s["cluster"] != "dev-cp" || s["namespace"] != "relay-system" || s["policy"] != "plane-upstream" || s["address"] != "172.18.0.2" || s["reason"] != "moved" || s["holder"] != "rogue" {
		t.Errorf("stale = %v", s)
	}
	if f := m["foreign"].([]any); len(f) != 1 || f[0].(map[string]any)["cluster"] != "rogue" || f[0].(map[string]any)["address"] != "172.18.0.2" {
		t.Errorf("foreign = %v, want 172.18.0.2 held by rogue", f)
	}
	if out, _, code := r.run("readdress.sh", nil, "--check", "--advise"); code != 0 || strings.Count(strings.TrimSpace(out), "\n") != 0 {
		t.Errorf("--advise: exit %d, output %q, want exit 0 and one line", code, out)
	}
}

// TestReaddressCheckFindsForeignAddress: no cluster moved, and a policy of dev-cell-1 names the address that rogue holds.
func TestReaddressCheckFindsForeignAddress(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("np-dev-cell-1", np("cell-identity-system", "celld", "172.18.0.3", "172.18.0.9"))
	m, code := checkOut(t, r)
	if code != 1 || len(m["moved"].([]any)) != 0 {
		t.Fatalf("exit %d, moved %v, want exit 1 and no move", code, m["moved"])
	}
	stale := m["stale"].([]any)
	if len(stale) != 1 || stale[0].(map[string]any)["address"] != "172.18.0.9" || stale[0].(map[string]any)["reason"] != "foreign" || stale[0].(map[string]any)["holder"] != "rogue" {
		t.Errorf("stale = %v, want 172.18.0.9 with reason foreign, held by rogue", stale)
	}
	if f := m["foreign"].([]any); len(f) != 1 || f[0].(map[string]any)["cluster"] != "rogue" {
		t.Errorf("foreign = %v", f)
	}
}

// TestReaddressCheckClean: every address is current, so --check exits 0 and calls no repair step.
func TestReaddressCheckClean(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("np-management", np("argocd", "api", "172.18.0.2", "172.18.0.3", "172.18.0.7", "10.250.0.1"))
	r.state("np-dev-cell-1", np("argocd", "agent", "172.18.0.3", "172.18.0.5"))
	m, code := checkOut(t, r)
	if code != 0 || len(m["moved"].([]any)) != 0 || len(m["stale"].([]any)) != 0 || len(m["foreign"].([]any)) != 0 {
		t.Fatalf("exit %d, %v, want exit 0 and nothing found", code, m)
	}
	for _, bad := range []string{"mise ", "facts ", "hydrate ", "harness_apply", " apply "} {
		if strings.Contains(r.calls(), bad) {
			t.Errorf("a clean check called %q:\n%s", bad, r.calls())
		}
	}
}

// TestReaddressCheckIsReadOnly: on a moved harness, --check calls only docker inspect, kind and kubectl get, and it leaves the files of build unchanged.
func TestReaddressCheckIsReadOnly(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("ip-management", "172.18.0.4\n")
	r.state("np-dev-cp", np("relay-system", "plane-upstream", "172.18.0.2"))
	before := r.read("build/management/facts.env")
	if _, code := checkOut(t, r); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, l := range strings.Split(strings.TrimSpace(r.calls()), "\n") {
		switch {
		case strings.HasPrefix(l, "docker inspect "), strings.HasPrefix(l, "docker container inspect "):
		case strings.HasPrefix(l, "kubectl ") && strings.Contains(l, " get networkpolicy "):
		default:
			t.Errorf("--check made the call %q", l)
		}
	}
	if r.read("build/management/facts.env") != before || r.exists("build/management/bundles") {
		t.Errorf("--check changed the build directory")
	}
}

// TestReaddressOrder: the repair runs the images when the stamp is old, applies only the NetworkPolicies of the render of management before its cell:up,
// links management, renders the late harness components of dev-cp and applies each before its cell:up, refreshes each live cell, and ends with harness:status.
func TestReaddressOrder(t *testing.T) {
	t.Parallel()
	steps := []string{
		"mise run images",
		"facts CELL=management",
		"hydrate CELL=management only= harness=",
		"kubectl --context kind-management apply",
		"mise run cell:up CELL=management",
		"mise run cell:link CELL=management",
		"facts CELL=dev-cp",
		"hydrate CELL=dev-cp only=late",
		"harness_apply dev-cp otel-uplink",
		"harness_apply dev-cp cell-controller",
		"harness_apply dev-cp envd",
		"harness_apply dev-cp cell-gateway",
		"mise run cell:up CELL=dev-cp",
		"facts CELL=dev-cell-1",
		"hydrate CELL=dev-cell-1 only= harness=cell-identity",
		"harness_apply dev-cell-1 cell-identity",
		"harness_apply dev-cell-2 mesh-view",
		"mise run harness:status",
	}
	t.Run("an old image stamp", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.write("internal/x.go", "package x\n")
		past := time.Now().Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(r.root, "build/images.stamp"), past, past); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := r.run("readdress.sh", nil)
		if code != 0 {
			t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, r.calls())
		}
		last := -1
		for _, s := range steps {
			i := callAt(r.calls(), s)
			if i < 0 || i <= last {
				t.Fatalf("step %q at %d after %d, want the order of the repair:\n%s", s, i, last, r.calls())
			}
			last = i
		}
		applied := r.read("stub/applied-management")
		if !strings.Contains(applied, "kind: NetworkPolicy") || strings.Contains(applied, "kind: ConfigMap") || strings.Contains(applied, "kind: Deployment") {
			t.Errorf("the apply of management holds %q, want the NetworkPolicy objects only", applied)
		}
		if strings.Contains(r.calls(), "bundle ") || strings.Contains(r.calls(), "approve") {
			t.Errorf("the repair approved or published:\n%s", r.calls())
		}
	})
	t.Run("a current image stamp", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.write("internal/x.go", "package x\n")
		_, errOut, code := r.run("readdress.sh", nil)
		if code != 0 || strings.Contains(r.calls(), "mise run images") {
			t.Fatalf("exit %d, stderr %s, want no image build\ncalls %s", code, errOut, r.calls())
		}
		if callAt(r.calls(), "facts CELL=management") < 0 || callAt(r.calls(), "mise run harness:status") < 0 {
			t.Errorf("the repair did not run:\n%s", r.calls())
		}
	})
	t.Run("a failed step stops the repair", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.state("status-fail", "")
		_, _, code := r.run("readdress.sh", nil)
		if code == 0 {
			t.Errorf("exit 0, want the status of harness:status")
		}
	})
}

// TestStatusFindsForeignIpBlock: harness:status adds a problem for a NetworkPolicy of dev-cell-1 that names the address that rogue holds, and names the
// repair command.
func TestStatusFindsForeignIpBlock(t *testing.T) {
	t.Parallel()
	byName, _, _, code := runStatus(t, "STUB_ROGUE_IP=172.18.0.8", "STUB_NETPOL_dev_cell_1="+np("cell-identity-system", "celld", "172.18.0.9", "172.18.0.8"))
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	var found []string
	for _, p := range byName["dev-cell-1"]["problems"].([]any) {
		if s := p.(string); strings.Contains(s, "172.18.0.8") {
			found = append(found, s)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], "cell-identity-system/celld") || !strings.Contains(found[0], "rogue") || !strings.Contains(found[0], "mise run harness:readdress") {
		t.Errorf("problems %v, want one problem that names the policy, rogue and the repair command", found)
	}
	for _, p := range byName["dev-cell-1"]["problems"].([]any) {
		if s := p.(string); strings.Contains(s, "172.18.0.9") {
			t.Errorf("a current address gave a problem: %s", s)
		}
	}
	if _, _, _, code := runStatus(t, "STUB_ROGUE_IP=172.18.0.8"); code != 0 {
		t.Errorf("with no stale rule, exit %d, want 0", code)
	}
}

