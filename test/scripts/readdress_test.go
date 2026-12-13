package scripts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// readdressDocker answers the DOCKER_OUTPUT chain of a node with stub/dns-<cluster> ("<udp> <tcp>", default 49560 38155), and docker inspect of a node container with the address in stub/ip-<cluster> (default: management 172.18.0.2, dev-cp 172.18.0.3,
// dev-cell-1 172.18.0.5, dev-cell-2 172.18.0.6, rogue 172.18.0.9), and the registry mirror with 172.18.0.7.
const readdressDocker = `#!/usr/bin/env bash
echo "docker $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
if [[ "$1 $2" == "container inspect" ]]; then [[ ! -e "$d/registry-fail" ]] || exit 1; echo 172.18.0.7; exit 0; fi
if [[ "$1 $2 $3" == "exec dev-cp-control-plane date" ]]; then date -u +%Y-%m-%dT%H:%M:%SZ; exit 0; fi
if [[ "$1 $3 $4 $5 $6" == "exec iptables -t nat -S" ]]; then
  cell="${2%-control-plane}"
  read -r udp tcp < <(cat "$d/dns-$cell" 2>/dev/null || echo "49560 38155")
  echo "-A DOCKER_OUTPUT -d 192.168.5.2/32 -p tcp -m tcp --dport 53 -j DNAT --to-destination 127.0.0.11:$tcp"
  echo "-A DOCKER_OUTPUT -d 192.168.5.2/32 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.11:$udp"
  exit 0
fi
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
echo "mise $* CELL=${CELL:-} harness=${HARNESS_ONLY:-} token=${POC_SECRET_TOKEN_CMD:-unset} envrc=${POC_ENVRC_LOCAL:-}" >>"$STUB_DIR/calls"
case "$1 $2" in
  "run cell:up")
    [[ -n "${HARNESS_ONLY:-}" || ! -e "$STUB_DIR/cellup-fail-${CELL:-}" ]] || { echo "error: cell:up failed" >&2; exit 1; } ;;
  "run images"|"run cell:publish"|"run cell:link") ;;
  "run harness:status") [[ ! -e "$STUB_DIR/status-fail" ]] || exit 1; echo '{"cluster":"management","ok":true}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// readdressFacts logs the call and writes facts.env from stub/ip-<cluster> when that file exists. readdressHydrate logs it with HYDRATE_ONLY and HARNESS_ONLY, and writes a bundle with a NetworkPolicy and a Deployment.
const (
	readdressFacts = `#!/usr/bin/env bash
echo "facts CELL=${CELL:-}" >>"$STUB_DIR/calls"
ip="$(cat "$STUB_DIR/ip-$CELL" 2>/dev/null || true)"
[[ -n "$ip" ]] || exit 0
mkdir -p "$POC_BUILD_ROOT/$CELL"
printf "NODE_IPS='%s'\n" "$ip" >"$POC_BUILD_ROOT/$CELL/facts.env"
`
	readdressHydrate = `#!/usr/bin/env bash
echo "hydrate CELL=${CELL:-} only=${HYDRATE_ONLY:-} harness=${HARNESS_ONLY:-}" >>"$STUB_DIR/calls"
mkdir -p "$POC_BUILD_ROOT/$CELL/bundles/network-policy" "$POC_BUILD_ROOT/$CELL/bundles/istiod" "$POC_BUILD_ROOT/$CELL/bundles/argocd" "$POC_BUILD_ROOT/$CELL/bundles/mgmt-api"
printf 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-one\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: keep-out\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-two\n' >"$POC_BUILD_ROOT/$CELL/bundles/network-policy/manifests.yaml"
printf 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-three\n' >"$POC_BUILD_ROOT/$CELL/bundles/argocd/manifests.yaml"
printf 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-link\n' >"$POC_BUILD_ROOT/$CELL/bundles/mgmt-api/manifests.yaml"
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
		r.write("build/"+c+"/facts.env", "NODE_IPS='"+ip+"'\nNODE_DNS_UDP_PORT='49560'\nNODE_DNS_TCP_PORT='38155'\n")
	}
	r.write("build/images.stamp", "")
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(r.root, "build/images.stamp"), future, future); err != nil {
		t.Fatal(err)
	}
	return r
}

// np is a NetworkPolicies list with one policy, ns/name, whose rules name the addresses as /32 blocks.
func np(ns, name string, ips ...string) string { return npAt(ns, name, "", ips...) }

// npAt is np with a managed field time, which is when something last wrote the policy.
func npAt(ns, name, written string, ips ...string) string {
	var peers []map[string]any
	for _, ip := range ips {
		peers = append(peers, map[string]any{"ipBlock": map[string]string{"cidr": ip + "/32"}})
	}
	b, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
		"metadata": map[string]any{"namespace": ns, "name": name, "managedFields": []any{map[string]string{"time": orDefault(written, "2026-01-01T00:00:00Z")}}},
		"spec":     map[string]any{"egress": []any{map[string]any{"to": peers}}},
	}}})
	return string(b)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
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

// TestReaddressCheckIsReadOnly: on a moved harness, --check calls only docker inspect, the read of DOCKER_OUTPUT, kind and kubectl get, and it leaves the files of build unchanged.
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
		case strings.HasPrefix(l, "docker exec ") && strings.HasSuffix(l, " iptables -t nat -S DOCKER_OUTPUT"):
		case strings.HasPrefix(l, "kubectl ") && strings.Contains(l, " get networkpolicy "):
		default:
			t.Errorf("--check made the call %q", l)
		}
	}
	if r.read("build/management/facts.env") != before || r.exists("build/management/bundles") {
		t.Errorf("--check changed the build directory")
	}
}

// TestReaddressOrder: the repair runs the images when the stamp is old, publishes management, applies the NetworkPolicies of the bundles of its render before its
// cell:up, runs cell:up of dev-cp for each late harness component before its own cell:up, refreshes each live cell, and ends with harness:status.
func TestReaddressOrder(t *testing.T) {
	t.Parallel()
	steps := []string{
		"mise run images",
		"facts CELL=management",
		"hydrate CELL=management only= harness=",
		"mise run cell:publish CELL=management",
		"kubectl --context kind-management apply",
		"mise run cell:up CELL=management harness=",
		"mise run cell:up CELL=dev-cp harness=otel-uplink",
		"mise run cell:up CELL=dev-cp harness=cell-controller",
		"mise run cell:up CELL=dev-cp harness=envd",
		"mise run cell:up CELL=dev-cp harness=cell-gateway",
		"mise run cell:up CELL=dev-cp harness= ",
		"mise run cell:up CELL=dev-cell-1 harness=cell-identity",
		"mise run cell:up CELL=dev-cell-2 harness=mesh-view",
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
		_, errOut, code := r.run("readdress.sh", []string{"POC_SECRET_TOKEN_CMD=print-token"})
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
		for _, l := range strings.Split(r.calls(), "\n") {
			if (strings.Contains(l, "mise run cell:up") || strings.Contains(l, "mise run cell:publish")) && (!strings.Contains(l, "token=unset") || !strings.Contains(l, "envrc=/dev/null")) {
				t.Errorf("the call runs with the secret manager command: %q", l)
			}
		}
		if strings.Contains(r.calls(), "cell:link") || strings.Contains(r.calls(), "bundle ") || strings.Contains(r.calls(), "approve") {
			t.Errorf("the repair ran a link, a publish or an approval:\n%s", r.calls())
		}
	})
	t.Run("the apply holds the NetworkPolicies of every bundle of the render", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		if _, errOut, code := r.run("readdress.sh", nil); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		applied := r.read("stub/applied-management")
		docs := strings.Split(strings.TrimPrefix(applied, "---\n"), "\n---\n")
		var names []string
		for _, d := range docs {
			if strings.Count(d, "kind: ") != 1 || !strings.Contains(d, "kind: NetworkPolicy") {
				t.Errorf("document %q is not one NetworkPolicy", d)
			}
			for _, l := range strings.Split(d, "\n") {
				if strings.HasPrefix(l, "  name: ") {
					names = append(names, strings.TrimPrefix(l, "  name: "))
				}
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"np-one", "np-three", "np-two"}) {
			t.Errorf("applied %v from %q, want np-one, np-two and np-three as separate documents, and no policy of a link bundle", names, applied)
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
	t.Run("a failed status gives its exit status", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.state("status-fail", "")
		if _, _, code := r.run("readdress.sh", nil); code == 0 {
			t.Errorf("exit 0, want the status of harness:status")
		}
	})
	t.Run("an early failure stops the later steps and names the owner command", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ cluster, command string }{{"management", "CELL=management mise run cell:up"}, {"dev-cp", "CELL=dev-cp mise run cell:up"}} {
			r := newReaddressRig(t)
			r.state("cellup-fail-"+tc.cluster, "")
			_, errOut, code := r.run("readdress.sh", nil)
			if code == 0 || !strings.Contains(errOut, "Run: "+tc.command) {
				t.Errorf("%s: exit %d, stderr %q, want a failure that names %q", tc.cluster, code, errOut, tc.command)
			}
			after := "CELL=dev-cp"
			if tc.cluster == "dev-cp" {
				after = "CELL=dev-cell-1"
			}
			for _, later := range []string{after, "mise run harness:status"} {
				if callAt(r.calls(), later) >= 0 {
					t.Errorf("%s: the repair went on to %q:\n%s", tc.cluster, later, r.calls())
				}
			}
		}
	})
}

// TestReaddressReappliesAdmission: the repair applies the harness component admission in each cluster. The full cell:up of management and dev-cp
// applies it, and each live cell gets cell:up with HARNESS_ONLY=admission. The rules of N51 and N52 hold node addresses.
func TestReaddressReappliesAdmission(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	if _, errOut, code := r.run("readdress.sh", nil); code != 0 {
		t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, r.calls())
	}
	calls := r.calls()
	for _, cell := range []string{"dev-cell-1", "dev-cell-2"} {
		want := "mise run cell:up CELL=" + cell + " harness=admission"
		if callAt(calls, want) < 0 {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
	for _, cluster := range []string{"management", "dev-cp"} {
		out, errOut, err := libFunc(t, cluster, `printf '%s\n' "${HARNESS_COMPONENTS[@]}"`)
		if err != nil || !strings.Contains(out, "admission:kube-system") {
			t.Errorf("%s: harness components %q (%v %s), want admission:kube-system", cluster, out, err, errOut)
		}
		if callAt(calls, "mise run cell:up CELL="+cluster+" harness= ") < 0 {
			t.Errorf("no full cell:up of %s in\n%s", cluster, calls)
		}
	}
	if callAt(calls, "harness=admission") > callAt(calls, "mise run harness:status") {
		t.Errorf("admission came after harness:status:\n%s", calls)
	}
}

// corednsPolicy is a NetworkPolicies list with kube-system/coredns of the admission component. Its egress rule to 127.0.0.11/32 holds the ports udp and tcp,
// and no such rule when both are 0.
func corednsPolicy(udp, tcp int) string {
	egress := []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]string{"cidr": "192.168.5.2/32"}}}, "ports": []any{map[string]any{"protocol": "UDP", "port": 53}}}}
	if udp != 0 {
		egress = append(egress, map[string]any{"to": []any{map[string]any{"ipBlock": map[string]string{"cidr": "127.0.0.11/32"}}},
			"ports": []any{map[string]any{"protocol": "UDP", "port": udp}, map[string]any{"protocol": "TCP", "port": tcp}}})
	}
	b, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
		"metadata": map[string]any{"namespace": "kube-system", "name": "coredns", "labels": map[string]string{"cell.poc.internal/harness": "admission"},
			"managedFields": []any{map[string]string{"time": "2026-01-01T00:00:00Z"}}},
		"spec": map[string]any{"egress": egress},
	}}})
	return string(b)
}

// TestReaddressCheckFindsDnsPortMove: no node moved, and facts.env of dev-cell-1 holds the current DNS ports of its node, as after a narrow cell:up. The live
// coredns policy still holds the old ports. --check exits 1 and names the cluster with both port pairs, and the repair applies admission in dev-cell-1 again.
func TestReaddressCheckFindsDnsPortMove(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("dns-dev-cell-1", "50000 38155\n")
	r.write("build/dev-cell-1/facts.env", "NODE_IPS='172.18.0.5'\nNODE_DNS_UDP_PORT='50000'\nNODE_DNS_TCP_PORT='38155'\n")
	r.state("np-dev-cell-1", corednsPolicy(49560, 38155))
	m, code := checkOut(t, r)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %v", code, m)
	}
	dns := m["dns"].([]any)
	if len(dns) != 1 || dns[0].(map[string]any)["cluster"] != "dev-cell-1" || dns[0].(map[string]any)["from"] != "49560/38155" || dns[0].(map[string]any)["to"] != "50000/38155" {
		t.Errorf("dns = %v, want dev-cell-1 from 49560/38155 to 50000/38155", dns)
	}
	if moved := m["moved"].([]any); len(moved) != 0 {
		t.Errorf("moved = %v, want none", moved)
	}
	if _, errOut, code := r.run("readdress.sh", nil, "--check", "--advise"); code != 0 || !strings.Contains(errOut, "DNS ports of the node of dev-cell-1 changed") {
		t.Errorf("--advise: exit %d, stderr %q, want exit 0 and the DNS ports of dev-cell-1", code, errOut)
	}
	if _, errOut, code := r.run("readdress.sh", nil); code != 0 {
		t.Fatalf("repair exit %d, stderr %s", code, errOut)
	}
	if callAt(r.calls(), "mise run cell:up CELL=dev-cell-1 harness=admission") < 0 {
		t.Errorf("the repair did not apply admission in dev-cell-1:\n%s", r.calls())
	}
}

// TestReaddressCheckDnsPortsCurrent: the live coredns policies hold the node DNS ports, or no cluster has the policy, so --check reports an empty dns list.
func TestReaddressCheckDnsPortsCurrent(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(*m9Rig){
		"no policy":       func(*m9Rig) {},
		"matching policy": func(r *m9Rig) { r.state("np-dev-cell-1", corednsPolicy(49560, 38155)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReaddressRig(t)
			setup(r)
			m, code := checkOut(t, r)
			if dns, ok := m["dns"].([]any); !ok || len(dns) != 0 || code != 0 {
				t.Errorf("dns = %v, exit %d, want an empty list and exit 0", m["dns"], code)
			}
		})
	}
}

// TestReaddressCheckPolicyWithoutDnsRule: the coredns policy has no rule to 127.0.0.11 while the node has the DNAT rules.
func TestReaddressCheckPolicyWithoutDnsRule(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("np-dev-cp", corednsPolicy(0, 0))
	m, code := checkOut(t, r)
	dns := m["dns"].([]any)
	if code != 1 || len(dns) != 1 || dns[0].(map[string]any)["cluster"] != "dev-cp" || dns[0].(map[string]any)["from"] != "none/none" {
		t.Errorf("exit %d, dns = %v, want dev-cp from none/none", code, dns)
	}
}

// TestReaddressCheckUnheld: an address on the kind network that no node and no registry mirror holds is stale. The check skips that reason when it
// cannot read the address of the registry mirror.
func TestReaddressCheckUnheld(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("np-dev-cell-1", np("cell-identity-system", "celld", "172.18.0.7", "172.18.0.40"))
	m, code := checkOut(t, r)
	stale := m["stale"].([]any)
	if code != 1 || len(stale) != 1 || stale[0].(map[string]any)["address"] != "172.18.0.40" || stale[0].(map[string]any)["reason"] != "unheld" || stale[0].(map[string]any)["holder"] != nil {
		t.Fatalf("exit %d, stale %v, want only 172.18.0.40 with reason unheld (the registry address is current)", code, stale)
	}
	r.state("registry-fail", "")
	if m, code := checkOut(t, r); code != 0 || len(m["stale"].([]any)) != 0 {
		t.Errorf("registry unknown: exit %d, stale %v, want the unheld reason skipped", code, m["stale"])
	}
}

// TestReaddressSwapKeepsTheRecord: two cells swap their addresses. The repair records the old addresses, and facts.env then holds the new ones. The rule that
// names an old address stays stale while its policy is older than the record, and a policy that something wrote after the record is current.
func TestReaddressSwapKeepsTheRecord(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("ip-dev-cell-1", "172.18.0.6\n")
	r.state("ip-dev-cell-2", "172.18.0.5\n")
	r.state("cellup-fail-dev-cp", "")
	r.state("np-dev-cell-1", np("argocd", "agent", "172.18.0.5"))
	r.state("np-dev-cell-2", npAt("argocd", "agent", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "172.18.0.5"))
	if _, _, code := r.run("readdress.sh", nil); code == 0 {
		t.Fatalf("exit 0, want the stop at dev-cp")
	}
	if !r.exists("build/status/readdress-moved.json") {
		t.Fatalf("the repair wrote no record of the moves")
	}
	r.write("build/dev-cell-1/facts.env", "NODE_IPS='172.18.0.6'\n")
	r.write("build/dev-cell-2/facts.env", "NODE_IPS='172.18.0.5'\n")
	m, code := checkOut(t, r)
	if len(m["moved"].([]any)) != 0 {
		t.Fatalf("moved = %v, want none after facts.env holds the new addresses", m["moved"])
	}
	stale := m["stale"].([]any)
	if code != 1 || len(stale) != 1 || stale[0].(map[string]any)["cluster"] != "dev-cell-1" || stale[0].(map[string]any)["reason"] != "moved" || stale[0].(map[string]any)["holder"] != "dev-cell-2" {
		t.Errorf("exit %d, stale %v, want the old rule of dev-cell-1 only, held now by dev-cell-2", code, stale)
	}
}

// swapRecord writes a record of an earlier incident: dev-cell-1 left 172.18.0.5 for 172.18.0.7 on 2026-01-01.
func swapRecord(r *m9Rig) {
	r.write("build/status/readdress-moved.json", `{"172.18.0.5":{"cluster":"dev-cell-1","to":"172.18.0.7","at":"2026-01-01T00:00:00Z"}}`+"\n")
	r.state("ip-dev-cell-1", "172.18.0.6\n")
	r.state("ip-dev-cell-2", "172.18.0.5\n")
}

// TestReaddressOldRecordDoesNotHideANewMove: a record of an earlier incident names an address that a later move uses again. A move that facts.env shows wins over the
// record, and a repair gives the entry the new time.
func TestReaddressOldRecordDoesNotHideANewMove(t *testing.T) {
	t.Parallel()
	t.Run("a check before the repair", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		swapRecord(r)
		r.state("np-dev-cp", npAt("relay-system", "plane-cells", "2026-06-01T00:00:00Z", "172.18.0.5", "172.18.0.6"))
		m, code := checkOut(t, r)
		var got []string
		for _, e := range m["stale"].([]any) {
			got = append(got, e.(map[string]any)["address"].(string))
		}
		slices.Sort(got)
		if code != 1 || !slices.Equal(got, []string{"172.18.0.5", "172.18.0.6"}) {
			t.Errorf("exit %d, stale addresses %v, want both addresses of the swap", code, got)
		}
	})
	t.Run("a repair", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		swapRecord(r)
		r.state("np-dev-cell-1", npAt("argocd", "agent", "2026-06-01T00:00:00Z", "172.18.0.5"))
		_, errOut, code := r.run("readdress.sh", nil)
		if code != 0 || !strings.Contains(errOut, "--target dev-cell-1 --wait") {
			t.Fatalf("exit %d, stderr %s, want the publish command for dev-cell-1", code, errOut)
		}
		rec := r.read("build/status/readdress-moved.json")
		if strings.Contains(rec, "2026-01-01") || !strings.Contains(rec, `"to":"172.18.0.6"`) {
			t.Errorf("record %q, want a new time and the new address", rec)
		}
		r.write("build/dev-cell-1/facts.env", "NODE_IPS='172.18.0.6'\n")
		r.write("build/dev-cell-2/facts.env", "NODE_IPS='172.18.0.5'\n")
		m, code := checkOut(t, r)
		stale := m["stale"].([]any)
		if code != 1 || len(stale) != 1 || stale[0].(map[string]any)["cluster"] != "dev-cell-1" || stale[0].(map[string]any)["address"] != "172.18.0.5" {
			t.Errorf("exit %d, stale %v, want the signed policy of dev-cell-1 that admits 172.18.0.5", code, stale)
		}
	})
}

// TestVmUp: vm-up.sh starts the VM and runs the check only when the VM was stopped.
func TestVmUp(t *testing.T) {
	t.Parallel()
	const colima = `#!/usr/bin/env bash
echo "colima $*" >>"$STUB_DIR/calls"
[[ "$1" != status || ! -e "$STUB_DIR/vm-stopped" ]] || exit 1
`
	t.Run("a stopped VM", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.write("bin/colima", colima)
		r.state("vm-stopped", "")
		r.state("ip-management", "172.18.0.4\n")
		_, errOut, code := r.run("vm-up.sh", nil)
		if code != 0 || callAt(r.calls(), "colima start --profile poc") < 0 || callAt(r.calls(), "colima ssh --profile poc") < 0 || !strings.Contains(errOut, "mise run harness:readdress") {
			t.Errorf("exit %d, stderr %q, want start, sysctl and the advice\n%s", code, errOut, r.calls())
		}
	})
	t.Run("a running VM", func(t *testing.T) {
		t.Parallel()
		r := newReaddressRig(t)
		r.write("bin/colima", colima)
		r.state("ip-management", "172.18.0.4\n")
		_, _, code := r.run("vm-up.sh", nil)
		if code != 0 || callAt(r.calls(), "colima start --profile poc") < 0 || strings.Contains(r.calls(), "docker ") {
			t.Errorf("exit %d, want a start and no scan\n%s", code, r.calls())
		}
	})
}

// TestReaddressRecordClears: a repair that ends with no stale rule removes the record.
func TestReaddressRecordClears(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("ip-management", "172.18.0.4\n")
	r.state("ip-dev-cp", "172.18.0.3\n")
	r.state("ip-dev-cell-1", "172.18.0.5\n")
	r.state("ip-dev-cell-2", "172.18.0.6\n")
	if _, errOut, code := r.run("readdress.sh", nil); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	if r.exists("build/status/readdress-moved.json") {
		t.Errorf("the record stays after a repair with no stale rule")
	}
}

// TestReaddressOwnerCommand: a rule that stays in a cell, which takes its policies in a signed set, ends the repair with the publish command. The same
// command goes into the problem of harness:status.
func TestReaddressOwnerCommand(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.state("np-dev-cell-1", np("argocd", "agent", "172.18.0.9"))
	r.state("np-dev-cp", np("relay-system", "plane-upstream", "172.18.0.9"))
	_, errOut, code := r.run("readdress.sh", nil)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	for _, want := range []string{"Run with POC_APPROVER set: CELL=dev-cell-1 mise run cell:hydrate && mise run bundle -- publish --target dev-cell-1 --wait",
		"CELL=dev-cp mise run cell:hydrate && mise run bundle -- publish --target dev-cp --wait"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
}

// TestReaddressAdviseWhenPoliciesCannotBeRead: --advise still compares docker with facts.env when kubectl fails.
func TestReaddressAdviseWhenPoliciesCannotBeRead(t *testing.T) {
	t.Parallel()
	r := newReaddressRig(t)
	r.write("bin/kubectl", "#!/usr/bin/env bash\necho 'connection refused' >&2\nexit 1\n")
	r.state("ip-management", "172.18.0.4\n")
	out, errOut, code := r.run("readdress.sh", nil, "--check", "--advise")
	if code != 0 || out != "" || !strings.Contains(errOut, "management moved") || !strings.Contains(errOut, "mise run harness:readdress") {
		t.Errorf("exit %d, stdout %q, stderr %q, want exit 0 and advice that names management", code, out, errOut)
	}
	r.state("ip-management", "172.18.0.2\n")
	_, errOut, code = r.run("readdress.sh", nil, "--check", "--advise")
	if code != 0 || !strings.Contains(errOut, "could not be read") {
		t.Errorf("no move: exit %d, stderr %q, want a line that says the read failed", code, errOut)
	}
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
	if len(found) != 1 || !strings.Contains(found[0], "cell-identity-system/celld") || !strings.Contains(found[0], "rogue") || !strings.Contains(found[0], "mise run bundle -- publish --target dev-cell-1 --wait") {
		t.Errorf("problems %v, want one problem that names the policy, rogue and the publish command of the cell", found)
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

// TestStatusReadFailureIsAProblem: when the node addresses or the NetworkPolicies cannot be read, harness:status says so, as it does for the steps and the
// bundle states. A stale rule in management points at harness:readdress.
func TestStatusReadFailureIsAProblem(t *testing.T) {
	t.Parallel()
	byName, _, _, code := runStatus(t, "STUB_NETPOL_FAIL=1")
	var found []string
	for _, p := range byName["management"]["problems"].([]any) {
		if s := p.(string); strings.Contains(s, "could not be read") && strings.Contains(s, "mise run harness:readdress --check") {
			found = append(found, s)
		}
	}
	if code != 1 || len(found) != 1 {
		t.Errorf("exit %d, problems %v, want one problem that says the read failed", code, byName["management"]["problems"])
	}
	byName, _, _, _ = runStatus(t, "STUB_NETPOL_management="+np("argocd", "api", "172.18.0.9", "172.18.0.77"), "STUB_ROGUE_IP=172.18.0.77")
	var mgmt []string
	for _, p := range byName["management"]["problems"].([]any) {
		if s := p.(string); strings.Contains(s, "172.18.0.77") {
			mgmt = append(mgmt, s)
		}
	}
	if len(mgmt) != 1 || !strings.Contains(mgmt[0], "Run: mise run harness:readdress") {
		t.Errorf("problems %v, want one problem for management that points at harness:readdress", mgmt)
	}
}
