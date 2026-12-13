package render

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func renderEnvd(t *testing.T, env ...string) result {
	t.Helper()
	return renderScript(t, "envd", "/ko-app/stub", append(append([]string{"STUB_CELL=dev-cp"}, bundleFacts...), env...)...)
}

// peerList prints the peers of one NetworkPolicy rule as "<cidr or namespace/app>", sorted into rule order.
func peerList(t *testing.T, rule any, key string) string {
	t.Helper()
	var peers []string
	for _, p := range get[[]any](t, rule, key) {
		if cidr, ok := lookup(p, "ipBlock", "cidr"); ok {
			peers = append(peers, cidr.(string))
			continue
		}
		peers = append(peers, get[string](t, p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")+"/"+get[string](t, p, "podSelector", "matchLabels", "app.kubernetes.io/name"))
	}
	return strings.Join(peers, ",")
}

// TestEnvdRender renders envd for dev-cp with cells/dev-cp.env. It checks the arguments, the images by digest,
// the bounds, the two checksum annotations, the token in the envd container only, the Role of cell-records,
// the two ConfigMaps and the NetworkPolicies.
func TestEnvdRender(t *testing.T) {
	t.Parallel()
	r := renderEnvd(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := objectsIn(t, r.stdout)
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(r.stdout, -1); len(left) > 0 {
		t.Fatalf("render left tokens %v", left)
	}
	for key, o := range objs {
		if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != "envd" {
			t.Errorf("%s has harness label %v, want envd", key, v)
		}
	}
	for _, want := range []string{"run hostsvc -- facts --cluster management",
		"kubectl --context kind-management -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server bundle show",
		"kubectl --context kind-dev-cp -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server bundle show"} {
		if !strings.Contains(r.log, want) {
			t.Errorf("render did not run %q; it ran:\n%s", want, r.log)
		}
	}
	if labels := get[map[string]any](t, objs["Namespace envd-system"], "metadata", "labels"); labels["pod-security.kubernetes.io/enforce"] != "restricted" || labels["istio-injection"] != "disabled" {
		t.Errorf("namespace labels are %v", labels)
	}

	t.Run("the ServiceAccount mounts no token", func(t *testing.T) {
		if sa := objs["ServiceAccount envd-system/envd"]; sa == nil || sa["automountServiceAccountToken"] != false {
			t.Errorf("ServiceAccount envd is %v, want automountServiceAccountToken: false", sa)
		}
	})

	t.Run("deployment", func(t *testing.T) {
		dep := objs["Deployment envd-system/envd"]
		if dep == nil {
			t.Fatalf("no Deployment envd in %v", keysOfObjects(objs))
		}
		if get[float64](t, dep, "spec", "replicas") != 1 || get[string](t, dep, "spec", "strategy", "type") != "Recreate" {
			t.Errorf("envd has replicas %v and strategy %v, want one replica and Recreate", lookupOr(dep, "spec", "replicas"), lookupOr(dep, "spec", "strategy"))
		}
		pod := get[map[string]any](t, dep, "spec", "template", "spec")
		if pod["serviceAccountName"] != "envd" || pod["automountServiceAccountToken"] != false || pod["shareProcessNamespace"] != true {
			t.Errorf("pod spec is %v", pod)
		}
		if lookupOr(dep, "spec", "template", "metadata", "labels", "app.kubernetes.io/name") != "envd" ||
			lookupOr(dep, "spec", "template", "metadata", "labels", "cell.poc.internal/harness") != "envd" {
			t.Errorf("pod labels are %v, want the app label envd that the server policy selects, and the harness label", lookupOr(dep, "spec", "template", "metadata", "labels"))
		}
		containers := get[[]any](t, pod, "containers")
		if names := []string{get[string](t, containers[0], "name"), get[string](t, containers[1], "name")}; len(containers) != 2 || !slices.Equal(names, []string{"spire-agent", "envd"}) {
			t.Fatalf("containers are %v, want spire-agent and envd", names)
		}
		ctr := named(t, containers, "envd")
		wantArgs := []string{"run", "--upstream=10.9.0.10:31446", "--expect-id=spiffe://mgmt.poc.internal/api", "--peer-bundle=/run/envd/peer-root/root.crt",
			"--peer-trust-domain=mgmt.poc.internal", "--spec-key-file=/run/envd/spec-key/spec.pub", "--env=dev", "--output-configmap=spire-system/cell-records",
			"--gateway=https://cell-gateway.gateway-system.svc.cluster.local:8452", "--gateway-id=spiffe://dev.env.poc.internal/cp/gateway", "--hints-configmap=spire-system/attest-hints",
			"--steps-configmap=cell-controller-system/cell-steps", "--step-status-configmap=cell-controller-system/step-status",
			"--cluster=dev-cp", "--bundle-mirror=172.18.0.7:5000", "--bundle-store=bundle-store.cell-system.svc.cluster.local:5000",
			"--bundle-store-token=/var/run/secrets/bundle-store/token", "--bundle-state-configmap=envd-system/bundle-state", "--bundle-health-timeout=5m",
			"--report-rate=5", "--bundle-refill-every=60s", "--root-guard-every=10s", "--operator-key-file=/run/envd/operator-key/keys.pub", "--revocations-configmap=envd-system/local-revocations"}
		if got := fmt.Sprint(get[[]any](t, ctr, "args")); got != fmt.Sprint(wantArgs) {
			t.Errorf("envd args are %s, want %v", got, wantArgs)
		}
		if got := get[string](t, ctr, "image"); got != "localhost:5001/envd@"+r.digest {
			t.Errorf("envd image is %q, want the envd image by digest", got)
		}
		for _, c := range containers {
			name := get[string](t, c, "name")
			if image := get[string](t, c, "image"); !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(image) {
				t.Errorf("%s image %q is not pinned by digest", name, image)
			}
			for _, path := range [][]any{{"requests", "cpu"}, {"requests", "memory"}, {"limits", "memory"}} {
				if _, ok := lookup(c, append([]any{"resources"}, path...)...); !ok {
					t.Errorf("%s has no resources %v", name, path)
				}
			}
			sc := get[map[string]any](t, c, "securityContext")
			if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || !slices.Equal(get[[]any](t, sc, "capabilities", "drop"), []any{"ALL"}) {
				t.Errorf("%s securityContext is %v", name, sc)
			}
		}
		user, ok := lookup(ctr, "securityContext", "runAsUser")
		if !ok {
			user = lookupOr(pod, "securityContext", "runAsUser")
		}
		if user != float64(65532) {
			t.Errorf("envd runs as %v, want 65532, the user of the envd entry", user)
		}
		// The token of the ServiceAccount goes to the envd container only. The agent has its own token for the server.
		const tokenPath = "/var/run/secrets/kubernetes.io/serviceaccount"
		for _, c := range containers {
			name := get[string](t, c, "name")
			has := false
			for _, m := range get[[]any](t, c, "volumeMounts") {
				if get[string](t, m, "mountPath") == tokenPath || get[string](t, m, "name") == "envd-api-token" {
					has = true
					if get[bool](t, m, "readOnly") != true {
						t.Errorf("%s mounts the token read-write", name)
					}
				}
			}
			if has != (name == "envd") {
				t.Errorf("container %s: token mount is %v, want it in envd only", name, has)
			}
		}
		// Each ConfigMap checksum on the pod is the SHA-256 of the file that the pod reads.
		ann := get[map[string]any](t, dep, "spec", "template", "metadata", "annotations")
		peer := get[string](t, objs["ConfigMap envd-system/peer-root"], "data", "root.crt")
		if ann["poc.internal/peer-root-sha256"] != sha256Hex(strings.TrimRight(peer, "\n")) {
			t.Errorf("peer-root annotation is %v, want the SHA-256 of ConfigMap peer-root", ann["poc.internal/peer-root-sha256"])
		}
		if ann["poc.internal/spec-key-sha256"] != sha256Hex(stubMgmtKey) {
			t.Errorf("spec-key annotation is %v, want the SHA-256 of the key", ann["poc.internal/spec-key-sha256"])
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(fmt.Sprint(ann["cell.poc.internal/config-checksum"])) {
			t.Errorf("config checksum annotation is %v", ann["cell.poc.internal/config-checksum"])
		}
		if lookupOr(objs["ConfigMap envd-system/peer-root"], "metadata", "annotations", "poc.internal/peer-root-sha256") != ann["poc.internal/peer-root-sha256"] {
			t.Errorf("the annotation of ConfigMap peer-root and the pod annotation differ")
		}
		if get[string](t, objs["ConfigMap envd-system/mgmt-spec-key"], "data", "spec.pub") != stubMgmtKey {
			t.Errorf("mgmt-spec-key holds %v, want the key of mgmt-signing-pub", objs["ConfigMap envd-system/mgmt-spec-key"]["data"])
		}
		for _, v := range get[[]any](t, pod, "volumes") {
			if _, ok := lookup(v, "hostPath"); ok {
				t.Errorf("volume %v uses a host path", v)
			}
			if name, ok := lookup(v, "configMap", "name"); ok && objs["ConfigMap envd-system/"+name.(string)] == nil && name != "spire-agent-envd" && name != "spire-trust-bundle-envd" {
				t.Errorf("volume uses ConfigMap %v, which the render does not print", name)
			}
		}
	})

	t.Run("the Role writes only cell-records and reads attest-hints", func(t *testing.T) {
		role := objs["Role spire-system/envd-records"]
		if role == nil {
			t.Fatalf("no Role envd-records in spire-system: %v", keysOfObjects(objs))
		}
		var rules []string
		for _, rule := range get[[]any](t, role, "rules") {
			if len(rule.(map[string]any)) < 3 || len(rule.(map[string]any)) > 4 {
				t.Errorf("rule %v has an unexpected shape", rule)
			}
			rules = append(rules, fmt.Sprintf("%v %v %v %v", lookupOr(rule, "apiGroups"), lookupOr(rule, "resources"), lookupOr(rule, "resourceNames"), lookupOr(rule, "verbs")))
		}
		if want := []string{"[] [configmaps] <nil> [create]", "[] [configmaps] [cell-records] [get update]", "[] [configmaps] [attest-hints] [get]"}; !slices.Equal(rules, want) {
			t.Errorf("rules are %v, want %v", rules, want)
		}
		rb := objs["RoleBinding spire-system/envd-records"]
		if get[string](t, rb, "roleRef", "name") != "envd-records" || get[string](t, rb, "subjects", 0, "name") != "envd" || get[string](t, rb, "subjects", 0, "namespace") != "envd-system" || len(get[[]any](t, rb, "subjects")) != 1 {
			t.Errorf("RoleBinding is %v", rb)
		}
		// Outside envd-system, the render prints only these Roles, and the plane policies of the harness.
		for key := range objs {
			if strings.Contains(key, " spire-system/") && key != "Role spire-system/envd-records" && key != "RoleBinding spire-system/envd-records" &&
				key != "NetworkPolicy spire-system/plane-cells" && key != "NetworkPolicy spire-system/plane-envd" && key != "NetworkPolicy spire-system/plane-workloads" {
				t.Errorf("the render prints %s in spire-system", key)
			}
		}
	})

	t.Run("network policies", func(t *testing.T) {
		deny := objs["NetworkPolicy envd-system/default-deny"]
		if deny == nil || len(get[map[string]any](t, deny, "spec", "podSelector")) != 0 || len(get[[]any](t, deny, "spec", "policyTypes")) != 2 {
			t.Fatalf("default-deny is %v", deny)
		}
		dns := objs["NetworkPolicy envd-system/allow-dns"]
		if dns == nil || get[string](t, dns, "spec", "egress", 0, "to", 1, "ipBlock", "cidr") != "10.111.0.10/32" {
			t.Errorf("allow-dns is %v, want the DNS service peer", dns)
		}
		np := objs["NetworkPolicy envd-system/envd"]
		var egress []string
		for _, rule := range get[[]any](t, np, "spec", "egress") {
			egress = append(egress, fmt.Sprintf("%s %v", peerList(t, rule, "to"), portList(t, rule)))
		}
		want := []string{"10.9.0.10/32 [31446]", "172.18.0.4/32 [6443]", "10.111.0.1/32 [443]", "spire-system/spire-server [8082]", "gateway-system/cell-gateway [8452]", "observability-system/otel-collector [4317]",
			"172.18.0.7/32 [5000]", "cell-system/bundle-store [5000]"}
		if !slices.Equal(egress, want) {
			t.Errorf("egress rules are %v, want %v", egress, want)
		}
		ingress := get[[]any](t, np, "spec", "ingress")
		if len(ingress) != 1 || peerList(t, ingress[0], "from") != "172.18.0.4/32" || !slices.Equal(portList(t, ingress[0]), []int{8080}) {
			t.Errorf("ingress is %v, want the node on the health port only", ingress)
		}
	})
}

// TestEnvdRenderFailsClosed gives the render a missing or wrong input. Each stops it with no output.
func TestEnvdRenderFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		env        []string
	}{
		{"no signing key", "ConfigMap mgmt-system/mgmt-signing-pub is absent. Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link", []string{"STUB_NO_MGMT_KEY=1"}},
		{"a key of the wrong size", "is not the base64 of 32 bytes", []string{"STUB_MGMT_KEY=c2hvcnQ="}},
		{"no management SPIRE server", "could not read the trust bundle from spire-server-0 in management", []string{"STUB_NO_SERVER_IN=management"}},
		{"no dev-cp SPIRE server", "could not read the trust bundle from spire-server-0 or spire-server-1 in dev-cp", []string{"STUB_NO_SERVER_IN=dev-cp"}},
		{"a management bundle of another domain", "want spiffe://mgmt.poc.internal", []string{"STUB_MGMT_BUNDLE_FILE=testdata/dev-env-ca.pem"}},
		{"no management node", "no host service facts for missing", []string{"RELAY_TARGET=missing"}},
		{"a node address list that is blank", "NODE_IPS holds no address", []string{"NODE_IPS= "}},
		{"an API address that is not IPv4", "is not IPv4", []string{"API_SERVER_IPS=api.example"}},
		{"another trust domain", "is not dev.env.poc.internal", []string{"SPIRE_TRUST_DOMAIN=rogue.example"}},
		{"no images file", "Run mise run images first", []string{"STUB_IMAGES=missing"}},
		{"a stale images file", "Run mise run images again", []string{"STUB_IMAGES=stale"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := renderEnvd(t, tc.env...)
			if r.err == nil || r.stdout != "" || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("err %v, stdout %d bytes, stderr %q; want a stop that says %q", r.err, len(r.stdout), r.stderr, tc.want)
			}
		})
	}
}

// TestEnvdRenderReadsAnotherServerPod: while spire-server-0 of dev-cp does not answer, the render reads the trust bundle from
// spire-server-1, which serves the same bundle from the shared datastore, and the output is the same.
func TestEnvdRenderReadsAnotherServerPod(t *testing.T) {
	t.Parallel()
	normal, down := renderEnvd(t), renderEnvd(t, "STUB_SERVER0_DOWN_IN=dev-cp")
	if normal.err != nil || down.err != nil {
		t.Fatalf("renders failed: %v %v\n%s%s", normal.err, down.err, normal.stderr, down.stderr)
	}
	if down.stdout != normal.stdout {
		t.Error("the render with spire-server-0 down differs from the render with both servers")
	}
	if !strings.Contains(down.log, "--context kind-dev-cp -n spire-system exec spire-server-1 -c spire-server -- /opt/spire/bin/spire-server bundle show") {
		t.Errorf("the render did not read the bundle from spire-server-1:\n%s", down.log)
	}
	if strings.Contains(normal.log, "exec spire-server-1") {
		t.Error("the render read spire-server-1 though spire-server-0 answered")
	}
}

// TestEnvdRenderFollowsTheKey: a new signing key changes the key ConfigMap and the pod annotation, so the pod restarts.
func TestEnvdRenderFollowsTheKey(t *testing.T) {
	t.Parallel()
	other := "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="
	a, b := renderEnvd(t), renderEnvd(t, "STUB_MGMT_KEY="+other)
	if a.err != nil || b.err != nil {
		t.Fatalf("renders failed: %v %v\n%s%s", a.err, b.err, a.stderr, b.stderr)
	}
	annotation := func(r result) any {
		return lookupOr(objectsIn(t, r.stdout)["Deployment envd-system/envd"], "spec", "template", "metadata", "annotations", "poc.internal/spec-key-sha256")
	}
	if annotation(a) == annotation(b) || annotation(b) != sha256Hex(other) {
		t.Errorf("the key annotations are %v and %v, want two digests that follow the key", annotation(a), annotation(b))
	}
}

// TestEnvdRenderGatewayFlags checks the three gateway flags of envd, which an envd of Task 5 needs to start, the flow N39
// rule to the gateway pod on 8452 and nothing else, and the Role rule that reads the hints ConfigMap by name.
func TestEnvdRenderGatewayFlags(t *testing.T) {
	t.Parallel()
	r := renderEnvd(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := objectsIn(t, r.stdout)
	ctr := named(t, get[[]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec", "containers"), "envd")
	args := fmt.Sprint(get[[]any](t, ctr, "args"))
	for _, want := range []string{"--gateway=https://cell-gateway.gateway-system.svc.cluster.local:8452", "--gateway-id=spiffe://dev.env.poc.internal/cp/gateway", "--hints-configmap=spire-system/attest-hints"} {
		if !strings.Contains(args, want) {
			t.Errorf("envd args %s lack %s", args, want)
		}
	}
	np := objs["NetworkPolicy envd-system/envd"]
	count := 0
	for _, rule := range get[[]any](t, np, "spec", "egress") {
		for _, port := range portList(t, rule) {
			if port == 8452 {
				count++
				if got := peerList(t, rule, "to"); got != "gateway-system/cell-gateway" {
					t.Errorf("the rule on 8452 admits %s, want the pod cell-gateway of gateway-system", got)
				}
			}
		}
	}
	if count != 1 {
		t.Errorf("%d egress rules name 8452, want 1", count)
	}
	var found bool
	for _, rule := range get[[]any](t, objs["Role spire-system/envd-records"], "rules") {
		if fmt.Sprint(lookupOr(rule, "resourceNames")) == "[attest-hints]" {
			found = fmt.Sprint(lookupOr(rule, "verbs")) == "[get]" && fmt.Sprint(lookupOr(rule, "resources")) == "[configmaps]"
		}
	}
	if !found {
		t.Error("the Role has no rule with get on configmaps attest-hints")
	}
}

// TestEnvdRenderStepFlags checks the two step flags of envd, which an envd of Task 4 needs to start. The new envd needs
// both, and each round ends with store_failed until the Role envd-steps exists in cell-controller-system. That Role comes with the
// render of the cell controller, so envd renders no object in that namespace, and its policy gets no rule for it: the
// ConfigMaps go through flow N31, the API server.
func TestEnvdRenderStepFlags(t *testing.T) {
	t.Parallel()
	r := renderEnvd(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := objectsIn(t, r.stdout)
	ctr := named(t, get[[]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec", "containers"), "envd")
	args := fmt.Sprint(get[[]any](t, ctr, "args"))
	for _, want := range []string{"--steps-configmap=cell-controller-system/cell-steps", "--step-status-configmap=cell-controller-system/step-status"} {
		if strings.Count(args, want) != 1 {
			t.Errorf("envd args %s do not hold %s once", args, want)
		}
	}
	for key := range objs {
		if strings.Contains(key, "cell-controller-system") {
			t.Errorf("the envd render prints %s, which belongs to the cell controller component", key)
		}
	}
	var egress []string
	for _, rule := range get[[]any](t, objs["NetworkPolicy envd-system/envd"], "spec", "egress") {
		egress = append(egress, peerList(t, rule, "to"))
	}
	if len(egress) != 8 {
		t.Errorf("the envd policy has the egress rules %v, want the six of M5, the two of M8 and none for the steps", egress)
	}
}

// operatorKeysPub prints the keys as key keys.pub of a pin ConfigMap: one key on each line, with a line break at the end.
func operatorKeysPub(keys ...string) string { return strings.Join(keys, "\n") + "\n" }

// mountList returns each volume mount of a container as name=<path>,<readOnly>.
func mountList(t *testing.T, ctr any) []string {
	t.Helper()
	var out []string
	list, _ := lookup(ctr, "volumeMounts")
	mounts, _ := list.([]any)
	for _, m := range mounts {
		out = append(out, fmt.Sprintf("%v=%v,%v", lookupOr(m, "name"), lookupOr(m, "mountPath"), lookupOr(m, "readOnly")))
	}
	return out
}

// TestEnvdOperatorPin: envd pins the keys of ConfigMap mgmt-system/operator-pub as key keys.pub of ConfigMap
// envd-system/operator-key, one key on each line, and only the envd container mounts it read-only. --operator-key-file and
// --revocations-configmap come together, and the render passes --report-rate and --bundle-refill-every explicitly. During a
// rotation the pin holds next.pub too. With no operator-pub, the render stops and names the owner action.
func TestEnvdOperatorPin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"one key", nil, operatorKeysPub(stubOperatorKey)},
		{"a rotation", []string{"STUB_OPERATOR_NEXT=" + stubOperatorNext}, operatorKeysPub(stubOperatorKey, stubOperatorNext)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := renderEnvd(t, tc.env...)
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			if !strings.Contains(r.log, "kubectl --context kind-management -n mgmt-system get configmap operator-pub") {
				t.Errorf("the render did not read ConfigMap operator-pub; it ran:\n%s", r.log)
			}
			objs := objectsIn(t, r.stdout)
			cm := objs["ConfigMap envd-system/operator-key"]
			if cm == nil {
				t.Fatalf("no ConfigMap envd-system/operator-key in %v", keysOfObjects(objs))
			}
			if data := get[map[string]any](t, cm, "data"); len(data) != 1 || data["keys.pub"] != tc.want {
				t.Errorf("operator-key holds %q, want only keys.pub %q", data, tc.want)
			}
			pod := get[map[string]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec")
			args := fmt.Sprint(get[[]any](t, named(t, get[[]any](t, pod, "containers"), "envd"), "args"))
			for _, want := range []string{"--operator-key-file=/run/envd/operator-key/keys.pub", "--revocations-configmap=envd-system/local-revocations",
				"--report-rate=5", "--bundle-refill-every=60s"} {
				if strings.Count(args, want) != 1 {
					t.Errorf("envd args %s do not hold %s once", args, want)
				}
			}
			if v := named(t, get[[]any](t, pod, "volumes"), "operator-key"); get[string](t, v, "configMap", "name") != "operator-key" {
				t.Errorf("volume operator-key is %v, want ConfigMap operator-key", v)
			}
			for _, c := range get[[]any](t, pod, "containers") {
				name := get[string](t, c, "name")
				var got []string
				for _, m := range mountList(t, c) {
					if strings.HasPrefix(m, "operator-key=") {
						got = append(got, m)
					}
				}
				if want := map[bool][]string{true: {"operator-key=/run/envd/operator-key,true"}}[name == "envd"]; !slices.Equal(got, want) {
					t.Errorf("container %s mounts the pin as %v, want %v", name, got, want)
				}
			}
		})
	}
	t.Run("no operator-pub", func(t *testing.T) {
		r := renderEnvd(t, "STUB_NO_OPERATOR_PUB=1")
		if r.err == nil || r.stdout != "" || !strings.Contains(r.stderr, "mise run operator:create-key") {
			t.Fatalf("err %v, stdout %d bytes, stderr %q; want a stop that names mise run operator:create-key", r.err, len(r.stdout), r.stderr)
		}
	})
}

// TestEnvdRevocationsRole: envd reads ConfigMap envd-system/local-revocations through the API. Role envd-revocations grants
// exactly get on that name and nothing more, and its binding names the envd account alone. No other Role of the render names
// the ConfigMap.
func TestEnvdRevocationsRole(t *testing.T) {
	t.Parallel()
	r := renderEnvd(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := objectsIn(t, r.stdout)
	role := objs["Role envd-system/envd-revocations"]
	if role == nil {
		t.Fatalf("no Role envd-system/envd-revocations in %v", keysOfObjects(objs))
	}
	rules := get[[]any](t, role, "rules")
	if got := fmt.Sprint(rules); len(rules) != 1 || got != "[map[apiGroups:[] resourceNames:[local-revocations] resources:[configmaps] verbs:[get]]]" {
		t.Errorf("Role envd-revocations has the rules %s, want exactly get on configmaps local-revocations", got)
	}
	rb := objs["RoleBinding envd-system/envd-revocations"]
	if rb == nil || get[string](t, rb, "roleRef", "kind") != "Role" || get[string](t, rb, "roleRef", "name") != "envd-revocations" ||
		fmt.Sprint(get[[]any](t, rb, "subjects")) != "[map[kind:ServiceAccount name:envd namespace:envd-system]]" {
		t.Errorf("RoleBinding envd-revocations is %v, want Role envd-revocations for the envd account alone", rb)
	}
	for key, o := range objs {
		if (o["kind"] == "Role" || o["kind"] == "ClusterRole") && key != "Role envd-system/envd-revocations" && strings.Contains(fmt.Sprint(o["rules"]), "local-revocations") {
			t.Errorf("%s also names local-revocations", key)
		}
	}
}

// TestRenderRefusesPinChange: each render that pins the operator keys runs the pin guard of components/lib/operator-key.sh: the
// renders of dev-cp, and the mgmt-api render of management for the copy that mgmtd reads. A first pin and an unchanged pin render. A live pin with other keys, or a next.pub that a
// writer added to operator-pub, stops the render unless OPERATOR_KEY_ACCEPT_CHANGE=1, and the flag works only while the
// environment is connected.
func TestRenderRefusesPinChange(t *testing.T) {
	t.Parallel()
	same := []string{"STUB_LIVE_PIN_ENVD=" + stubOperatorKey, "STUB_LIVE_PIN_GATEWAY=" + stubOperatorKey, "STUB_LIVE_PIN_SERVER=" + stubOperatorKey}
	renders := map[string]func(*testing.T, ...string) result{
		"envd":         renderEnvd,
		"cell-gateway": renderGateway,
		"spire-server": func(t *testing.T, env ...string) result { return renderCell(t, "dev-cp", env...) },
		"mgmt-api":     mgmtAPI,
	}
	for _, tc := range []struct {
		name, render string
		env          []string
		want         string
	}{
		{"first pin", "envd", nil, ""},
		{"same keys", "envd", same, ""},
		{"envd pin differs", "envd", []string{"STUB_LIVE_PIN_ENVD=" + stubOperatorOther}, "the pins dev-cp envd-system/operator-key hold other keys"},
		{"gateway pin differs", "cell-gateway", []string{"STUB_LIVE_PIN_GATEWAY=" + stubOperatorOther}, "the pins dev-cp gateway-system/operator-key hold other keys"},
		{"server pin differs", "spire-server", []string{"STUB_LIVE_PIN_SERVER=" + stubOperatorOther}, "the pins dev-cp spire-system/spire-server operator_public_keys hold other keys"},
		{"a writer adds next.pub", "envd", append([]string{"STUB_OPERATOR_NEXT=" + stubOperatorOther}, same...), "OPERATOR_KEY_ACCEPT_CHANGE=1"},
		{"accepted while connected", "envd", []string{"STUB_LIVE_PIN_ENVD=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1", "STUB_CONNECTED=1"}, ""},
		{"accepted while connected, gateway", "cell-gateway", []string{"STUB_LIVE_PIN_GATEWAY=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1", "STUB_CONNECTED=1"}, ""},
		{"accepted while connected, server", "spire-server", []string{"STUB_LIVE_PIN_SERVER=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1", "STUB_CONNECTED=1"}, ""},
		{"mgmtd pin differs", "mgmt-api", []string{"STUB_LIVE_PIN_MGMTD=" + stubOperatorOther}, "the pins management mgmt-system/operator-key hold other keys"},
		{"mgmtd pin same", "mgmt-api", []string{"STUB_LIVE_PIN_MGMTD=" + stubOperatorKey}, ""},
		{"accepted while connected, mgmtd", "mgmt-api", []string{"STUB_LIVE_PIN_MGMTD=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1", "STUB_CONNECTED=1"}, ""},
		{"accepted while not connected, mgmtd", "mgmt-api", []string{"STUB_LIVE_PIN_MGMTD=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1"}, "refuses any change of the operator keys while not connected"},
		{"accepted while not connected", "envd", []string{"STUB_LIVE_PIN_ENVD=" + stubOperatorOther, "OPERATOR_KEY_ACCEPT_CHANGE=1"}, "refuses any change of the operator keys while not connected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := renders[tc.render](t, tc.env...)
			if tc.want != "" {
				if r.err == nil || r.stdout != "" || !strings.Contains(r.stderr, tc.want) {
					t.Fatalf("err %v, stdout %d bytes, stderr %q; want a stop that says %q", r.err, len(r.stdout), r.stderr, tc.want)
				}
				return
			}
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			if !strings.Contains(r.stdout, stubOperatorKey) || strings.Contains(r.stdout, stubOperatorOther) {
				t.Errorf("the %s render does not pin the key of operator-pub alone", tc.render)
			}
		})
	}
}

// TestEnvdRootGuardFlag: the root guard of envd runs every 10 s, explicitly, once.
func TestEnvdRootGuardFlag(t *testing.T) {
	t.Parallel()
	var got []string
	for _, a := range get[[]any](t, envdContainer(t, envdObjects(t)), "args") {
		if strings.HasPrefix(a.(string), "--root-guard-every") {
			got = append(got, a.(string))
		}
	}
	if !slices.Equal(got, []string{"--root-guard-every=10s"}) {
		t.Errorf("envd has the guard flags %v, want --root-guard-every=10s once", got)
	}
}

// TestEnvdRecoveryPin: once management holds the version 1.1 recovery set, the render prints it byte for byte as key recovery.json
// of ConfigMap recovery-pin and passes --recovery-pin. A later recovery set is no genesis: the render takes the 1.1 link of the
// cache on this Mac, or passes no flag. Before management holds a set, the render logs one line.
func TestEnvdRecoveryPin(t *testing.T) {
	t.Parallel()
	genesis := genesisSet(t, "recovery", "dev") + "\n"
	later := recoverySet(t, "dev", 1, 3)
	flag := "--recovery-pin=/run/envd/recovery-pin/recovery.json"
	args := func(objs map[string]object) []string {
		return containerArgs(t, named(t, get[[]any](t, get[map[string]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec"), "containers"), "envd"))
	}
	currentFlag := "--recovery-current=/run/envd/recovery-pin/current.json"
	withPin := func(t *testing.T, objs map[string]object, want, current string) {
		t.Helper()
		cm := objs["ConfigMap envd-system/recovery-pin"]
		if cm == nil {
			t.Fatalf("no ConfigMap recovery-pin in %v", keysOfObjects(objs))
		}
		data := get[map[string]any](t, cm, "data")
		if data["recovery.json"] != want {
			t.Errorf("recovery-pin holds %v, want recovery.json with the bytes of the genesis", data)
		}
		wantKeys, wantFlags := 1, 0
		if current != "" {
			wantKeys, wantFlags = 2, 1
			if data["current.json"] != current {
				t.Errorf("recovery-pin holds %v, want current.json with the bytes of the current set", data)
			}
		}
		if len(data) != wantKeys {
			t.Errorf("recovery-pin holds %d keys, want %d", len(data), wantKeys)
		}
		if n := strings.Count(strings.Join(args(objs), "\n")+"\n", currentFlag+"\n"); n != wantFlags {
			t.Errorf("envd args %v hold %s %d times, want %d", args(objs), currentFlag, n, wantFlags)
		}
		if n := strings.Count(strings.Join(args(objs), "\n")+"\n", flag+"\n"); n != 1 {
			t.Errorf("envd args %v hold %s %d times, want once", args(objs), flag, n)
		}
		pod := get[map[string]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec")
		if get[string](t, named(t, get[[]any](t, pod, "volumes"), "recovery-pin"), "configMap", "name") != "recovery-pin" {
			t.Error("volume recovery-pin does not name ConfigMap recovery-pin")
		}
		mount := named(t, get[[]any](t, named(t, get[[]any](t, pod, "containers"), "envd"), "volumeMounts"), "recovery-pin")
		if get[string](t, mount, "mountPath") != "/run/envd/recovery-pin" || lookupOr(mount, "readOnly") != true {
			t.Errorf("mount of recovery-pin is %v", mount)
		}
		if lookupOr(cm, "metadata", "labels", "cell.poc.internal/harness") != "envd" {
			t.Error("recovery-pin lacks the harness label")
		}
	}
	noPin := func(t *testing.T, r result, log string) {
		t.Helper()
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		objs := objectsIn(t, r.stdout)
		if objs["ConfigMap envd-system/recovery-pin"] != nil || strings.Contains(strings.Join(args(objs), "\n"), "--recovery-pin") {
			t.Errorf("the render printed a recovery pin: %v", args(objs))
		}
		if n := strings.Count(r.stderr, log); n != 1 {
			t.Errorf("the render logged %d lines with %q, want 1:\n%s", n, log, r.stderr)
		}
		pod := get[map[string]any](t, objs["Deployment envd-system/envd"], "spec", "template", "spec")
		for _, v := range get[[]any](t, pod, "volumes") {
			if lookupOr(v, "name") == "recovery-pin" {
				t.Error("the pod mounts recovery-pin without the ConfigMap")
			}
		}
	}

	t.Run("genesis in management", func(t *testing.T) {
		r := renderEnvd(t, keysetsData(t, map[string]string{"recovery": genesis}), "POC_BUILD_ROOT="+recoveryRoot(t))
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		withPin(t, objectsIn(t, r.stdout), genesis, "")
	})
	const noGenesis = "holds no recovery genesis"
	t.Run("no key sets", func(t *testing.T) { noPin(t, renderEnvd(t), noGenesis) })
	t.Run("a later set only", func(t *testing.T) {
		noPin(t, renderEnvd(t, keysetsData(t, map[string]string{"recovery": later}), "POC_BUILD_ROOT="+recoveryRoot(t)), noGenesis)
	})
	t.Run("no keys.env", func(t *testing.T) {
		noPin(t, renderEnvd(t, keysetsData(t, map[string]string{"recovery": genesis})), "recovery/keys.env is absent, so envd gets no recovery pin")
	})
	t.Run("keys differ from keys.env", func(t *testing.T) {
		pubs := recoveryPubs()
		pubs[1] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, 32))
		r := renderEnvd(t, keysetsData(t, map[string]string{"recovery": genesis}), "POC_BUILD_ROOT="+recoveryRoot(t, pubs...))
		if r.err == nil || !strings.Contains(r.stderr, "at index 2") || r.stdout != "" {
			t.Errorf("err %v, stderr %q, stdout %d bytes; want a stop that names index 2 and prints nothing", r.err, r.stderr, len(r.stdout))
		}
	})
	writeChain := func(t *testing.T, links ...string) string {
		t.Helper()
		dir := recoveryRoot(t)
		if err := os.MkdirAll(filepath.Join(dir, "keysets"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "keysets", "recovery.chain.json"), []byte("["+strings.Join(links, ",")+"]"), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	t.Run("genesis of another chain", func(t *testing.T) {
		old := keysetEnvelope(t, "recovery", "dev", 1, 1, []map[string]string{{"id": "recovery-1", "kind": "ed25519", "data": pinKeyPub}})
		noPin(t, renderEnvd(t, keysetsData(t, map[string]string{"recovery": later}), "POC_BUILD_ROOT="+writeChain(t, old, recoverySet(t, "dev", 1, 2))), noGenesis)
	})
	t.Run("genesis in the cache", func(t *testing.T) {
		dir := writeChain(t, strings.TrimSpace(genesis), later)
		r := renderEnvd(t, keysetsData(t, map[string]string{"recovery": later}), "POC_BUILD_ROOT="+dir)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		withPin(t, objectsIn(t, r.stdout), strings.TrimSpace(genesis), later)
	})
	t.Run("pod template digest follows the pins", func(t *testing.T) {
		digest := func(recovery string, links ...string) string {
			t.Helper()
			r := renderEnvd(t, keysetsData(t, map[string]string{"recovery": recovery}), "POC_BUILD_ROOT="+writeChain(t, links...))
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			pod := get[map[string]any](t, objectsIn(t, r.stdout)["Deployment envd-system/envd"], "spec", "template", "metadata")
			return get[string](t, pod, "annotations", "poc.internal/recovery-pin-sha256")
		}
		g := strings.TrimSpace(genesis)
		third, fourth := digest(later, g, later), digest(recoverySet(t, "dev", 1, 4), g, recoverySet(t, "dev", 1, 4))
		only := digest(genesis, g)
		if third == fourth || third == only || fourth == only || len(third) != 64 {
			t.Errorf("digests %q, %q and %q must differ and hold 64 hex digits", third, fourth, only)
		}
		if again := digest(later, g, later); again != third {
			t.Errorf("the digest of one input changed: %q, %q", third, again)
		}
	})
	t.Run("current set with keys other than keys.env", func(t *testing.T) {
		dir := writeChain(t, strings.TrimSpace(genesis), later)
		pubs := recoveryPubs()
		pubs[3] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x7e}, 32))
		if err := os.WriteFile(filepath.Join(dir, "recovery", "keys.env"), []byte(keysEnv(pubs)), 0o644); err != nil {
			t.Fatal(err)
		}
		r := renderEnvd(t, keysetsData(t, map[string]string{"recovery": later}), "POC_BUILD_ROOT="+dir)
		if r.err == nil || !strings.Contains(r.stderr, "at index 4") || r.stdout != "" {
			t.Errorf("err %v, stderr %q, stdout %d bytes; want a stop that names index 4 and prints nothing", r.err, r.stderr, len(r.stdout))
		}
	})
	t.Run("fails closed", func(t *testing.T) {
		for name, env := range map[string][]string{
			"read fails":  {"STUB_KEYSETS_FAIL=1"},
			"not a set":   {keysetsData(t, map[string]string{"recovery": "{}"})},
			"another env": {keysetsData(t, map[string]string{"recovery": genesisSet(t, "recovery", "prod")})},
		} {
			if r := renderEnvd(t, env...); r.err == nil || strings.Contains(r.stdout, "Deployment") {
				t.Errorf("%s: err %v, stdout %d bytes, want a failure that prints nothing", name, r.err, len(r.stdout))
			}
		}
	})
}

// spireEgressPorts returns the ports of the egress rules of a policy that reach the SPIRE server pods.
func spireEgressPorts(t *testing.T, np object) []int {
	t.Helper()
	if np == nil {
		t.Fatal("no policy")
	}
	var out []int
	for _, rule := range get[[]any](t, np, "spec", "egress") {
		peers, _ := lookupOr(rule, "to").([]any)
		if slices.ContainsFunc(peers, func(p any) bool {
			return lookupOr(p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") == "spire-system" &&
				lookupOr(p, "podSelector", "matchLabels", "app.kubernetes.io/name") == "spire-server"
		}) {
			out = append(out, portList(t, rule)...)
		}
	}
	return out
}

// gateVariants are the two states of the gate rule: a live cell gives the attest gate on 8082, no live cell the server on 8081.
var gateVariants = []struct {
	name, kind string
	port       int
}{
	{"live cell", "STUB_KIND_CLUSTERS=management dev-cp rogue dev-cell-2", 8082},
	{"no live cell", "STUB_KIND_CLUSTERS=management dev-cp rogue", 8081},
}

// serverPodPort resolves the target port of Service spire-server to the port number of its container.
func serverPodPort(t *testing.T, objs map[string]object) int {
	t.Helper()
	target := lookupOr(get[[]any](t, objs["Service/spire-server"], "spec", "ports")[0], "targetPort")
	for _, c := range podContainers(serverPod(t, objs)) {
		list, _ := lookupOr(c, "ports").([]any)
		for _, p := range list {
			if lookupOr(p, "name") == target {
				return int(get[float64](t, p, "containerPort"))
			}
		}
	}
	t.Fatalf("no container port %v", target)
	return 0
}

// TestPlanePoliciesGatePort: a NetworkPolicy matches the pod port after the Service translation. So the harness plane policies of
// spire-system and the egress rules of the four dev-cp clients (envd, cell-controller, cell-gateway, otel-uplink) admit the
// pod port that Service spire-server targets: 8082 with a live cell, 8081 with none.
func TestPlanePoliciesGatePort(t *testing.T) {
	t.Parallel()
	for _, v := range gateVariants {
		t.Run(v.name, func(t *testing.T) {
			_, server := serverObjects(t, "dev-cp", v.kind)
			if got := serverPodPort(t, server); got != v.port {
				t.Fatalf("Service spire-server targets pod port %d, want %d", got, v.port)
			}
			r := renderEnvd(t, v.kind)
			if r.err != nil {
				t.Fatalf("envd render failed: %v\n%s", r.err, r.stderr)
			}
			envd := objectsIn(t, r.stdout)
			names := []string{"plane-envd", "plane-workloads"}
			if v.port == 8082 {
				names = append(names, "plane-cells")
			}
			for _, name := range names {
				spec := planePolicy(t, envd, "spire-system", name)
				if got := portList(t, get[[]any](t, spec, "ingress")[0]); !slices.Equal(got, []int{v.port}) {
					t.Errorf("spire-system/%s admits %v, want %d", name, got, v.port)
				}
			}
			for _, key := range keysOfObjects(envd) {
				if strings.HasPrefix(key, "NetworkPolicy spire-system/") {
					for _, rule := range get[[]any](t, envd[key], "spec", "ingress") {
						if got := portList(t, rule); !slices.Equal(got, []int{v.port}) {
							t.Errorf("%s admits %v, want only %d", key, got, v.port)
						}
					}
				}
			}
			clients := map[string]object{"envd": envd["NetworkPolicy envd-system/envd"]}
			for _, c := range []struct{ component, policy string }{
				{"cell-controller", "NetworkPolicy cell-controller-system/cell-controller"},
				{"cell-gateway", "NetworkPolicy gateway-system/cell-gateway"},
				{"otel-uplink", "NetworkPolicy observability-system/otel-uplink"},
			} {
				r := renderScript(t, c.component, "/ko-app/stub", append(append([]string{"STUB_CELL=dev-cp"}, bundleFacts...), v.kind)...)
				if r.err != nil {
					t.Fatalf("%s render failed: %v\n%s", c.component, r.err, r.stderr)
				}
				clients[c.component] = objectsIn(t, r.stdout)[c.policy]
			}
			for name, np := range clients {
				if got := spireEgressPorts(t, np); !slices.Equal(got, []int{v.port}) {
					t.Errorf("%s reaches the server on %v, want %d", name, got, v.port)
				}
			}
		})
	}
}

// TestEnvdSpireEgressFollowsGate: the egress rule of envd to the SPIRE server follows the gate rule.
func TestEnvdSpireEgressFollowsGate(t *testing.T) {
	t.Parallel()
	for _, v := range gateVariants {
		r := renderEnvd(t, v.kind)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		if got := spireEgressPorts(t, objectsIn(t, r.stdout)["NetworkPolicy envd-system/envd"]); !slices.Equal(got, []int{v.port}) {
			t.Errorf("%s: envd reaches the server on %v, want %d", v.name, got, v.port)
		}
	}
}
