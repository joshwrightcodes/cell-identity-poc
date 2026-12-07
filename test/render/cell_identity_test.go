package render

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/clusterjwt"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

var cellIdentityFacts = []string{
	"CELL_NAME=dev-cell-1",
	"SPIRE_SERVER_CLUSTER=dev-cp",
	"API_SERVER_IPS=172.18.0.5",
	"API_SERVER_PORT=6443",
	"API_SERVICE_IP=10.120.0.1",
	"DNS_SERVICE_IP=10.120.0.10",
}

func renderCellIdentity(t *testing.T, env ...string) result {
	t.Helper()
	return renderScript(t, "cell-identity", "/ko-app/cluster-jwt-agent", append(slices.Clone(cellIdentityFacts), env...)...)
}

func TestRenderCellIdentity(t *testing.T) {
	t.Parallel()
	r := renderCellIdentity(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docsIn(t, r.stdout, "cell-identity-system")
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(r.stdout, -1); slices.ContainsFunc(left, func(s string) bool { return s != "@CELL_NAME@" }) {
		t.Fatalf("render left tokens %v", left)
	}
	for _, want := range []string{
		"run hostsvc -- facts --cluster dev-cp",
		"kubectl --context kind-dev-cp -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server bundle show -socketPath /run/spire/sockets/api.sock -format pem",
	} {
		if !strings.Contains(r.log, want) {
			t.Fatalf("render did not run %q; it ran:\n%s", want, r.log)
		}
	}

	t.Run("every object carries the harness label", func(t *testing.T) {
		for key, o := range objs {
			if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != "cell-identity" {
				t.Errorf("%s has harness label %v, want cell-identity", key, v)
			}
		}
	})

	t.Run("namespace is restricted and outside the mesh", func(t *testing.T) {
		labels := get[map[string]any](t, objs["Namespace/cell-identity-system"], "metadata", "labels")
		if labels["pod-security.kubernetes.io/enforce"] != "restricted" || labels["istio-injection"] != "disabled" {
			t.Fatalf("namespace labels are %v", labels)
		}
	})

	t.Run("role allows tokens for the celld account only", func(t *testing.T) {
		rules := get[[]any](t, objs["Role/celld-token"], "rules")
		if len(rules) != 1 {
			t.Fatalf("got %d rules", len(rules))
		}
		r := rules[0]
		if !slices.Equal(get[[]any](t, r, "resources"), []any{"serviceaccounts/token"}) || !slices.Equal(get[[]any](t, r, "resourceNames"), []any{"celld"}) ||
			!slices.Equal(get[[]any](t, r, "verbs"), []any{"create"}) {
			t.Fatalf("rule is %v", r)
		}
		rb := objs["RoleBinding/celld-token"]
		if get[string](t, rb, "roleRef", "name") != "celld-token" || get[string](t, rb, "subjects", 0, "name") != "celld" {
			t.Fatalf("RoleBinding is %v", rb)
		}
	})

	t.Run("pod", func(t *testing.T) {
		dep := objs["Deployment/celld"]
		pod := get[map[string]any](t, dep, "spec", "template", "spec")
		if pod["shareProcessNamespace"] != true || pod["automountServiceAccountToken"] != false || pod["serviceAccountName"] != "celld" {
			t.Fatalf("pod spec is %v", pod)
		}
		sc := get[map[string]any](t, pod, "securityContext")
		if sc["runAsNonRoot"] != true || get[string](t, sc, "seccompProfile", "type") != "RuntimeDefault" {
			t.Fatalf("pod securityContext is %v", sc)
		}
		inits, mains := get[[]any](t, pod, "initContainers"), get[[]any](t, pod, "containers")
		if len(inits) != 1 || len(mains) != 2 {
			t.Fatalf("got %d init containers and %d containers", len(inits), len(mains))
		}
		users := map[string]float64{}
		for _, c := range append(slices.Clone(inits), mains...) {
			name := get[string](t, c, "name")
			if image := get[string](t, c, "image"); !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(image) {
				t.Fatalf("%s image %q is not pinned by digest", name, image)
			}
			csc := get[map[string]any](t, c, "securityContext")
			if csc["allowPrivilegeEscalation"] != false || csc["readOnlyRootFilesystem"] != true ||
				!slices.Equal(get[[]any](t, csc, "capabilities", "drop"), []any{"ALL"}) {
				t.Fatalf("%s securityContext is %v", name, csc)
			}
			users[name] = get[float64](t, csc, "runAsUser")
			if _, ok := c.(map[string]any)["ports"]; ok {
				t.Fatalf("%s declares ports", name)
			}
		}
		if users["celld"] != 65532 || users["spire-agent"] == 65532 || users["spire-agent"] == 0 ||
			users["install-agent-plugin"] == 0 || users["install-agent-plugin"] == 65532 || users["install-agent-plugin"] == users["spire-agent"] {
			t.Fatalf("container users are %v; celld must be 65532, and the agent and the installer two other non-root users", users)
		}
		var ttl float64
		for _, v := range get[[]any](t, pod, "volumes") {
			if v.(map[string]any)["name"] != "api-token" {
				continue
			}
			if e, ok := lookup(v, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds"); ok {
				ttl = e.(float64)
			}
		}
		if ttl != 600 {
			t.Fatalf("API token lifetime of the agent is %v seconds, want 600", ttl)
		}
		if got := get[string](t, inits[0], "image"); got != "localhost:5001/cluster-jwt-agent@"+r.digest {
			t.Fatalf("plugin image is %q", got)
		}
		if got := get[string](t, named(t, mains, "celld"), "image"); got != "localhost:5001/celld@"+r.digest {
			t.Fatalf("celld image is %q", got)
		}
		if ann := get[string](t, dep, "spec", "template", "metadata", "annotations", "cell.poc.internal/config-checksum"); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(ann) {
			t.Fatalf("config checksum annotation is %q", ann)
		}

		// Each of the two containers that call the API server mounts a projected token of its own, and only celld
		// and the agent share the socket. TestCellIdentityGatewayFlags checks the celld volumes.
		mounts := func(name string) []string {
			var out []string
			for _, m := range get[[]any](t, named(t, mains, name), "volumeMounts") {
				out = append(out, get[string](t, m, "name"))
			}
			return out
		}
		if m := mounts("celld"); !slices.Equal(m, []string{"agent-socket", "spire-trust-bundle", "mgmt-op-key", "approvers-pin", "keysets-pin", "celld-api-token", "bundle-store-token"}) {
			t.Fatalf("celld mounts %v", m)
		}
		if m := mounts("spire-agent"); !slices.Contains(m, "api-token") || !slices.Contains(m, "agent-socket") || !slices.Contains(m, "trust-bundle") {
			t.Fatalf("spire-agent mounts %v", m)
		}
		env := map[string]string{}
		for _, e := range get[[]any](t, named(t, mains, "celld"), "env") {
			v, _ := lookup(e, "value")
			s, _ := v.(string)
			env[get[string](t, e, "name")] = s
		}
		if env["SPIFFE_ENDPOINT_SOCKET"] != "unix:///run/spire/agent/agent.sock" || !strings.HasPrefix(env["OTEL_EXPORTER_OTLP_ENDPOINT"], "http://otel-collector.observability-system.") {
			t.Fatalf("celld env is %v", env)
		}
		var agentEnv []string
		for _, e := range get[[]any](t, named(t, mains, "spire-agent"), "env") {
			agentEnv = append(agentEnv, get[string](t, e, "name")+"="+get[string](t, e, "valueFrom", "fieldRef", "fieldPath"))
		}
		// The agent plugin reads these names, so they come from the wire contract of internal/clusterjwt.
		wantEnv := []string{
			clusterjwt.EnvPodName + "=metadata.name", clusterjwt.EnvPodUID + "=metadata.uid",
			clusterjwt.EnvPodNamespace + "=metadata.namespace", clusterjwt.EnvServiceAccount + "=spec.serviceAccountName",
		}
		if !slices.Equal(agentEnv, wantEnv) {
			t.Fatalf("spire-agent env is %v", agentEnv)
		}
		for _, v := range get[[]any](t, pod, "volumes") {
			if name, ok := lookup(v, "configMap", "name"); ok {
				if name == "approvers-pin" || name == "keysets-pin" {
					continue
				}
				if _, found := objs["ConfigMap/"+name.(string)]; !found {
					t.Fatalf("volume uses ConfigMap %v, which the render does not print", name)
				}
			}
			if _, ok := lookup(v, "hostPath"); ok {
				t.Fatalf("volume %v uses a host path", v)
			}
		}
	})

	t.Run("agent config", func(t *testing.T) {
		text := get[string](t, objs["ConfigMap/spire-agent"], "data", "agent.conf")
		var conf struct {
			Agent struct {
				ServerAddress   string `hcl:"server_address"`
				ServerPort      int    `hcl:"server_port"`
				TrustDomain     string `hcl:"trust_domain"`
				TrustBundlePath string `hcl:"trust_bundle_path"`
				LogFormat       string `hcl:"log_format"`
				SocketPath      string `hcl:"socket_path"`
				Insecure        bool   `hcl:"insecure_bootstrap"`
			} `hcl:"agent"`
		}
		if err := hcl.Decode(&conf, text); err != nil {
			t.Fatalf("agent.conf does not parse: %v", err)
		}
		a := conf.Agent
		if a.ServerAddress != "10.9.0.9" || a.ServerPort != 30081 || a.TrustDomain != "dev.env.poc.internal" || a.LogFormat != "json" ||
			a.TrustBundlePath != "/run/spire/bundle/bundle.crt" || a.SocketPath != "/run/spire/agent/agent.sock" || a.Insecure {
			t.Fatalf("agent block is %+v", a)
		}
		sum := sha256.Sum256([]byte(stubBinary))
		for _, want := range []string{
			`plugin_checksum = "` + hex.EncodeToString(sum[:]) + `"`,
			`plugin_cmd = "/run/spire/plugins/cluster-jwt-agent"`,
			`cell = "@CELL_NAME@"`,
			`WorkloadAttestor "unix"`,
			`KeyManager "disk"`,
			`directory = "/run/spire/data"`,
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("agent.conf lacks %q", want)
			}
		}
		if got := get[string](t, objs["ConfigMap/spire-trust-bundle"], "data", "bundle.crt"); strings.TrimSpace(got) != strings.TrimSpace(r.bundle) {
			t.Fatalf("trust bundle is %q", got)
		}
	})

	t.Run("network policy allows only the SPIRE and gateway node ports, the API server and the collector", func(t *testing.T) {
		var names []string
		for key := range objs {
			if name, ok := strings.CutPrefix(key, "NetworkPolicy/"); ok {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"allow-dns", "celld", "default-deny"}) {
			t.Fatalf("NetworkPolicies are %v", names)
		}
		deny := objs["NetworkPolicy/default-deny"]
		if types := get[[]any](t, deny, "spec", "policyTypes"); len(types) != 2 || len(get[map[string]any](t, deny, "spec", "podSelector")) != 0 {
			t.Fatalf("default-deny spec is %v", deny["spec"])
		}
		if spec := get[map[string]any](t, deny, "spec"); len(spec) != 2 {
			t.Fatalf("default-deny has rules: %v", spec)
		}
		np := objs["NetworkPolicy/celld"]
		if _, ok := lookup(np, "spec", "ingress"); ok {
			t.Fatal("the celld policy allows ingress")
		}
		var rules []string
		for _, rule := range get[[]any](t, np, "spec", "egress") {
			var peers []string
			for _, p := range get[[]any](t, rule, "to") {
				if cidr, ok := lookup(p, "ipBlock", "cidr"); ok {
					peers = append(peers, cidr.(string))
				} else {
					peer := "ns=" + get[string](t, p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")
					if app, ok := lookup(p, "podSelector", "matchLabels", "app.kubernetes.io/name"); ok {
						peer += "/app=" + app.(string)
					}
					peers = append(peers, peer)
				}
			}
			var ports []string
			for _, p := range get[[]any](t, rule, "ports") {
				ports = append(ports, fmt.Sprintf("%s/%d", get[string](t, p, "protocol"), int(get[float64](t, p, "port"))))
			}
			rules = append(rules, strings.Join(peers, ",")+" "+strings.Join(ports, ","))
		}
		want := []string{"10.9.0.9/32 TCP/30081", "10.9.0.9/32 TCP/30450,TCP/30451", "172.18.0.5/32 TCP/6443", "10.120.0.1/32 TCP/443", "ns=observability-system/app=otel-collector TCP/4317",
			"172.18.0.7/32 TCP/5000", "ns=cell-system/app=bundle-store TCP/5000"}
		if !slices.Equal(rules, want) {
			t.Fatalf("egress rules are %v, want %v", rules, want)
		}
		dns := objs["NetworkPolicy/allow-dns"]
		if cidr := get[string](t, dns, "spec", "egress", 0, "to", 1, "ipBlock", "cidr"); cidr != "10.120.0.10/32" {
			t.Fatalf("DNS service peer is %q", cidr)
		}
	})
}

// TestCellIdentityGatewayFlags checks what celld needs to bind and to claim work through the cell gateway: the
// flags, the four pod variables, the read-only projected API token that only celld and the agent mount, the mounts
// of the trust bundle and of the operation key, the checksums of both on the pod template, and ConfigMap mgmt-op-key
// with the live signing key of mgmtd. It also checks that the render names no mgmt-root, port 30447 or --bind- flag.
func TestCellIdentityGatewayFlags(t *testing.T) {
	t.Parallel()
	r := renderCellIdentity(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docsIn(t, r.stdout, "cell-identity-system")
	dep := objs["Deployment/celld"]
	pod := get[map[string]any](t, dep, "spec", "template", "spec")
	celld := named(t, get[[]any](t, pod, "containers"), "celld")
	// The four bundle flags follow these eight (TestCelldBundleFlags).
	if got, want := fmt.Sprint(get[[]any](t, celld, "args")[:8]), fmt.Sprint([]string{
		"--cell=dev-cell-1", "--env=dev", "--gateway=10.9.0.9:30450", "--gateway-bind=10.9.0.9:30451",
		"--gateway-id=spiffe://dev.env.poc.internal/cp/gateway", "--trust-bundle=/run/celld/trust-bundle/bundle.crt",
		"--op-key-dir=/run/celld/op-key", "--ops-namespace=cell-ops-system"}); got != want {
		t.Errorf("celld args are %s, want %s", got, want)
	}
	fields := map[string]string{}
	for _, e := range get[[]any](t, celld, "env") {
		if path, ok := lookup(e, "valueFrom", "fieldRef", "fieldPath"); ok {
			fields[get[string](t, e, "name")] = path.(string)
		}
	}
	if want := map[string]string{"POD_NAME": "metadata.name", "POD_UID": "metadata.uid", "POD_NAMESPACE": "metadata.namespace", "SERVICE_ACCOUNT": "spec.serviceAccountName"}; !reflect.DeepEqual(fields, want) {
		t.Errorf("celld pod variables are %v, want %v", fields, want)
	}
	mounts := map[string]map[string]any{}
	for _, m := range get[[]any](t, celld, "volumeMounts") {
		mounts[get[string](t, m, "name")] = m.(map[string]any)
	}
	for name, path := range map[string]string{"spire-trust-bundle": "/run/celld/trust-bundle", "mgmt-op-key": "/run/celld/op-key",
		"celld-api-token": "/var/run/secrets/kubernetes.io/serviceaccount"} {
		m := mounts[name]
		if m == nil || m["mountPath"] != path || m["readOnly"] != true {
			t.Errorf("celld mount %s is %v, want a read-only mount at %s", name, m, path)
		}
	}
	volumes := get[[]any](t, pod, "volumes")
	for name, cm := range map[string]string{"spire-trust-bundle": "spire-trust-bundle", "mgmt-op-key": "mgmt-op-key"} {
		if got := get[string](t, named(t, volumes, name), "configMap", "name"); got != cm {
			t.Errorf("volume %s is ConfigMap %s, want %s", name, got, cm)
		}
	}
	token := named(t, volumes, "celld-api-token")
	if get[float64](t, token, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds") != 3600 || get[string](t, token, "projected", "sources", 0, "serviceAccountToken", "path") != "token" {
		t.Errorf("volume celld-api-token is %v, want a projected token with the path token and 3600 s", token)
	}
	// The token goes only to the containers that call the API server: celld for its token requests and its operation
	// records, and the agent for its own. The installer gets none.
	for _, c := range append(slices.Clone(get[[]any](t, pod, "initContainers")), get[[]any](t, pod, "containers")...) {
		name := get[string](t, c, "name")
		for _, m := range get[[]any](t, c, "volumeMounts") {
			if get[string](t, m, "mountPath") == "/var/run/secrets/kubernetes.io/serviceaccount" && name != "celld" && name != "spire-agent" {
				t.Errorf("container %s mounts the API token", name)
			}
		}
	}
	if _, ok := objs["ConfigMap/mgmt-root"]; ok {
		t.Error("the render still prints ConfigMap mgmt-root")
	}
	if strings.Contains(r.stdout, "mgmt-root") || strings.Contains(r.stdout, "30447") || strings.Contains(r.stdout, "--bind-") {
		t.Error("the render still names mgmt-root, port 30447 or a --bind- flag")
	}

	// The key ConfigMap holds the stub signing key of mgmtd, and both checksums on the pod template follow the content.
	key := objs["ConfigMap/mgmt-op-key"]
	if key == nil || get[string](t, key, "data", "op.pub") != stubMgmtKey {
		t.Fatalf("ConfigMap mgmt-op-key is %v, want op.pub = %s", key, stubMgmtKey)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	ann := get[map[string]any](t, dep, "spec", "template", "metadata", "annotations")
	if ann["poc.internal/op-key-sha256"] != sum(stubMgmtKey) || get[string](t, key, "metadata", "annotations", "poc.internal/op-key-sha256") != sum(stubMgmtKey) {
		t.Errorf("op key checksum is %v, want %s", ann["poc.internal/op-key-sha256"], sum(stubMgmtKey))
	}
	if ann["poc.internal/trust-bundle-sha256"] != sum(strings.TrimRight(r.bundle, "\n")) && ann["poc.internal/trust-bundle-sha256"] != sum(r.bundle) {
		t.Errorf("trust bundle checksum is %v, want the SHA-256 of the bundle", ann["poc.internal/trust-bundle-sha256"])
	}
	other := renderCellIdentity(t, "STUB_MGMT_KEY="+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	if other.err != nil {
		t.Fatalf("render with another key failed: %v\n%s", other.err, other.stderr)
	}
	annOther := get[map[string]any](t, docsIn(t, other.stdout, "cell-identity-system")["Deployment/celld"], "spec", "template", "metadata", "annotations")
	if annOther["poc.internal/op-key-sha256"] == ann["poc.internal/op-key-sha256"] {
		t.Error("a new signing key leaves the op key checksum as it was, so the pod would not restart")
	}
	// A render in another cell names that cell.
	r2 := renderCellIdentity(t, "CELL_NAME=dev-cell-2")
	celld2 := named(t, get[[]any](t, get[map[string]any](t, docsIn(t, r2.stdout, "cell-identity-system")["Deployment/celld"], "spec", "template", "spec"), "containers"), "celld")
	if args := fmt.Sprint(get[[]any](t, celld2, "args")); !strings.Contains(args, "--cell=dev-cell-2") {
		t.Errorf("celld args in dev-cell-2 are %s", args)
	}
}

// TestCellOpsNamespace checks the namespace of the operation records: restricted, out of the mesh, a default deny,
// no pod, and Role celld-ops with only the five ConfigMap verbs, bound to the celld account of cell-identity-system.
func TestCellOpsNamespace(t *testing.T) {
	t.Parallel()
	r := renderCellIdentity(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	all := objectsIn(t, r.stdout)
	objs := map[string]object{}
	for _, o := range all {
		if v, _ := lookup(o, "metadata", "namespace"); v == "cell-ops-system" {
			objs[get[string](t, o, "kind")+"/"+get[string](t, o, "metadata", "name")] = o
		}
	}
	ns := all["Namespace cell-ops-system"]
	if ns == nil {
		t.Fatal("the render prints no Namespace cell-ops-system")
	}
	if labels := get[map[string]any](t, ns, "metadata", "labels"); labels["pod-security.kubernetes.io/enforce"] != "restricted" || labels["istio-injection"] != "disabled" ||
		labels["cell.poc.internal/harness"] != "cell-identity" {
		t.Errorf("namespace labels are %v", labels)
	}
	var kinds []string
	for key, o := range objs {
		kinds = append(kinds, key)
		if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != "cell-identity" {
			t.Errorf("%s has harness label %v, want cell-identity", key, v)
		}
	}
	slices.Sort(kinds)
	if want := []string{"NetworkPolicy/default-deny", "Role/celld-ops", "RoleBinding/celld-ops"}; !slices.Equal(kinds, want) {
		t.Fatalf("objects in cell-ops-system are %v, want %v", kinds, want)
	}
	deny := objs["NetworkPolicy/default-deny"]
	if len(get[[]any](t, deny, "spec", "policyTypes")) != 2 || len(get[map[string]any](t, deny, "spec", "podSelector")) != 0 || len(get[map[string]any](t, deny, "spec")) != 2 {
		t.Errorf("default-deny spec is %v", deny["spec"])
	}
	rules := get[[]any](t, objs["Role/celld-ops"], "rules")
	if len(rules) != 1 || fmt.Sprint(lookupOr(rules[0], "resources")) != "[configmaps]" || fmt.Sprint(lookupOr(rules[0], "apiGroups")) != "[]" ||
		fmt.Sprint(lookupOr(rules[0], "verbs")) != "[create get list update delete]" {
		t.Errorf("Role celld-ops rules are %v, want configmaps with create, get, list, update, delete only", rules)
	}
	if _, ok := lookup(rules[0], "resourceNames"); ok {
		t.Error("Role celld-ops has resourceNames, and create cannot name an object")
	}
	rb := objs["RoleBinding/celld-ops"]
	if get[string](t, rb, "roleRef", "name") != "celld-ops" || len(get[[]any](t, rb, "subjects")) != 1 ||
		get[string](t, rb, "subjects", 0, "name") != "celld" || get[string](t, rb, "subjects", 0, "namespace") != "cell-identity-system" ||
		get[string](t, rb, "subjects", 0, "kind") != "ServiceAccount" {
		t.Errorf("RoleBinding celld-ops is %v", rb)
	}
}

func TestRenderCellIdentityChecksumDiffersByCell(t *testing.T) {
	t.Parallel()
	sums := map[string]string{}
	for _, cell := range []string{"dev-cell-1", "dev-cell-2", "dev-cell-1 again"} {
		r := renderCellIdentity(t, "CELL_NAME="+strings.TrimSuffix(cell, " again"))
		if r.err != nil {
			t.Fatalf("render for %s failed: %v\n%s", cell, r.err, r.stderr)
		}
		sums[cell] = get[string](t, docsIn(t, r.stdout, "cell-identity-system")["Deployment/celld"],
			"spec", "template", "metadata", "annotations", "cell.poc.internal/config-checksum")
	}
	if sums["dev-cell-1"] == sums["dev-cell-2"] {
		t.Fatalf("both cells have config checksum %s", sums["dev-cell-1"])
	}
	if sums["dev-cell-1"] != sums["dev-cell-1 again"] {
		t.Fatalf("two renders of dev-cell-1 have checksums %s and %s", sums["dev-cell-1"], sums["dev-cell-1 again"])
	}
}

func TestRenderCellIdentityFailsClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		env  []string
		want string
	}{
		{"no management signing key", []string{"STUB_NO_MGMT_KEY=1"}, "ConfigMap mgmt-system/mgmt-signing-pub is absent. Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"},
		{"no SPIRE server", []string{"STUB_NO_SERVER=1"}, "could not read the trust bundle from spire-server-0 in dev-cp. Run CELL=dev-cp mise run cell:up first"},
		{"bundle with other text", []string{"STUB_BAD_BUNDLE=1"}, "trust bundle holds text other than PEM certificates"},
		{"bundle of another trust domain", []string{"STUB_TRUST_DOMAIN=rogue.example"}, "want spiffe://dev.env.poc.internal"},
		{"server cluster without facts", []string{"SPIRE_SERVER_CLUSTER=bad-facts"}, "no host service facts for bad-facts"},
		{"server cluster without node address", []string{"SPIRE_SERVER_CLUSTER=no-ip"}, "node address of no-ip"},
		{"no images file", []string{"STUB_IMAGES=missing"}, "Run mise run images first"},
		{"stale images file", []string{"STUB_IMAGES=stale"}, "Run mise run images again"},
		{"bad API server address", []string{"API_SERVER_IPS=api.example"}, "not IPv4"},
		{"no registry mirror", []string{"STUB_REGISTRY_FAIL=1"}, "no registry mirror address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := renderCellIdentity(t, tc.env...)
			if r.err == nil {
				t.Fatal("render succeeded")
			}
			if r.stdout != "" {
				t.Fatalf("render printed manifests on failure:\n%s", r.stdout)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("stderr %q does not contain %q", r.stderr, tc.want)
			}
		})
	}
}

// TestCellIdentityNextKey: while mgmtd has staged a key, ConfigMap mgmt-op-key holds both files, op.pub with the live key and
// op.next.pub with the staged key, and the checksum of the ConfigMap and of the pod template covers both, so the stage pass
// restarts celld. The staged key must match `mgmt -- status`: a next.pub that mgmtd did not stage, a stagedKey with no next.pub,
// and a next.pub with another hash each fail the render, and MGMT_KEY_ACCEPT_CHANGE does not override it. With nothing staged,
// the ConfigMap holds op.pub only.
func TestCellIdentityNextKey(t *testing.T) {
	t.Parallel()
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	next := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

	t.Run("staged key", func(t *testing.T) {
		r := renderCellIdentity(t, "STUB_NEXT_PUB="+next)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		objs := docsIn(t, r.stdout, "cell-identity-system")
		key := objs["ConfigMap/mgmt-op-key"]
		if key == nil || get[string](t, key, "data", "op.pub") != stubMgmtKey || get[string](t, key, "data", "op.next.pub") != next {
			t.Fatalf("ConfigMap mgmt-op-key is %v, want op.pub = %s and op.next.pub = %s", key, stubMgmtKey, next)
		}
		want := sum(stubMgmtKey + "\n" + next)
		ann := get[map[string]any](t, objs["Deployment/celld"], "spec", "template", "metadata", "annotations")
		if got := get[string](t, key, "metadata", "annotations", "poc.internal/op-key-sha256"); got != want || ann["poc.internal/op-key-sha256"] != want {
			t.Errorf("op key checksums are %s (ConfigMap) and %v (pod template), want %s over both keys", got, ann["poc.internal/op-key-sha256"], want)
		}
		plain := renderCellIdentity(t)
		if plain.err != nil {
			t.Fatal(plain.err)
		}
		plainAnn := get[map[string]any](t, docsIn(t, plain.stdout, "cell-identity-system")["Deployment/celld"], "spec", "template", "metadata", "annotations")
		if plainAnn["poc.internal/op-key-sha256"] == ann["poc.internal/op-key-sha256"] {
			t.Error("the pod template checksum is the same with and without a staged key, so the stage pass would not restart celld")
		}
	})

	t.Run("nothing staged", func(t *testing.T) {
		r := renderCellIdentity(t)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		key := docsIn(t, r.stdout, "cell-identity-system")["ConfigMap/mgmt-op-key"]
		if data := get[map[string]any](t, key, "data"); len(data) != 1 || data["op.pub"] != stubMgmtKey {
			t.Errorf("ConfigMap mgmt-op-key data is %v, want op.pub only", data)
		}
		if get[string](t, key, "metadata", "annotations", "poc.internal/op-key-sha256") != sum(stubMgmtKey) {
			t.Errorf("the checksum with no staged key is not the SHA-256 of op.pub")
		}
	})

	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"next.pub with another hash than stagedKey", []string{"STUB_NEXT_PUB=" + next, "STUB_STAGED_KEY=" + strings.Repeat("0", 64)}, "has the SHA-256"},
		{"stagedKey and no next.pub", []string{"STUB_STAGED_KEY=" + strings.Repeat("a", 64)}, "next.pub is not the base64 of 32 bytes"},
		{"next.pub that is not a key", []string{"STUB_NEXT_PUB=bm90LWEta2V5", "STUB_STAGED_KEY=" + strings.Repeat("a", 64)}, "next.pub is not the base64 of 32 bytes"},
		{"next.pub while mgmtd is not Ready", []string{"STUB_NEXT_PUB=" + next, "STUB_MGMTD_DOWN=1"}, "mgmtd-0 is not Ready"},
		{"no override", []string{"STUB_NEXT_PUB=" + next, "STUB_STAGED_KEY=" + strings.Repeat("0", 64), "MGMT_KEY_ACCEPT_CHANGE=1"}, "has the SHA-256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := renderCellIdentity(t, tc.env...)
			if r.err == nil {
				t.Fatalf("the render succeeded, want a failure with %q:\n%s", tc.want, r.stdout)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Errorf("stderr %q does not contain %q", r.stderr, tc.want)
			}
			if strings.Contains(r.stdout, "op.next.pub") {
				t.Error("the failed render still printed a staged key")
			}
		})
	}
}

// cellObjects renders cell-identity for dev-cell-1 and returns every object, keyed as "<Kind> <namespace>/<name>", or
// "<Kind> <name>" for a cluster object.
func cellObjects(t *testing.T, env ...string) map[string]object {
	t.Helper()
	r := renderCellIdentity(t, env...)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	return objectsIn(t, r.stdout)
}

// TestCelldBundleFlags checks what celld needs to apply signed bundle sets: the four bundle flags with the mirror address
// from the host service, the store token that only celld mounts (projected, audience bundle-store, 600 s, read only), and
// the memory limit of 256Mi, which is a hypothesis that the live part of M8 measures.
func TestCelldBundleFlags(t *testing.T) {
	t.Parallel()
	objs := cellObjects(t)
	dep := objs["Deployment cell-identity-system/celld"]
	pod := get[map[string]any](t, dep, "spec", "template", "spec")
	celld := named(t, get[[]any](t, pod, "containers"), "celld")
	args := get[[]any](t, celld, "args")
	if len(args) < 8 {
		t.Fatalf("celld has %d args", len(args))
	}
	if got, want := fmt.Sprint(args[8:13]), fmt.Sprint([]string{
		"--bundle-mirror=172.18.0.7:5000",
		"--bundle-store=bundle-store.cell-system.svc.cluster.local:5000",
		"--bundle-store-token=/var/run/secrets/bundle-store/token",
		"--bundle-health-timeout=5m",
		"--bundle-refill-every=60s"}); got != want {
		t.Errorf("the bundle flags are %s, want %s", got, want)
	}
	// The root guard flag, the two approval flags and the three key set flags follow (TestCelldRootGuardFlag,
	// TestCelldApprovalFlags, TestCelldKeysetFlags).
	if len(args) != 19 {
		t.Errorf("celld has %d args, want 19", len(args))
	}
	other := cellObjects(t, "STUB_REGISTRY_IP=172.18.0.99")
	otherArgs := get[[]any](t, named(t, get[[]any](t, get[map[string]any](t, other["Deployment cell-identity-system/celld"], "spec", "template", "spec"), "containers"), "celld"), "args")
	if !slices.Contains(otherArgs, any("--bundle-mirror=172.18.0.99:5000")) {
		t.Errorf("another mirror address gives the args %v", otherArgs)
	}

	vol := named(t, get[[]any](t, pod, "volumes"), "bundle-store-token")
	sources := get[[]any](t, vol, "projected", "sources")
	if len(sources) != 1 {
		t.Fatalf("volume bundle-store-token has %d sources, want the token alone: %v", len(sources), vol)
	}
	tok := get[map[string]any](t, sources[0], "serviceAccountToken")
	if tok["audience"] != "bundle-store" || tok["expirationSeconds"] != float64(600) || tok["path"] != "token" {
		t.Errorf("the store token is %v, want audience bundle-store, 600 s and path token", tok)
	}
	users := map[string]bool{}
	for _, c := range append(slices.Clone(get[[]any](t, pod, "initContainers")), get[[]any](t, pod, "containers")...) {
		for _, m := range get[[]any](t, c, "volumeMounts") {
			if get[string](t, m, "name") != "bundle-store-token" {
				continue
			}
			users[get[string](t, c, "name")] = true
			if get[string](t, m, "mountPath") != "/var/run/secrets/bundle-store" || m.(map[string]any)["readOnly"] != true {
				t.Errorf("the store token mount is %v, want a read-only mount at /var/run/secrets/bundle-store", m)
			}
		}
	}
	if len(users) != 1 || !users["celld"] {
		t.Errorf("containers that mount the store token: %v, want celld alone", users)
	}
	if got := get[string](t, celld, "resources", "limits", "memory"); got != "256Mi" {
		t.Errorf("celld memory limit is %s, want 256Mi", got)
	}
	if pod["automountServiceAccountToken"] != false {
		t.Error("the pod mounts the default API token")
	}
}

// argoApps returns the Applications that the apply engine of a role may patch: root, for a refresh and to terminate its
// sync on a rollback, and the Application of each component of the role in allow.json, to terminate its sync.
func argoApps(t *testing.T, role string) []string {
	t.Helper()
	comps := slices.Sorted(maps.Keys(bundle.DefaultPolicy().Roles[role].Components))
	if len(comps) == 0 || slices.Contains(comps, "root") {
		t.Fatalf("allow.json lists the components %v for role %s", comps, role)
	}
	return append([]string{"root"}, comps...)
}

// argoRules returns the rules of the Role of the apply engine in argocd: list Applications, and patch only the
// Applications that names gives.
func argoRules(names []string) string {
	return `[map[apiGroups:[argoproj.io] resources:[applications] verbs:[list]] map[apiGroups:[argoproj.io] resourceNames:` +
		fmt.Sprint(names) + ` resources:[applications] verbs:[patch]]]`
}

// TestCelldRBACExact checks every right that the apply engine needs, and no other: Role celld-argocd in argocd (list
// Applications, and patch only root and the Application of each component of role cell), ClusterRole celld-netpol-read
// (list NetworkPolicies), and a binding of each to the celld account of cell-identity-system. Every object carries the
// harness label.
func TestCelldRBACExact(t *testing.T) {
	t.Parallel()
	objs := cellObjects(t)
	role := objs["Role argocd/celld-argocd"]
	if role == nil {
		t.Fatal("the render prints no Role celld-argocd in argocd")
	}
	wantRules := argoRules(argoApps(t, "cell"))
	if got := fmt.Sprint(get[[]any](t, role, "rules")); got != wantRules {
		t.Errorf("Role celld-argocd rules are %s, want %s", got, wantRules)
	}
	cr := objs["ClusterRole celld-netpol-read"]
	if cr == nil {
		t.Fatal("the render prints no ClusterRole celld-netpol-read")
	}
	if got, want := fmt.Sprint(get[[]any](t, cr, "rules")), `[map[apiGroups:[networking.k8s.io] resources:[networkpolicies] verbs:[list]]]`; got != want {
		t.Errorf("ClusterRole celld-netpol-read rules are %s, want %s", got, want)
	}
	subject := `[map[kind:ServiceAccount name:celld namespace:cell-identity-system]]`
	for key, want := range map[string]string{"RoleBinding argocd/celld-argocd": "Role celld-argocd", "ClusterRoleBinding celld-netpol-read": "ClusterRole celld-netpol-read"} {
		b := objs[key]
		if b == nil {
			t.Fatalf("the render prints no %s", key)
		}
		if got := get[string](t, b, "roleRef", "kind") + " " + get[string](t, b, "roleRef", "name"); got != want || get[string](t, b, "roleRef", "apiGroup") != "rbac.authorization.k8s.io" {
			t.Errorf("%s binds %s, want %s", key, got, want)
		}
		if got := fmt.Sprint(get[[]any](t, b, "subjects")); got != subject {
			t.Errorf("%s has the subjects %s, want %s", key, got, subject)
		}
	}
	var rights []string
	for key, o := range objs {
		if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != "cell-identity" {
			t.Errorf("%s has harness label %v, want cell-identity", key, v)
		}
		if strings.HasPrefix(key, "Role ") || strings.HasPrefix(key, "ClusterRole ") {
			rights = append(rights, key)
		}
	}
	slices.Sort(rights)
	if want := []string{"ClusterRole celld-netpol-read", "Role argocd/celld-argocd", "Role cell-identity-system/celld-token", "Role cell-identity-system/celld-trust-bundle", "Role cell-ops-system/celld-ops"}; !slices.Equal(rights, want) {
		t.Errorf("the render prints the roles %v, want %v", rights, want)
	}
}

// TestArgoPatchNamesFollowAllowList checks that the renders of celld and envd take the Applications that the engine
// may patch from the allow list at render time: a component that the allow list adds to a role appears in the Role of
// that role.
func TestArgoPatchNamesFollowAllowList(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../internal/bundle/allow.json")
	if err != nil {
		t.Fatal(err)
	}
	var allow map[string]any
	if err := json.Unmarshal(body, &allow); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"cell", "cp"} {
		get[map[string]any](t, allow, "roles", role, "components")["zz-extra"] = "platform"
	}
	out, err := json.Marshal(allow)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "allow.json")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		role, key string
		objects   func(*testing.T, ...string) map[string]object
	}{
		{"cell", "Role argocd/celld-argocd", cellObjects},
		{"cp", "Role argocd/envd-argocd", envdObjects},
	} {
		t.Run(tc.role, func(t *testing.T) {
			role := tc.objects(t, "BUNDLE_ALLOW_JSON="+path)[tc.key]
			if role == nil {
				t.Fatalf("the render prints no %s", tc.key)
			}
			want := argoRules(append(argoApps(t, tc.role), "zz-extra"))
			if got := fmt.Sprint(get[[]any](t, role, "rules")); got != want {
				t.Errorf("%s rules are %s, want %s", tc.key, got, want)
			}
		})
	}
}

// TestCelldMirrorRule checks flow N45 (celld to the registry mirror on the kind network, port 5000) and flow N46 (celld to the
// pods of bundle-store, port 5000), as the last two egress rules of policy celld. The mirror address comes from the host
// service, and a render without it fails.
func TestCelldMirrorRule(t *testing.T) {
	t.Parallel()
	rules := func(env ...string) []any {
		np := cellObjects(t, env...)["NetworkPolicy cell-identity-system/celld"]
		return get[[]any](t, np, "spec", "egress")
	}
	for _, ip := range []string{"172.18.0.7", "172.18.0.99"} {
		egress := rules("STUB_REGISTRY_IP=" + ip)
		if len(egress) != 7 {
			t.Fatalf("policy celld has %d egress rules, want 7", len(egress))
		}
		mirror, store := egress[5], egress[6]
		if got, want := fmt.Sprint(mirror), "map[ports:[map[port:5000 protocol:TCP]] to:[map[ipBlock:map[cidr:"+ip+"/32]]]]"; got != want {
			t.Errorf("rule N45 is %s, want %s", got, want)
		}
		wantStore := "map[ports:[map[port:5000 protocol:TCP]] to:[map[namespaceSelector:map[matchLabels:map[kubernetes.io/metadata.name:cell-system]] podSelector:map[matchLabels:map[app.kubernetes.io/name:bundle-store]]]]]"
		if got := fmt.Sprint(store); got != wantStore {
			t.Errorf("rule N46 is %s, want %s", got, wantStore)
		}
	}
	r := renderCellIdentity(t, "STUB_REGISTRY_FAIL=1")
	if r.err == nil || r.stdout != "" || !strings.Contains(r.stderr, "no registry mirror address") {
		t.Errorf("a render without the mirror address: err %v, stdout %q, stderr %q", r.err, r.stdout, r.stderr)
	}
}

// TestCellStorePlanePolicy checks the harness plane policy cell-system/plane-celld-store: every pod of cell-system, one ingress
// rule from the celld pods of cell-identity-system on port 5000, no egress, and the harness label. The pod selector is empty,
// so a bundle cannot move the store out of the policy by a label.
func TestCellStorePlanePolicy(t *testing.T) {
	t.Parallel()
	np := cellObjects(t)["NetworkPolicy cell-system/plane-celld-store"]
	if np == nil {
		t.Fatal("the render prints no NetworkPolicy plane-celld-store in cell-system")
	}
	spec := get[map[string]any](t, np, "spec")
	if len(get[map[string]any](t, spec, "podSelector")) != 0 {
		t.Errorf("podSelector is %v, want {}", spec["podSelector"])
	}
	if got := fmt.Sprint(spec["policyTypes"]); got != "[Ingress]" {
		t.Errorf("policyTypes is %s, want [Ingress]", got)
	}
	want := "[map[from:[map[namespaceSelector:map[matchLabels:map[kubernetes.io/metadata.name:cell-identity-system]] podSelector:map[matchLabels:map[app.kubernetes.io/name:celld]]]] ports:[map[port:5000 protocol:TCP]]]]"
	if got := fmt.Sprint(spec["ingress"]); got != want {
		t.Errorf("ingress is %s, want %s", got, want)
	}
	if _, ok := spec["egress"]; ok || len(spec) != 3 {
		t.Errorf("spec is %v, want podSelector, policyTypes and ingress only", spec)
	}
	if v, _ := lookup(np, "metadata", "labels", "cell.poc.internal/harness"); v != "cell-identity" {
		t.Errorf("harness label is %v", v)
	}
	// The allow-list names this policy as a plane policy of role cell, so the engine refuses a bundle that blocks it.
	if !slices.Contains(bundle.DefaultPolicy().Roles["cell"].PlanePolicies, bundle.PolicyRef{Namespace: "cell-system", Name: "plane-celld-store"}) {
		t.Error("allow.json lacks the plane policy cell-system/plane-celld-store for role cell")
	}
}

// celExprBalanced reports whether the brackets and the quotes of a CEL text pair up. It is the only check of the text that
// the render tests can make, because no CEL library is in the module graph, and the live part runs a server dry run.
func celExprBalanced(expr string) bool {
	var stack []rune
	var quote rune
	pairs := map[rune]rune{')': '(', ']': '['}
	for _, r := range expr {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '(' || r == '[':
			stack = append(stack, r)
		case r == ')' || r == ']':
			if len(stack) == 0 || stack[len(stack)-1] != pairs[r] {
				return false
			}
			stack = stack[:len(stack)-1]
		}
	}
	return quote == 0 && len(stack) == 0
}

const celController = "request.userInfo.username == 'system:serviceaccount:argocd:argocd-application-controller'"

// quotedList prints names as a CEL list: ['a', 'b'].
func quotedList(names []string) string {
	return "['" + strings.Join(names, "', '") + "']"
}

// TestHarnessGuardRender checks ValidatingAdmissionPolicy bundles-spare-harness and its binding in a cell: the controller of
// Argo CD may not create, change or delete an object in a harness namespace of role cell, and may not touch an object that
// has the harness label before or after the request. The lists come from allow.json, failurePolicy is Fail, and the binding
// denies for every namespace. Both objects carry the harness label themselves.
func TestHarnessGuardRender(t *testing.T) {
	t.Parallel()
	t.Run("cell", func(t *testing.T) { checkHarnessGuard(t, cellObjects(t), "cell", "cell-identity") })
	t.Run("cp", func(t *testing.T) { checkHarnessGuard(t, envdObjects(t), "cp", "envd") })
}

// checkHarnessGuard checks the guard objects of a render for a role, and the harness label of the component that prints them.
func checkHarnessGuard(t *testing.T, objs map[string]object, roleName, component string) {
	t.Helper()
	role := bundle.DefaultPolicy().Roles[roleName]
	var names []string
	for _, o := range role.HarnessClusterObjects {
		if o.Name == "bundles-spare-harness" {
			names = append(names, o.Kind)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}) {
		t.Fatalf("allow.json names the kinds %v for bundles-spare-harness", names)
	}
	vap := objs["ValidatingAdmissionPolicy bundles-spare-harness"]
	if vap == nil {
		t.Fatal("the render prints no ValidatingAdmissionPolicy bundles-spare-harness")
	}
	spec := get[map[string]any](t, vap, "spec")
	if spec["failurePolicy"] != "Fail" {
		t.Errorf("failurePolicy is %v, want Fail", spec["failurePolicy"])
	}
	if got, want := fmt.Sprint(spec["matchConstraints"]), "map[resourceRules:[map[apiGroups:[*] apiVersions:[*] operations:[CREATE UPDATE DELETE] resources:[*/*] scope:*]]]"; got != want {
		t.Errorf("matchConstraints is %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(spec["matchConditions"]), "[map[expression:"+celController+" name:argocd-controller]]"; got != want {
		t.Errorf("matchConditions is %s, want %s", got, want)
	}
	wantExpr := []string{
		"!has(request.namespace) || !(request.namespace in " + quotedList(role.HarnessNamespaces) + ")",
		"oldObject == null || !has(oldObject.metadata.labels) || !('" + harnessLabel + "' in oldObject.metadata.labels)",
		"object == null || !has(object.metadata.labels) || !('" + harnessLabel + "' in object.metadata.labels)",
	}
	vals := get[[]any](t, spec, "validations")
	if len(vals) != len(wantExpr) {
		t.Fatalf("the policy has %d validations, want %d", len(vals), len(wantExpr))
	}
	for i, want := range wantExpr {
		if got := get[string](t, vals[i], "expression"); got != want {
			t.Errorf("validation %d is %q, want %q", i, got, want)
		}
		if !celExprBalanced(want) || get[string](t, vals[i], "reason") != "Forbidden" || get[string](t, vals[i], "message") == "" {
			t.Errorf("validation %d is %v, want balanced text, reason Forbidden and a message", i, vals[i])
		}
	}
	wantNamespaces := map[string][]string{"cell": {"cell-identity-system", "cell-ops-system", "mesh-view-system"}, "cp": {"envd-system", "gateway-system", "cell-controller-system"}}[roleName]
	if !slices.Equal(role.HarnessNamespaces, wantNamespaces) {
		t.Errorf("allow.json harness namespaces of role %s are %v, want %v", roleName, role.HarnessNamespaces, wantNamespaces)
	}
	if roleName == "cp" && objs["ValidatingAdmissionPolicy bundles-app-limits"] != nil {
		t.Error("the render of role cp prints bundles-app-limits, which only role cell has")
	}
	b := objs["ValidatingAdmissionPolicyBinding bundles-spare-harness"]
	if b == nil {
		t.Fatal("the render prints no binding bundles-spare-harness")
	}
	if got, want := fmt.Sprint(get[map[string]any](t, b, "spec")), "map[policyName:bundles-spare-harness validationActions:[Deny]]"; got != want {
		t.Errorf("binding spec is %s, want %s", got, want)
	}
	for _, o := range []object{vap, b} {
		if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != component {
			t.Errorf("%s has harness label %v, want %s", objName(o), v, component)
		}
	}
}

// TestAppLimitsRender checks ValidatingAdmissionPolicy bundles-app-limits and its binding: for an object of the Argo CD
// controller whose tracking ID starts with one name of appComponents (one match for each name), it denies a Service that is
// not ClusterIP or has externalIPs, a Deployment with the sidecar opt-out, an object that has the harness label, and a
// Secret of type kubernetes.io/service-account-token.
func TestAppLimitsRender(t *testing.T) {
	t.Parallel()
	objs := cellObjects(t)
	apps := bundle.DefaultPolicy().Roles["cell"].AppComponents
	if len(apps) == 0 {
		t.Fatal("allow.json lists no app component for role cell")
	}
	vap := objs["ValidatingAdmissionPolicy bundles-app-limits"]
	if vap == nil {
		t.Fatal("the render prints no ValidatingAdmissionPolicy bundles-app-limits")
	}
	spec := get[map[string]any](t, vap, "spec")
	if spec["failurePolicy"] != "Fail" {
		t.Errorf("failurePolicy is %v, want Fail", spec["failurePolicy"])
	}
	if got, want := fmt.Sprint(spec["matchConstraints"]), "map[resourceRules:[map[apiGroups:[*] apiVersions:[*] operations:[CREATE UPDATE] resources:[*] scope:*]]]"; got != want {
		t.Errorf("matchConstraints is %s, want %s", got, want)
	}
	conds := get[[]any](t, spec, "matchConditions")
	if len(conds) != 2 || get[string](t, conds[0], "name") != "argocd-controller" || get[string](t, conds[0], "expression") != celController {
		t.Fatalf("matchConditions are %v, want the controller and the app component", conds)
	}
	const track = "argocd.argoproj.io/tracking-id"
	var starts []string
	for _, a := range apps {
		starts = append(starts, "object.metadata.annotations['"+track+"'].startsWith('"+a+":')")
	}
	// The condition holds for an object of an app namespace and for an object that an app component tracks. A request for a
	// cluster scoped object has no request.namespace, so each use of it sits behind has(request.namespace).
	var appNS []string
	for _, a := range apps {
		class, ok := bundle.DefaultPolicy().ClassOf("cell", a)
		if !ok {
			t.Fatalf("allow.json has no class for the app component %s", a)
		}
		for _, ns := range class.ObjectNamespaces {
			appNS = append(appNS, "'"+ns+"'")
		}
	}
	if !slices.Equal(appNS, []string{"'apps-sample'"}) {
		t.Fatalf("the app namespaces are %v, want only apps-sample", appNS)
	}
	wantApp := "(has(request.namespace) && request.namespace in [" + strings.Join(appNS, ", ") + "]) || (object != null && has(object.metadata.annotations) && '" + track + "' in object.metadata.annotations && (" + strings.Join(starts, " || ") + "))"
	if got := get[string](t, conds[1], "expression"); got != wantApp || get[string](t, conds[1], "name") != "app-component" || !celExprBalanced(wantApp) {
		t.Errorf("the app component condition is %q, want %q", got, wantApp)
	}
	if n := strings.Count(wantApp, "startsWith("); n != len(apps) {
		t.Errorf("%d matches for %d app components", n, len(apps))
	}
	// Every use of request.namespace is behind has(request.namespace), so a request with no namespace evaluates to false,
	// not to a CEL error that failurePolicy Fail turns into a refusal of the whole request.
	gotApp := get[string](t, conds[1], "expression")
	if uses, guarded := strings.Count(gotApp, "request.namespace"), strings.Count(gotApp, "has(request.namespace) && request.namespace"); uses != 2*guarded || guarded == 0 {
		t.Errorf("the app condition has %d uses of request.namespace and %d guarded uses: %q", uses, guarded, gotApp)
	}
	if !strings.HasPrefix(gotApp, "(has(request.namespace) && request.namespace in ['apps-sample'])") {
		t.Errorf("the app condition %q does not start with the guarded namespace test", gotApp)
	}
	const inject = "sidecar.istio.io/inject"
	optOut := func(field string) string {
		m := "object.spec.template.metadata." + field
		return "(has(" + m + ") && '" + inject + "' in " + m + " && " + m + "['" + inject + "'].lowerAscii() in ['false', 'n', 'no', 'off'])"
	}
	wantExpr := []string{
		"object.kind != 'Service' || ((!has(object.spec.type) || object.spec.type == 'ClusterIP') && (!has(object.spec.externalIPs) || size(object.spec.externalIPs) == 0))",
		"object.kind != 'Deployment' || !(has(object.spec.template.metadata) && (" + optOut("labels") + " || " + optOut("annotations") + "))",
		"!has(object.metadata.labels) || !('" + harnessLabel + "' in object.metadata.labels)",
		"object.kind != 'Secret' || !has(object.type) || object.type != 'kubernetes.io/service-account-token'",
	}
	vals := get[[]any](t, spec, "validations")
	if len(vals) != len(wantExpr) {
		t.Fatalf("the policy has %d validations, want the %d deny rules", len(vals), len(wantExpr))
	}
	for i, want := range wantExpr {
		if got := get[string](t, vals[i], "expression"); got != want {
			t.Errorf("validation %d is %q, want %q", i, got, want)
		}
		if !celExprBalanced(want) || get[string](t, vals[i], "reason") != "Forbidden" || get[string](t, vals[i], "message") == "" {
			t.Errorf("validation %d is %v, want balanced text, reason Forbidden and a message", i, vals[i])
		}
	}
	b := objs["ValidatingAdmissionPolicyBinding bundles-app-limits"]
	if b == nil {
		t.Fatal("the render prints no binding bundles-app-limits")
	}
	if got, want := fmt.Sprint(get[map[string]any](t, b, "spec")), "map[policyName:bundles-app-limits validationActions:[Deny]]"; got != want {
		t.Errorf("binding spec is %s, want %s", got, want)
	}
	for _, o := range []object{vap, b} {
		if v, _ := lookup(o, "metadata", "labels", "cell.poc.internal/harness"); v != "cell-identity" {
			t.Errorf("%s has harness label %v", objName(o), v)
		}
	}
	// Every harness cluster object that allow.json names for role cell is in the render.
	for _, o := range bundle.DefaultPolicy().Roles["cell"].HarnessClusterObjects {
		if objs[o.Kind+" "+o.Name] == nil {
			t.Errorf("allow.json names %s %s as a harness object, and the render prints none", o.Kind, o.Name)
		}
	}
}

// TestBundleGuardScript runs components/lib/bundle-guard.sh for each role. A cell gets both policies. dev-cp gets the harness
// policy with its own namespaces and no app limits. Role open has no signed sets, and an unknown role fails.
func TestBundleGuardScript(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "jq", "bash")
	script, err := filepath.Abs("../../components/lib/bundle-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, string, error) {
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		return out.String(), errOut.String(), err
	}
	out, errOut, err := run("cp")
	if err != nil {
		t.Fatalf("role cp: %v\n%s", err, errOut)
	}
	objs := objectsIn(t, out)
	if got := keysOfObjects(objs); !slices.Equal(got, []string{"ValidatingAdmissionPolicy bundles-spare-harness", "ValidatingAdmissionPolicyBinding bundles-spare-harness"}) {
		t.Errorf("role cp prints %v", got)
	}
	cp := bundle.DefaultPolicy().Roles["cp"]
	if got := get[string](t, get[[]any](t, objs["ValidatingAdmissionPolicy bundles-spare-harness"], "spec", "validations")[0], "expression"); got != "!has(request.namespace) || !(request.namespace in "+quotedList(cp.HarnessNamespaces)+")" {
		t.Errorf("role cp namespaces: %s", got)
	}
	out, errOut, err = run("cell")
	if err != nil {
		t.Fatalf("role cell: %v\n%s", err, errOut)
	}
	if got := len(objectsIn(t, out)); got != 4 {
		t.Errorf("role cell prints %d objects, want 4", got)
	}
	for _, args := range [][]string{{"open"}, {"nope"}, {}} {
		if out, _, err := run(args...); err == nil || out != "" {
			t.Errorf("run %v: err %v, stdout %q, want a failure with no output", args, err, out)
		}
	}
}

// TestCelldRefillFlag: celld probes the bundle store every 60 s and refills it from the mirror after a loss (Shared names
// "Refill"). The render passes --bundle-refill-every=60s once, explicitly, with the other bundle flags that it needs.
func TestCelldRefillFlag(t *testing.T) {
	t.Parallel()
	objs := cellObjects(t)
	celld := named(t, get[[]any](t, get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "spec"), "containers"), "celld")
	var refill []string
	for _, a := range get[[]any](t, celld, "args") {
		if strings.HasPrefix(a.(string), "--bundle-refill-every") {
			refill = append(refill, a.(string))
		}
	}
	if !slices.Equal(refill, []string{"--bundle-refill-every=60s"}) {
		t.Errorf("celld has the refill flags %v, want --bundle-refill-every=60s once", refill)
	}
}

// pinKey is the signing key of mgmtd in the pin tests. The stub passes pinKeyPub as the key in ConfigMap mgmt-signing-pub.
var pinKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))

var pinKeyPub = base64.StdEncoding.EncodeToString(pinKey.Public().(ed25519.PublicKey))

// pinApprover returns the key of an approver of the pin tests: seed 1 is approver-a, seed 2 is approver-b.
func pinApprover(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
}

// signedPin returns a directory envelope for env dev (or the env given) at the given counter, with the shape that mgmtd
// publishes: a signature of mgmtd under key, and the signatures of both approvers. Counter 1 is the genesis.
func signedPin(t *testing.T, counter uint64, key ed25519.PrivateKey, env ...string) string {
	t.Helper()
	return string(pinEnvelope(t, counter, key, true, env...))
}

func pinEnvelope(t *testing.T, counter uint64, key ed25519.PrivateKey, withMgmt bool, env ...string) []byte {
	t.Helper()
	e := "dev"
	if len(env) > 0 {
		e = env[0]
	}
	d := approve.Directory{Env: e, Version: approve.Version{Epoch: 1, Counter: counter}, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: pinApprover(1).Public().(ed25519.PublicKey)},
		{ID: "approver-b", Roles: []string{approve.RoleApp}, PublicKey: pinApprover(2).Public().(ed25519.PublicKey)}}}
	id, signer := "approver-a", pinApprover(1)
	if withMgmt {
		id, signer = approve.KeyIDMgmt, key
	}
	out, err := approve.SignDirectory(d, id, signer)
	if err != nil {
		t.Fatal(err)
	}
	rest := map[string]ed25519.PrivateKey{"approver-a": pinApprover(1), "approver-b": pinApprover(2)}
	for _, a := range []string{"approver-a", "approver-b"} {
		if !withMgmt && a == "approver-a" {
			continue
		}
		if out, err = record.AddSignature(out, approve.DirectoryPayloadType, a, rest[a]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// pinEnv returns the stub variables of a render whose ConfigMap approvers holds value and whose mgmtd key is pinKey.
func pinEnv(value string, more ...string) []string {
	return append([]string{"STUB_APPROVERS=" + value, "STUB_MGMT_KEY=" + pinKeyPub}, more...)
}

func celldContainerOf(t *testing.T, objs map[string]object) map[string]any {
	t.Helper()
	pod := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "spec")
	return named(t, get[[]any](t, pod, "containers"), "celld")
}

func celldArgs(t *testing.T, objs map[string]object) []string {
	t.Helper()
	return containerArgs(t, celldContainerOf(t, objs))
}

// TestApproversPin: the render copies directory.json of ConfigMap mgmt-system/approvers byte for byte into ConfigMap
// approvers-pin, mounts it optional (celld starts before mgmtd writes the source), and puts the SHA-256 of the bytes on
// the pod template, because celld reads the pin only at start. Without a source the render prints no ConfigMap, logs one
// line, and the annotation is absent.
func TestApproversPin(t *testing.T) {
	t.Parallel()
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	annotation := func(objs map[string]object) any {
		return lookupOr(objs["Deployment cell-identity-system/celld"], "spec", "template", "metadata", "annotations", "poc.internal/approvers-pin-sha256")
	}

	t.Run("with a directory", func(t *testing.T) {
		// Quotes, a newline and a trailing newline must survive.
		exact := signedPin(t, 2, pinKey) + "\n\n"
		objs := cellObjects(t, pinEnv(exact)...)
		cm := objs["ConfigMap cell-identity-system/approvers-pin"]
		if cm == nil {
			t.Fatalf("no ConfigMap approvers-pin in %v", keysOfObjects(objs))
		}
		data := get[map[string]any](t, cm, "data")
		if len(data) != 1 || data["directory.json"] != exact {
			t.Errorf("approvers-pin holds %q, want only directory.json with %q", data, exact)
		}
		if got := annotation(objs); got != sum(exact) || lookupOr(cm, "metadata", "annotations", "poc.internal/approvers-pin-sha256") != sum(exact) {
			t.Errorf("checksums are %v (pod) and %v (ConfigMap), want %s", got, lookupOr(cm, "metadata", "annotations", "poc.internal/approvers-pin-sha256"), sum(exact))
		}
		if got := lookupOr(cm, "metadata", "labels", "cell.poc.internal/harness"); got != "cell-identity" {
			t.Errorf("approvers-pin has the harness label %v", got)
		}
	})

	t.Run("mount", func(t *testing.T) {
		objs := cellObjects(t, pinEnv(signedPin(t, 2, pinKey))...)
		pod := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "spec")
		vol := named(t, get[[]any](t, pod, "volumes"), "approvers-pin")
		if get[string](t, vol, "configMap", "name") != "approvers-pin" || lookupOr(vol, "configMap", "optional") != true {
			t.Errorf("volume approvers-pin is %v, want ConfigMap approvers-pin with optional: true", vol)
		}
		mount := named(t, get[[]any](t, celldContainerOf(t, objs), "volumeMounts"), "approvers-pin")
		if get[string](t, mount, "mountPath") != "/run/celld/approvers" || lookupOr(mount, "readOnly") != true {
			t.Errorf("mount of approvers-pin is %v", mount)
		}
	})

	t.Run("the pin comes before the Deployment", func(t *testing.T) {
		r := renderCellIdentity(t, pinEnv(signedPin(t, 2, pinKey))...)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		var order []string
		for _, doc := range strings.Split(r.stdout, "\n---\n") {
			var m map[string]any
			if err := yaml.Unmarshal([]byte(doc), &m); err != nil || m == nil {
				continue
			}
			order = append(order, fmt.Sprint(m["kind"], "/", lookupOr(m, "metadata", "name")))
		}
		idx := func(k string) int { return slices.Index(order, k) }
		if !(idx("Namespace/cell-identity-system") >= 0 && idx("Namespace/cell-identity-system") < idx("ConfigMap/approvers-pin") && idx("ConfigMap/approvers-pin") < idx("Deployment/celld")) {
			t.Errorf("the render prints %v, want Namespace cell-identity-system, ConfigMap approvers-pin, Deployment celld in this order", order)
		}
	})

	t.Run("the pin changes the pod template", func(t *testing.T) {
		a, b := annotation(cellObjects(t, pinEnv(signedPin(t, 2, pinKey))...)), annotation(cellObjects(t, pinEnv(signedPin(t, 3, pinKey))...))
		if a == b {
			t.Errorf("two directories give the checksum %v", a)
		}
	})

	for _, tc := range []struct {
		name string
		env  []string
	}{{"no ConfigMap", nil}, {"ConfigMap without a key", []string{"STUB_APPROVERS_EMPTY=1"}}} {
		t.Run(tc.name, func(t *testing.T) {
			r := renderCellIdentity(t, tc.env...)
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			objs := objectsIn(t, r.stdout)
			if objs["ConfigMap cell-identity-system/approvers-pin"] != nil {
				t.Error("the render printed approvers-pin without a source")
			}
			if got := annotation(objs); got != "absent" {
				t.Errorf("the pin checksum is %v, want absent", got)
			}
			// The volume stays, so celld starts with no file.
			pod := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "spec")
			if lookupOr(named(t, get[[]any](t, pod, "volumes"), "approvers-pin"), "configMap", "optional") != true {
				t.Error("volume approvers-pin is not optional")
			}
			if n := strings.Count(r.stderr, "holds no directory"); n != 1 {
				t.Errorf("the render logged %d lines about the missing directory, want 1:\n%s", n, r.stderr)
			}
		})
	}

	t.Run("genesis", func(t *testing.T) {
		genesis := signedPin(t, 1, pinKey)
		if !strings.Contains(genesis, "approver-b") || strings.Count(genesis, `"keyid"`) != 3 {
			t.Fatalf("the genesis fixture has the wrong signatures: %s", genesis)
		}
		objs := cellObjects(t, pinEnv(genesis)...)
		if cm := objs["ConfigMap cell-identity-system/approvers-pin"]; cm == nil || get[string](t, cm, "data", "directory.json") != genesis {
			t.Errorf("the render dropped or changed a genesis with the signatures of mgmtd and both approvers")
		}
		r := renderCellIdentity(t, pinEnv(string(pinEnvelope(t, 1, pinKey, false)))...)
		if r.err == nil || !strings.Contains(r.stderr, "no valid signature of mgmtd under the given keys") {
			t.Errorf("a genesis with approver signatures only must fail: err %v, stderr %q", r.err, r.stderr)
		}
	})

	t.Run("a pin signed by the staged key", func(t *testing.T) {
		staged := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
		stagedPub := base64.StdEncoding.EncodeToString(staged.Public().(ed25519.PublicKey))
		objs := cellObjects(t, pinEnv(signedPin(t, 2, staged), "STUB_NEXT_PUB="+stagedPub)...)
		if objs["ConfigMap cell-identity-system/approvers-pin"] == nil {
			t.Error("the render refused or dropped a pin that the staged key of mgmtd signed")
		}
		r := renderCellIdentity(t, pinEnv(signedPin(t, 2, staged))...)
		if r.err == nil || !strings.Contains(r.stderr, "no valid signature of mgmtd under the given keys") {
			t.Errorf("without a staged key the pin must fail: err %v, stderr %q", r.err, r.stderr)
		}
	})

	t.Run("fails closed", func(t *testing.T) {
		other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
		for _, tc := range []struct {
			name, want string
			env        []string
		}{
			{"read fails", "ConfigMap mgmt-system/approvers could not be read", []string{"STUB_APPROVERS_FAIL=1"}},
			{"not an object", "is not one JSON object", pinEnv("not json")},
			{"two documents", "is not one JSON object", pinEnv("{}{}")},
			{"another signer", "no valid signature of mgmtd under the given keys", pinEnv(signedPin(t, 2, other))},
			{"another env", `env "prod", want "dev"`, pinEnv(signedPin(t, 2, pinKey, "prod"))},
		} {
			r := renderCellIdentity(t, tc.env...)
			if r.err == nil || !strings.Contains(r.stderr, tc.want) || strings.Contains(r.stdout, "Deployment") {
				t.Errorf("%s: err %v, stderr %q, want a failure that holds %q and prints nothing", tc.name, r.err, r.stderr, tc.want)
			}
		}
	})
}

// TestCelldApprovalFlags: celld keeps the approver directory and the floor in ConfigMap cell-ops-system/approval-state,
// which Role celld-ops already covers, and reads the pin from the mounted file.
func TestCelldApprovalFlags(t *testing.T) {
	t.Parallel()
	args := celldArgs(t, cellObjects(t, pinEnv(signedPin(t, 2, pinKey))...))
	for _, want := range []string{"--approval-state-configmap=cell-ops-system/approval-state", "--approvers-pin=/run/celld/approvers/directory.json"} {
		if n := strings.Count(strings.Join(args, "\n")+"\n", want+"\n"); n != 1 {
			t.Errorf("celld args %v hold %s %d times, want once", args, want, n)
		}
	}
	objs := cellObjects(t)
	if !slices.Contains(celldArgs(t, objs), "--approvers-pin=/run/celld/approvers/directory.json") {
		t.Error("celld loses the pin flag when mgmtd holds no directory, though the mount is optional")
	}
	rules := get[[]any](t, objs["Role cell-ops-system/celld-ops"], "rules")
	if len(rules) != 1 || fmt.Sprint(lookupOr(rules[0], "resources"), lookupOr(rules[0], "verbs")) != "[configmaps] [create get list update delete]" {
		t.Errorf("Role celld-ops is %v, want one rule on configmaps in cell-ops-system", rules)
	}
	for key, o := range objs {
		if o["kind"] == "Role" && lookupOr(o, "metadata", "namespace") == "argocd" {
			for _, r := range get[[]any](t, o, "rules") {
				if !slices.Equal(get[[]any](t, r, "verbs"), []any{"list"}) && !slices.Equal(get[[]any](t, r, "verbs"), []any{"patch"}) {
					t.Errorf("%s has the rule %v, and the guard needs no right beyond list and patch", key, r)
				}
			}
		}
	}
}

// TestCelldRootGuardFlag: the root guard runs every 10 s, explicitly, once.
func TestCelldRootGuardFlag(t *testing.T) {
	t.Parallel()
	var got []string
	for _, a := range celldArgs(t, cellObjects(t)) {
		if strings.HasPrefix(a, "--root-guard-every") {
			got = append(got, a)
		}
	}
	if !slices.Equal(got, []string{"--root-guard-every=10s"}) {
		t.Errorf("celld has the guard flags %v, want --root-guard-every=10s once", got)
	}
}

// keysetEnvelope returns an envelope of the key set payload type with the given class, env and version, and the given keys.
// The renders check the shape and the class and env of an envelope, not its signatures: celld and envd verify those.
func keysetEnvelope(t *testing.T, class, env string, epoch, counter uint64, keys []map[string]string) string {
	t.Helper()
	payload := map[string]any{"class": class, "env": env, "version": map[string]uint64{"epoch": epoch, "counter": counter},
		"previousSHA256": "", "keys": keys}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(map[string]any{"payloadType": "application/vnd.poc.keyset+json",
		"payload": base64.StdEncoding.EncodeToString(raw), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// recoveryPubs are the public keys of the recovery indices 1 to 5 in the tests.
func recoveryPubs() []string {
	var out []string
	for i := 1; i <= 5; i++ {
		out = append(out, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x40 + i)}, 32)))
	}
	return out
}

// recoverySet returns a recovery set of env at the version epoch.counter with the keys recoveryPubs.
func recoverySet(t *testing.T, env string, epoch, counter uint64) string {
	t.Helper()
	var keys []map[string]string
	for i, pub := range recoveryPubs() {
		keys = append(keys, map[string]string{"id": fmt.Sprintf("recovery-%d", i+1), "kind": "ed25519", "data": pub})
	}
	return keysetEnvelope(t, "recovery", env, epoch, counter, keys)
}

// recoveryRoot writes build/recovery/keys.env with the public keys pubs for the indices 1 to 5 into a new directory, and returns the
// directory. Without pubs it writes the keys of recoveryPubs.
func recoveryRoot(t *testing.T, pubs ...string) string {
	t.Helper()
	if len(pubs) == 0 {
		pubs = recoveryPubs()
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "recovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery", "keys.env"), []byte(keysEnv(pubs)), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// keysEnv returns the content of build/recovery/keys.env for the public keys pubs.
func keysEnv(pubs []string) string {
	var b strings.Builder
	for i, pub := range pubs {
		fmt.Fprintf(&b, "RECOVERY_%d_NAME=poc/recovery-%d\nRECOVERY_%d_SHA256=%064d\nRECOVERY_%d_PUB=%s\n", i+1, i+1, i+1, i, i+1, pub)
	}
	return b.String()
}

// genesisSet returns a version 1.1 envelope of class for env. The recovery set holds the five recovery keys, the env-roots set holds
// the root of the live bundle of the stub, and the other sets hold a placeholder key.
func genesisSet(t *testing.T, class, env string) string {
	t.Helper()
	switch class {
	case "recovery":
		return recoverySet(t, env, 1, 1)
	case "env-roots":
		block, _ := pem.Decode([]byte(caPEM(t, "dev.env.poc.internal")))
		return keysetEnvelope(t, class, env, 1, 1, []map[string]string{{"id": "root-1", "kind": "x509", "data": base64.StdEncoding.EncodeToString(block.Bytes)}})
	}
	return keysetEnvelope(t, class, env, 1, 1, []map[string]string{{"id": class + "-1", "kind": "ed25519", "data": pinKeyPub}})
}

// keysetsData returns the STUB_KEYSETS value: the data of ConfigMap mgmt-system/keysets with one key <class>.json for each pair.
func keysetsData(t *testing.T, pairs map[string]string) string {
	t.Helper()
	data := map[string]string{}
	for class, env := range pairs {
		data[class+".json"] = env
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return "STUB_KEYSETS=" + string(raw)
}

// freshRoot returns a new CA certificate of the trust domain td, as PEM and as DER. The stub server prints the cached root of caPEM, so
// a fresh root differs from the live bundle.
func freshRoot(t *testing.T, td string) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://" + td)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

// heldRoots returns the STUB_KEYSET_STATE value for a cell that holds an env-roots set of the given roots, and the PEM that celld
// writes for it: each root in the order of the set, with a trailing line break.
func heldRoots(t *testing.T, roots ...[]byte) (string, string) {
	t.Helper()
	var keys []map[string]string
	var want strings.Builder
	for i, der := range roots {
		keys = append(keys, map[string]string{"id": fmt.Sprintf("root-%d", i+1), "kind": "x509", "data": base64.StdEncoding.EncodeToString(der)})
		want.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	state, err := json.Marshal(map[string]json.RawMessage{"env-roots": json.RawMessage(keysetEnvelope(t, "env-roots", "dev", 1, 1, keys))})
	if err != nil {
		t.Fatal(err)
	}
	return "STUB_KEYSET_STATE=" + string(state), want.String()
}

// TestKeysetsPin: the render copies each key set envelope of ConfigMap mgmt-system/keysets byte for byte into ConfigMap
// keysets-pin, mounts it optional, and puts a checksum of the pins on the pod template, because celld takes a pin at start only.
// A class with no envelope has no key and one log line.
func TestKeysetsPin(t *testing.T) {
	t.Parallel()
	classes := []string{"recovery", "mgmt-keys", "env-roots"}
	sum := func(objs map[string]object) any {
		return lookupOr(objs["Deployment cell-identity-system/celld"], "spec", "template", "metadata", "annotations", "poc.internal/keysets-pin-sha256")
	}

	t.Run("all classes", func(t *testing.T) {
		pairs := map[string]string{}
		for _, c := range classes {
			pairs[c] = genesisSet(t, c, "dev")
		}
		pairs["env-roots"] += "\n"
		build := "POC_BUILD_ROOT=" + recoveryRoot(t)
		r := renderCellIdentity(t, keysetsData(t, pairs), build)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		if strings.Contains(r.stderr, "key set, so celld gets no") {
			t.Errorf("the render logged a missing class:\n%s", r.stderr)
		}
		objs := objectsIn(t, r.stdout)
		cm := objs["ConfigMap cell-identity-system/keysets-pin"]
		if cm == nil {
			t.Fatalf("no ConfigMap keysets-pin in %v", keysOfObjects(objs))
		}
		data := get[map[string]any](t, cm, "data")
		if len(data) != 3 {
			t.Errorf("keysets-pin holds %v, want three keys", data)
		}
		for _, c := range classes {
			if data[c+".json"] != pairs[c] {
				t.Errorf("key %s.json is %q, want the bytes %q", c, data[c+".json"], pairs[c])
			}
		}
		got := sum(objs)
		if s, _ := got.(string); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) || lookupOr(cm, "metadata", "annotations", "poc.internal/keysets-pin-sha256") != got {
			t.Errorf("checksums are %v (pod) and %v (ConfigMap), want one SHA-256", got, lookupOr(cm, "metadata", "annotations", "poc.internal/keysets-pin-sha256"))
		}
		pod := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "spec")
		vol := named(t, get[[]any](t, pod, "volumes"), "keysets-pin")
		if get[string](t, vol, "configMap", "name") != "keysets-pin" || lookupOr(vol, "configMap", "optional") != true {
			t.Errorf("volume keysets-pin is %v, want ConfigMap keysets-pin with optional: true", vol)
		}
		mount := named(t, get[[]any](t, celldContainerOf(t, objs), "volumeMounts"), "keysets-pin")
		if get[string](t, mount, "mountPath") != "/run/celld/keysets" || lookupOr(mount, "readOnly") != true {
			t.Errorf("mount of keysets-pin is %v", mount)
		}
		if got := lookupOr(cm, "metadata", "labels", "cell.poc.internal/harness"); got != "cell-identity" {
			t.Errorf("keysets-pin has the harness label %v", got)
		}
		var order []string
		for _, d := range regexp.MustCompile(`(?m)^---$`).Split(r.stdout, -1) {
			var o object
			if err := yaml.Unmarshal([]byte(d), &o); err == nil && o != nil {
				order = append(order, fmt.Sprint(o["kind"], "/", lookupOr(o, "metadata", "name")))
			}
		}
		idx := func(s string) int { return slices.Index(order, s) }
		if !(idx("Namespace/cell-identity-system") >= 0 && idx("Namespace/cell-identity-system") < idx("ConfigMap/keysets-pin") && idx("ConfigMap/keysets-pin") < idx("Deployment/celld")) {
			t.Errorf("the render prints %v, want Namespace cell-identity-system, ConfigMap keysets-pin, Deployment celld in this order", order)
		}

		pairs["recovery"] = recoverySet(t, "dev", 1, 2)
		if again := sum(cellObjects(t, keysetsData(t, pairs), build)); again == got {
			t.Errorf("a new recovery set leaves the checksum at %v, so the pod would keep its old pin", got)
		}
	})

	t.Run("no key sets", func(t *testing.T) {
		r := renderCellIdentity(t)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		objs := objectsIn(t, r.stdout)
		if objs["ConfigMap cell-identity-system/keysets-pin"] != nil {
			t.Error("the render printed keysets-pin without a source")
		}
		if got := sum(objs); got != "absent" {
			t.Errorf("the pin checksum is %v, want absent", got)
		}
		for _, c := range classes {
			if n := strings.Count(r.stderr, "holds no "+c+" key set"); n != 1 {
				t.Errorf("the render logged %d lines about the missing %s set, want 1:\n%s", n, c, r.stderr)
			}
		}
	})

	t.Run("one class", func(t *testing.T) {
		r := renderCellIdentity(t, keysetsData(t, map[string]string{"recovery": genesisSet(t, "recovery", "dev")}), "POC_BUILD_ROOT="+recoveryRoot(t))
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		data := get[map[string]any](t, objectsIn(t, r.stdout)["ConfigMap cell-identity-system/keysets-pin"], "data")
		if len(data) != 1 || data["recovery.json"] == nil {
			t.Errorf("keysets-pin holds %v, want recovery.json alone", data)
		}
		for c, want := range map[string]int{"recovery": 0, "mgmt-keys": 1, "env-roots": 1} {
			if n := strings.Count(r.stderr, "holds no "+c+" key set"); n != want {
				t.Errorf("the render logged %d lines about the %s set, want %d", n, c, want)
			}
		}
	})

	t.Run("the pin joins the chain file when it chains from the last link", func(t *testing.T) {
		genesis := genesisSet(t, "mgmt-keys", "dev")
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal([]byte(genesis), &env); err != nil {
			t.Fatal(err)
		}
		body, _ := base64.StdEncoding.DecodeString(env.Payload)
		var set map[string]any
		if err := json.Unmarshal(body, &set); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		set["version"] = map[string]uint64{"epoch": 1, "counter": 2}
		set["previousSHA256"] = hex.EncodeToString(sum[:])
		next, _ := json.Marshal(set)
		nextEnv, _ := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(next), "signatures": []any{}})
		chainOf := func(t *testing.T, links ...string) (string, string) {
			dir := recoveryRoot(t)
			if err := os.MkdirAll(filepath.Join(dir, "keysets"), 0o755); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "keysets", "mgmt-keys.chain.json")
			raw, _ := json.Marshal(func() []json.RawMessage {
				var out []json.RawMessage
				for _, l := range links {
					out = append(out, json.RawMessage(l))
				}
				return out
			}())
			if err := os.WriteFile(file, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			return dir, file
		}
		payloads := func(t *testing.T, file string) []string {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var links []struct {
				Payload string `json:"payload"`
			}
			if err := json.Unmarshal(raw, &links); err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, l := range links {
				out = append(out, l.Payload)
			}
			return out
		}
		dir, file := chainOf(t, genesis)
		r := renderCellIdentity(t, keysetsData(t, map[string]string{"mgmt-keys": string(nextEnv)}), "POC_BUILD_ROOT="+dir)
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		if got := payloads(t, file); len(got) != 2 || got[1] != base64.StdEncoding.EncodeToString(next) {
			t.Errorf("the chain file holds %d links, want the genesis and the pin", len(got))
		}
		dir, file = chainOf(t, genesis, string(nextEnv))
		if r := renderCellIdentity(t, keysetsData(t, map[string]string{"mgmt-keys": string(nextEnv)}), "POC_BUILD_ROOT="+dir); r.err != nil || len(payloads(t, file)) != 2 {
			t.Errorf("a pin that the file holds changed it: err %v, %d links", r.err, len(payloads(t, file)))
		}
		other := genesisSet(t, "mgmt-keys", "dev")
		set["keys"] = []map[string]string{{"id": "x", "kind": "ed25519", "data": pinKeyPub}}
		set["previousSHA256"] = "00"
		gap, _ := json.Marshal(set)
		gapEnv, _ := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(gap), "signatures": []any{}})
		dir, file = chainOf(t, other)
		if r := renderCellIdentity(t, keysetsData(t, map[string]string{"mgmt-keys": string(gapEnv)}), "POC_BUILD_ROOT="+dir); r.err != nil || len(payloads(t, file)) != 2 {
			t.Errorf("a pin that does not chain: err %v, %d links, want it recorded as a break", r.err, len(payloads(t, file)))
		} else if !strings.Contains(r.stderr, "records a break") {
			t.Errorf("no warning about the break:\n%s", r.stderr)
		}
		gapBody := gap
		gapSum := sha256.Sum256(gapBody)
		set["version"] = map[string]uint64{"epoch": 1, "counter": 5}
		set["previousSHA256"] = hex.EncodeToString(gapSum[:])
		after, _ := json.Marshal(set)
		afterEnv, _ := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(after), "signatures": []any{}})
		if r := renderCellIdentity(t, keysetsData(t, map[string]string{"mgmt-keys": string(afterEnv)}), "POC_BUILD_ROOT="+dir); r.err != nil || strings.Contains(r.stderr, "records a break") || len(payloads(t, file)) != 3 {
			t.Errorf("a set that chains from the recorded break: err %v, %d links, stderr %s; want a third link and no warning", r.err, len(payloads(t, file)), r.stderr)
		}
	})

	t.Run("recovery keys differ from keys.env", func(t *testing.T) {
		pubs := recoveryPubs()
		pubs[2] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, 32))
		r := renderCellIdentity(t, keysetsData(t, map[string]string{"recovery": genesisSet(t, "recovery", "dev")}), "POC_BUILD_ROOT="+recoveryRoot(t, pubs...))
		if r.err == nil || !strings.Contains(r.stderr, "at index 3") || r.stdout != "" {
			t.Errorf("err %v, stderr %q, stdout %d bytes; want a stop that names index 3 and prints nothing", r.err, r.stderr, len(r.stdout))
		}
	})

	t.Run("no keys.env", func(t *testing.T) {
		r := renderCellIdentity(t, keysetsData(t, map[string]string{"recovery": genesisSet(t, "recovery", "dev"), "mgmt-keys": genesisSet(t, "mgmt-keys", "dev")}))
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		data := get[map[string]any](t, objectsIn(t, r.stdout)["ConfigMap cell-identity-system/keysets-pin"], "data")
		if len(data) != 1 || data["mgmt-keys.json"] == nil {
			t.Errorf("keysets-pin holds %v, want mgmt-keys.json alone", data)
		}
		if n := strings.Count(r.stderr, "recovery/keys.env is absent, so celld gets no recovery pin"); n != 1 {
			t.Errorf("the render logged %d lines about the missing keys.env, want 1:\n%s", n, r.stderr)
		}
	})

	t.Run("env-roots pin differs from the live bundle", func(t *testing.T) {
		_, der := freshRoot(t, "dev.env.poc.internal")
		other := keysetEnvelope(t, "env-roots", "dev", 1, 1, []map[string]string{{"id": "root-1", "kind": "x509", "data": base64.StdEncoding.EncodeToString(der)}})
		r := renderCellIdentity(t, keysetsData(t, map[string]string{"env-roots": other}))
		sums := regexp.MustCompile(`holds the roots \[[0-9a-f]{64}\], and the live bundle holds \[[0-9a-f]{64}\]`)
		if r.err == nil || !sums.MatchString(r.stderr) || r.stdout != "" {
			t.Errorf("err %v, stderr %q, stdout %d bytes; want a stop that names both root sets and prints nothing", r.err, r.stderr, len(r.stdout))
		}
		state, _ := heldRoots(t, der)
		if r := renderCellIdentity(t, keysetsData(t, map[string]string{"env-roots": other}), state); r.err != nil {
			t.Errorf("with a held set the pin is no check of the live bundle: %v\n%s", r.err, r.stderr)
		}
	})

	t.Run("env-roots pin after a retire", func(t *testing.T) {
		old, err := os.ReadFile(devEnvCA(t))
		if err != nil {
			t.Fatal(err)
		}
		oldBlock, _ := pem.Decode(old)
		oldSum := sha256.Sum256(oldBlock.Bytes)
		freshPEM, der := freshRoot(t, "dev.env.poc.internal")
		both := filepath.Join(t.TempDir(), "both.pem")
		if err := os.WriteFile(both, append(bytes.Clone(old), freshPEM...), 0o644); err != nil {
			t.Fatal(err)
		}
		retireSet := keysetEnvelope(t, "env-roots", "dev", 1, 2, []map[string]string{{"id": "root-2", "kind": "x509", "data": base64.StdEncoding.EncodeToString(der)}})
		build := func(retired string) string {
			dir := recoveryRoot(t)
			if retired != "" {
				if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "pki", "retired-roots.env"), []byte(retired), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return "POC_BUILD_ROOT=" + dir
		}
		data := keysetsData(t, map[string]string{"env-roots": retireSet})
		line := "ROOT_SHA256=" + hex.EncodeToString(oldSum[:]) + " NOT_AFTER=2027-01-01T00:00:00Z RETIRED_AT=2026-12-01T00:00:00Z\n"
		r := renderCellIdentity(t, data, "STUB_BUNDLE_FILE="+both, build(line))
		if r.err != nil {
			t.Fatalf("a cell with no held set cannot render after a retire: %v\n%s", r.err, r.stderr)
		}
		objs := docsIn(t, r.stdout, "cell-identity-system")
		if got := get[string](t, objs["ConfigMap/spire-trust-bundle"], "data", "bundle.crt"); strings.TrimSpace(got) != strings.TrimSpace(freshPEM) {
			t.Errorf("spire-trust-bundle holds %q, want the new root alone", got)
		}
		if r := renderCellIdentity(t, data, "STUB_BUNDLE_FILE="+both, build("")); r.err == nil || !strings.Contains(r.stderr, "the live bundle holds") {
			t.Errorf("err %v, stderr %q; want a stop while no retired root is listed", r.err, r.stderr)
		}
		other := "ROOT_SHA256=" + strings.Repeat("a", 64) + " NOT_AFTER=2027-01-01T00:00:00Z RETIRED_AT=2026-12-01T00:00:00Z\n"
		if r := renderCellIdentity(t, data, "STUB_BUNDLE_FILE="+both, build(other)); r.err == nil {
			t.Error("the render passes while the listed root is another one")
		}
	})

	t.Run("fails closed", func(t *testing.T) {
		for _, tc := range []struct {
			name, want string
			env        []string
		}{
			{"read fails", "ConfigMap mgmt-system/keysets could not be read", []string{"STUB_KEYSETS_FAIL=1"}},
			{"not json", "key recovery.json of mgmt-system/keysets is not one JSON object", []string{keysetsData(t, map[string]string{"recovery": "not json"})}},
			{"two documents", "key recovery.json of mgmt-system/keysets is not one JSON object", []string{keysetsData(t, map[string]string{"recovery": "{}{}"})}},
			{"another class", "key mgmt-keys.json of mgmt-system/keysets is not one JSON object that holds the mgmt-keys key set of env dev",
				[]string{keysetsData(t, map[string]string{"mgmt-keys": genesisSet(t, "recovery", "dev")})}},
			{"another env", "key env-roots.json of mgmt-system/keysets is not one JSON object that holds the env-roots key set of env dev",
				[]string{keysetsData(t, map[string]string{"env-roots": genesisSet(t, "env-roots", "prod")})}},
		} {
			r := renderCellIdentity(t, tc.env...)
			if r.err == nil || !strings.Contains(r.stderr, tc.want) || strings.Contains(r.stdout, "Deployment") {
				t.Errorf("%s: err %v, stderr %q, want a failure that holds %q and prints nothing", tc.name, r.err, r.stderr, tc.want)
			}
		}
	})
}

// TestCelldKeysetFlags: celld keeps the held key sets in ConfigMap cell-ops-system/keyset-state, which Role celld-ops covers, reads
// the pins from the mounted directory, and writes the four trust bundles of its cell. It lists itself last, so it restarts last.
func TestCelldKeysetFlags(t *testing.T) {
	t.Parallel()
	args := celldArgs(t, cellObjects(t))
	var targets []string
	for _, want := range []string{"--keyset-state-configmap=cell-ops-system/keyset-state", "--keysets-pin-dir=/run/celld/keysets"} {
		if n := strings.Count(strings.Join(args, "\n")+"\n", want+"\n"); n != 1 {
			t.Errorf("celld args %v hold %s %d times, want once", args, want, n)
		}
	}
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--trust-bundle-targets="); ok {
			targets = append(targets, strings.Split(v, ",")...)
		}
	}
	want := []string{
		"argocd/spire-trust-bundle-argocd-agent=argocd-agent",
		"mesh-view-system/spire-trust-bundle-mesh-view=mesh-view",
		"observability-system/spire-trust-bundle-otel-uplink=otel-uplink",
		"cell-identity-system/spire-trust-bundle=celld"}
	if !slices.Equal(targets, want) {
		t.Errorf("--trust-bundle-targets lists %v, want %v with celld last", targets, want)
	}
}

// TestTrustBundleFromHeldSet: while keyset-state of the cell holds an env-roots set, each of the four cell components takes the PEM of
// that set as the bundle of its SPIRE agent sidecar, with the bytes that celld writes. Without a held set it takes the live bundle,
// and a held set that fails the root check stops the render.
func TestTrustBundleFromHeldSet(t *testing.T) {
	t.Parallel()
	_, derA := freshRoot(t, "dev.env.poc.internal")
	_, derB := freshRoot(t, "dev.env.poc.internal")
	state, held := heldRoots(t, derA, derB)
	for _, tc := range []struct{ component, configMap, namespace string }{
		{"cell-identity", "spire-trust-bundle", "cell-identity-system"},
		{"argocd-agent", "spire-trust-bundle-argocd-agent", "argocd"},
		{"mesh-view", "spire-trust-bundle-mesh-view", "mesh-view-system"},
		{"otel-uplink", "spire-trust-bundle-otel-uplink", "observability-system"},
	} {
		t.Run(tc.component, func(t *testing.T) {
			render := func(env ...string) (map[string]object, result) {
				r := renderStubbed(t, tc, env...)
				if r.err != nil {
					t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
				}
				return objectsIn(t, r.stdout), r
			}
			bundle := func(objs map[string]object) string {
				return get[string](t, objs["ConfigMap "+tc.namespace+"/"+tc.configMap], "data", "bundle.crt")
			}
			objs, r := render(state)
			if got := bundle(objs); got != held {
				t.Errorf("ConfigMap %s holds %q, want the PEM of the held set %q", tc.configMap, got, held)
			}
			if !strings.Contains(r.log, "kubectl --context kind-dev-cell-1 -n cell-ops-system get configmap keyset-state") {
				t.Errorf("the render did not read keyset-state of its own cell; it ran:\n%s", r.log)
			}
			objs, r = render()
			if got := bundle(objs); got != strings.TrimRight(r.bundle, "\n")+"\n" {
				t.Errorf("without a held set ConfigMap %s holds %q, want the live bundle %q", tc.configMap, got, r.bundle)
			}
			bad := renderStubbed(t, tc, "STUB_KEYSET_STATE="+`{"env-roots":`+keysetEnvelope(t, "env-roots", "dev", 1, 1, []map[string]string{{"id": "root-1", "kind": "x509", "data": "AAAA"}})+`}`)
			if bad.err == nil || !strings.Contains(bad.stderr, "failed the root check") || bad.stdout != "" {
				t.Errorf("a held set with a bad root: err %v, stderr %q, stdout %d bytes; want a stop that says failed the root check", bad.err, bad.stderr, len(bad.stdout))
			}
			fail := renderStubbed(t, tc, "STUB_KEYSET_STATE_FAIL=1")
			if fail.err == nil || !strings.Contains(fail.stderr, "keyset-state") || fail.stdout != "" {
				t.Errorf("a failed read: err %v, stderr %q; want a stop that names keyset-state", fail.err, fail.stderr)
			}
		})
	}
}

func renderStubbed(t *testing.T, tc struct{ component, configMap, namespace string }, env ...string) result {
	t.Helper()
	if tc.component == "cell-identity" {
		return renderCellIdentity(t, env...)
	}
	return renderScript(t, tc.component, "/ko-app/cluster-jwt-agent", append(append([]string{"STUB_CELL=dev-cell-1"}, bundleFacts...), env...)...)
}
