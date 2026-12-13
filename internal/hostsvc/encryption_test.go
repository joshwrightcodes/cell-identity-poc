package hostsvc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/topology"
)

const (
	encKeyID = "20261201T000000Z"
	encPin   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	encImage = "localhost:5001/kms-plugin@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

const apiManifest = `apiVersion: v1
kind: Pod
metadata:
  creationTimestamp: null
  labels:
    component: kube-apiserver
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --advertise-address=172.18.0.5
    - --authorization-mode=Node,RBAC
    - --service-account-issuer=https://dev-cell-1.issuer.poc.internal
    - --service-account-max-token-expiration=1h
    image: registry.k8s.io/kube-apiserver:v1.37.0
    name: kube-apiserver
    resources:
      requests:
        cpu: 250m
    volumeMounts:
    - mountPath: /etc/ssl/certs
      name: ca-certs
      readOnly: true
    - mountPath: /etc/kubernetes/pki
      name: k8s-certs
      readOnly: true
  hostNetwork: true
  priorityClassName: system-node-critical
  volumes:
  - hostPath:
      path: /etc/ssl/certs
      type: DirectoryOrCreate
    name: ca-certs
  - hostPath:
      path: /etc/kubernetes/pki
      type: DirectoryOrCreate
    name: k8s-certs
status: {}
`

func TestWithEncryptionIdempotent(t *testing.T) {
	t.Parallel()
	once, err := WithEncryption([]byte(apiManifest))
	if err != nil {
		t.Fatal(err)
	}
	twice, err := WithEncryption(once)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(once, twice) {
		t.Fatalf("a second call changed the manifest:\n%s\n---\n%s", once, twice)
	}
	var pod corev1.Pod
	if err := yaml.Unmarshal(once, &pod); err != nil {
		t.Fatal(err)
	}
	c := pod.Spec.Containers[0]
	count := func(prefix string) (n int) {
		for _, a := range c.Command {
			if strings.HasPrefix(a, prefix) {
				n++
			}
		}
		return
	}
	if count("--encryption-provider-config=") != 1 || count("--encryption-provider-config-automatic-reload=true") != 1 {
		t.Fatalf("flags: %v", c.Command)
	}
	if !slices.Contains(c.Command, "--encryption-provider-config=/etc/kubernetes/encryption/config.yaml") {
		t.Fatalf("flags: %v", c.Command)
	}
	vols := map[string]string{}
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			vols[v.Name] = v.HostPath.Path
		}
	}
	if vols["encryption-config"] != "/etc/kubernetes/encryption" || vols["kms-plugin-socket"] != "/var/run/kmsplugin" {
		t.Fatalf("volumes: %v", vols)
	}
	mounts := map[string]string{}
	for _, m := range c.VolumeMounts {
		mounts[m.Name] = m.MountPath
	}
	if mounts["encryption-config"] != "/etc/kubernetes/encryption" || mounts["kms-plugin-socket"] != "/var/run/kmsplugin" {
		t.Fatalf("mounts: %v", mounts)
	}
}

func TestWithEncryptionKeepsOtherFlags(t *testing.T) {
	t.Parallel()
	out, err := WithEncryption([]byte(apiManifest))
	if err != nil {
		t.Fatal(err)
	}
	var before, after corev1.Pod
	if err := yaml.Unmarshal([]byte(apiManifest), &before); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	for _, f := range before.Spec.Containers[0].Command {
		if !slices.Contains(after.Spec.Containers[0].Command, f) {
			t.Errorf("flag %q is gone", f)
		}
	}
	for _, m := range before.Spec.Containers[0].VolumeMounts {
		if !slices.ContainsFunc(after.Spec.Containers[0].VolumeMounts, func(a corev1.VolumeMount) bool {
			return a.Name == m.Name && a.MountPath == m.MountPath && a.ReadOnly == m.ReadOnly
		}) {
			t.Errorf("mount %s is gone", m.Name)
		}
	}
	for _, v := range before.Spec.Volumes {
		if !slices.ContainsFunc(after.Spec.Volumes, func(a corev1.Volume) bool { return a.Name == v.Name && a.HostPath.Path == v.HostPath.Path }) {
			t.Errorf("volume %s is gone", v.Name)
		}
	}
	if after.Spec.Containers[0].Image != before.Spec.Containers[0].Image || !after.Spec.HostNetwork || after.Spec.PriorityClassName != "system-node-critical" {
		t.Errorf("a field of the pod changed: %+v", after.Spec)
	}
	if after.Spec.Containers[0].Resources.Requests.Cpu().String() != "250m" {
		t.Errorf("resources changed: %+v", after.Spec.Containers[0].Resources)
	}
	stale := strings.Replace(apiManifest, "    - --authorization-mode=Node,RBAC\n", "    - --authorization-mode=Node,RBAC\n    - --encryption-provider-config=/old/path.yaml\n", 1)
	fixed, err := WithEncryption([]byte(stale))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fixed), "/old/path.yaml") || strings.Count(string(fixed), "--encryption-provider-config=") != 1 {
		t.Fatalf("a stale flag stays:\n%s", fixed)
	}
	if _, err := WithEncryption([]byte("kind: Pod\nspec:\n  containers: []\n")); err == nil {
		t.Fatal("a manifest with no kube-apiserver container is accepted")
	}
}

func TestEncryptionConfigHoldsNoKey(t *testing.T) {
	t.Parallel()
	cfg := string(EncryptionConfig())
	var doc struct {
		Kind      string
		Resources []struct {
			Resources []string
			Providers []map[string]any
		}
	}
	if err := yaml.Unmarshal([]byte(cfg), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != "EncryptionConfiguration" || len(doc.Resources) != 1 || !slices.Equal(doc.Resources[0].Resources, []string{"secrets"}) {
		t.Fatalf("config: %+v", doc)
	}
	p := doc.Resources[0].Providers
	if len(p) != 2 || p[0]["kms"] == nil || p[1]["identity"] == nil {
		t.Fatalf("providers: %v", p)
	}
	kmsp := p[0]["kms"].(map[string]any)
	if kmsp["apiVersion"] != "v2" || kmsp["name"] != "poc-kms" || kmsp["timeout"] != "3s" || kmsp["endpoint"] != "unix:///var/run/kmsplugin/kms.sock" {
		t.Fatalf("kms provider: %v", kmsp)
	}
	for _, bad := range []string{"aescbc", "aesgcm", "secretbox", "secret:", "keys:"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("the config holds %q", bad)
		}
	}
	if regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`).MatchString(cfg) {
		t.Errorf("the config holds a long base64 run:\n%s", cfg)
	}
}

func TestPluginManifestLimits(t *testing.T) {
	t.Parallel()
	var pod corev1.Pod
	if err := yaml.Unmarshal(PluginManifest(encImage), &pod); err != nil {
		t.Fatal(err)
	}
	if !pod.Spec.HostNetwork || len(pod.Spec.Containers) != 1 {
		t.Fatalf("spec: %+v", pod.Spec)
	}
	c := pod.Spec.Containers[0]
	if c.Image != encImage {
		t.Errorf("image %q", c.Image)
	}
	if c.Resources.Requests.Cpu().String() != "10m" || c.Resources.Requests.Memory().String() != "16Mi" || c.Resources.Limits.Memory().String() != "32Mi" {
		t.Errorf("resources: %+v", c.Resources)
	}
	sc := c.SecurityContext
	if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
		sc.Capabilities == nil || !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Errorf("security context: %+v", sc)
	}
	want := []string{"serve", "--config=/etc/kubernetes/kms/plugin.json", "--socket=/var/run/kmsplugin/kms.sock", "--pki-dir=/var/lib/kubelet/pki"}
	if !slices.Equal(c.Args, want) {
		t.Errorf("args: %v", c.Args)
	}
	for _, a := range c.Args {
		if strings.Contains(strings.ToLower(a), "key") {
			t.Errorf("argument %q names a key", a)
		}
	}
	if pod.Name != "kms-plugin" || pod.Namespace != "kube-system" {
		t.Errorf("name %s/%s", pod.Namespace, pod.Name)
	}
}

func TestPluginManifestMountsPkiDir(t *testing.T) {
	t.Parallel()
	var pod corev1.Pod
	if err := yaml.Unmarshal(PluginManifest(encImage), &pod); err != nil {
		t.Fatal(err)
	}
	vol := map[string]corev1.Volume{}
	for _, v := range pod.Spec.Volumes {
		vol[v.Name] = v
		if v.HostPath != nil && strings.HasSuffix(v.HostPath.Path, ".pem") {
			t.Errorf("volume %s mounts the file %s", v.Name, v.HostPath.Path)
		}
	}
	var found bool
	for _, m := range pod.Spec.Containers[0].VolumeMounts {
		if m.MountPath == "/var/lib/kubelet/pki" {
			found = true
			v := vol[m.Name]
			if !m.ReadOnly || v.HostPath == nil || v.HostPath.Path != "/var/lib/kubelet/pki" || v.HostPath.Type == nil || *v.HostPath.Type != corev1.HostPathDirectory {
				t.Errorf("pki mount %+v, volume %+v", m, v)
			}
		}
		if m.MountPath == "/etc/kubernetes/kms" && !m.ReadOnly {
			t.Errorf("the plugin config mount is writable")
		}
		if strings.HasSuffix(m.MountPath, ".pem") || strings.HasSuffix(m.MountPath, ".json") {
			t.Errorf("mount %s is a file mount", m.MountPath)
		}
	}
	if !found {
		t.Fatal("no mount of /var/lib/kubelet/pki")
	}
}

type fakeKMS struct {
	mu     sync.Mutex
	active map[string]string
	pin    string
	bound  map[string]string
	order  *[]string
	err    error
}

func (f *fakeKMS) State(_ context.Context, c string) (KMSState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.order = append(*f.order, "kmsd-state")
	if f.err != nil {
		return KMSState{}, f.err
	}
	id := f.active[c]
	return KMSState{Active: id != "", KeyID: id, TLSPin: f.pin}, nil
}

func (f *fakeKMS) Bind(_ context.Context, c, ca string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.order = append(*f.order, "kmsd-bind")
	f.bound[c] = ca
	return nil
}

// nodeFake plays the docker exec of a node: its files, the plugin, the API server and the Secrets.
type nodeFake struct {
	mu      sync.Mutex
	inner   *fakeDocker
	order   *[]string
	files   map[string][]byte
	running map[string]bool
	plain   int
	// refuse makes the rewrite fail with an admission refusal of this Secret.
	refuse string
	// canaryUnder is the key_id of the canary after each write, one for each poll.
	canaryUnder []string
	canaryPolls int
	rewrites    int
	// probeFail is the number of probe calls that fail after the plugin manifest exists. probeKey replaces the key_id of the plugin.
	probeFail int
	probeKey  string
	// traced tells that the first action of init ran on the node.
	traced bool
}

var writeRE = regexp.MustCompile(`printf '%s' '([A-Za-z0-9+/=]*)' \| base64 -d > (\S+); chmod (\d+) \S+; mv (\S+) (\S+)$`)

func newNodeFake(order *[]string) *nodeFake {
	return &nodeFake{
		inner: &fakeDocker{}, order: order, plain: 3,
		files:   map[string][]byte{"/etc/kubernetes/pki/ca.crt": []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n"), apiManifestPath: []byte(apiManifest)},
		running: map[string]bool{"dev-cell-1-control-plane": true, "dev-cp-control-plane": true},
	}
}

func (n *nodeFake) event(e string) { *n.order = append(*n.order, e) }

func (n *nodeFake) run(ctx context.Context, args ...string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(args) >= 8 && args[0] == "exec" && args[2] == "timeout" && args[3] == "-k" {
		args = append([]string{args[0], args[1]}, args[6:]...)
	}
	if len(args) >= 4 && args[0] == "exec" && args[2] == "cat" {
		b, ok := n.files[args[3]]
		if !ok {
			return []byte("cat: " + args[3] + ": No such file or directory"), errors.New("exit 1")
		}
		n.event("read " + args[3])
		return b, nil
	}
	if len(args) >= 5 && args[0] == "exec" && args[2] == "sh" && args[3] == "-c" {
		if out, err, ok := n.script(args[1], args[4]); ok {
			return out, err
		}
	}
	if len(args) >= 5 && args[0] == "container" && args[1] == "inspect" && strings.Contains(args[3], "State.Running") {
		if v, ok := n.running[args[4]]; ok {
			return []byte(strconv.FormatBool(v) + "\n"), nil
		}
		return []byte("Error: No such container"), errors.New("exit 1")
	}
	return n.inner.run(ctx, args...)
}

func (n *nodeFake) script(_, s string) ([]byte, error, bool) {
	switch {
	case s == "mkdir -p "+pluginDir:
		n.traced = true
		n.event("trace")
		return nil, nil, true
	case strings.HasPrefix(s, "[ -d "+pluginDir+" ]"):
		if n.traced {
			return []byte("started\n"), nil, true
		}
		return []byte("not_started\n"), nil, true
	case strings.Contains(s, "base64 -d"):
		m := writeRE.FindStringSubmatch(s)
		if m == nil {
			return []byte("bad write script"), errors.New("exit 2"), true
		}
		data, _ := base64.StdEncoding.DecodeString(m[1])
		if strings.HasPrefix(m[2], nodeManifests+"/") {
			return []byte("temporary file in the manifests directory"), errors.New("exit 2"), true
		}
		n.files[m[5]] = data
		n.event("write " + m[5])
		return nil, nil, true
	case strings.Contains(s, "kms-plugin probe"):
		if _, ok := n.files[pluginManifest]; !ok {
			return []byte("no running kms-plugin container"), errors.New("exit 4"), true
		}
		if n.probeFail > 0 {
			n.probeFail--
			return []byte("the plugin does not answer Status"), errors.New("exit 1"), true
		}
		n.event("probe-ok")
		key := encKeyID
		if n.probeKey != "" {
			key = n.probeKey
		}
		return []byte(`{"key_id":"` + key + `"}` + "\n"), nil, true
	case strings.Contains(s, "/healthz/kms-providers"):
		if !strings.Contains(string(n.files[apiManifestPath]), "--encryption-provider-config=") {
			return []byte("Error from server (NotFound)"), errors.New("exit 1"), true
		}
		n.event("healthz")
		return []byte("ok"), nil, true
	case s == rewriteScript:
		n.event("rewrite")
		if n.refuse != "" {
			return []byte("REFUSED " + n.refuse + ": Error from server (Forbidden): error when replacing \"STDIN\": secrets \"x\" is forbidden: ValidatingAdmissionPolicy 'argocd-secrets-allowed' with binding 'argocd-secrets-allowed' denied request: no\n"), errors.New("exit 3"), true
		}
		n.plain = 0
		n.rewrites++
		return []byte("REWRITTEN 3\n"), nil, true
	case strings.Contains(s, "create secret generic "+canaryName):
		n.event("canary-write")
		return nil, nil, true
	case strings.Contains(s, "delete secret "+canaryName):
		n.event("canary-delete")
		return nil, nil, true
	case strings.Contains(s, "kms-plugin scan") && strings.Contains(s, "/registry/secrets/kube-system/kms-canary"):
		id := "unknown"
		if n.canaryPolls < len(n.canaryUnder) {
			id = n.canaryUnder[n.canaryPolls]
		}
		n.canaryPolls++
		return []byte(`{"by_key_id":{"` + id + `":1},"plain":0,"other":0}` + "\n"), nil, true
	case strings.Contains(s, "kms-plugin scan"):
		n.event("scan")
		return []byte(`{"by_key_id":{"` + encKeyID + `":3,"20260101T000000Z":2},"plain":` + itoa(n.plain) + `,"other":0}` + "\n"), nil, true
	}
	return nil, nil, false
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func newEncService(t *testing.T) (*Service, *nodeFake, *fakeKMS, *fakeRuntime, *[]string) {
	t.Helper()
	order := &[]string{}
	topo := &topology.Topology{
		NodeImage: "kindest/node:test@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5",
		Clusters: []topology.Cluster{
			{Name: "dev-cell-1", PodSubnet: "10.20.0.0/16", ServiceSubnet: "10.120.0.0/16", Issuer: "https://dev-cell-1.issuer.poc.internal", Components: []string{"cell-identity", "admission"}},
			testCluster,
		},
	}
	rt := &fakeRuntime{clusters: map[string]bool{}}
	n := newNodeFake(order)
	k := &fakeKMS{active: map[string]string{"dev-cell-1": encKeyID}, pin: encPin, bound: map[string]string{}, order: order}
	s := New(rt, topo)
	s.Docker = n.run
	s.Prober = fakeProber{obs: Observed{PodSubnet: "10.20.0.0/16", ServiceSubnet: "10.120.0.0/16", Issuer: "https://dev-cell-1.issuer.poc.internal", APIServer: "https://127.0.0.1:1", JWKS: json.RawMessage(`{}`)}}
	s.Reserved = func(context.Context) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.5.0/24")}, nil
	}
	s.Marker = &fakeMarker{}
	s.KMS = k
	s.PluginImage = func() (string, error) { return encImage, nil }
	s.KmsdAddr = "host.docker.internal:17447"
	s.EncWait, s.EncPoll = 200*time.Millisecond, 5*time.Millisecond
	s.CanaryWait, s.CanaryGap = 300*time.Millisecond, 5*time.Millisecond
	return s, n, k, rt, order
}

func indexOf(order []string, e string) int { return slices.Index(order, e) }

func TestInitOrder(t *testing.T) {
	t.Parallel()
	s, n, k, _, order := newEncService(t)
	n.probeFail = 2
	st, err := s.Encryption(context.Background(), "dev-cell-1", "init")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"kmsd-state", "read /etc/kubernetes/pki/ca.crt", "kmsd-bind", "write " + pluginConfigPath, "write " + pluginManifest,
		"probe-ok", "write " + encryptionConfig, "write " + apiManifestPath, "healthz", "rewrite", "scan",
	}
	last := -1
	for _, e := range want {
		i := indexOf(*order, e)
		if i < 0 {
			t.Fatalf("event %q is missing from %v", e, *order)
		}
		if i < last {
			t.Fatalf("event %q comes before an earlier step: %v", e, *order)
		}
		last = i
	}
	if st.Plain != 0 || !st.Plugin || st.KeyID != encKeyID || st.ByKeyID[encKeyID] != 3 {
		t.Fatalf("status %+v", st)
	}
	var pj pluginJSON
	if err := json.Unmarshal(n.files[pluginConfigPath], &pj); err != nil {
		t.Fatal(err)
	}
	if pj.Cluster != "dev-cell-1" || pj.Kmsd != "host.docker.internal:17447" || !slices.Equal(pj.Pins, []string{encPin}) {
		t.Fatalf("plugin.json: %+v", pj)
	}
	if k.bound["dev-cell-1"] == "" || !strings.Contains(k.bound["dev-cell-1"], "BEGIN CERTIFICATE") {
		t.Fatalf("bound CA: %q", k.bound["dev-cell-1"])
	}
	if string(n.files[encryptionConfig]) != string(EncryptionConfig()) || !strings.Contains(string(n.files[apiManifestPath]), "--encryption-provider-config=") {
		t.Fatal("the config or the API server manifest is not in place")
	}
	for _, f := range []string{pluginConfigPath, pluginManifest, encryptionConfig} {
		if bytes.Contains(n.files[f], []byte("MARKED")) {
			t.Fatalf("%s holds a marked value", f)
		}
	}
	before := len(*order)
	if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err != nil {
		t.Fatal(err)
	}
	for _, e := range (*order)[before:] {
		if e == "write "+apiManifestPath || e == "write "+pluginManifest || e == "write "+encryptionConfig {
			t.Fatalf("a second init wrote %q again", e)
		}
	}

	t.Run("a plugin with another key_id stops init", func(t *testing.T) {
		s, n, _, _, order := newEncService(t)
		n.probeKey = "20250101T000000Z"
		if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err == nil || !strings.Contains(err.Error(), "reports key_id") {
			t.Fatalf("err = %v", err)
		}
		for _, e := range *order {
			if e == "write "+encryptionConfig || e == "write "+apiManifestPath {
				t.Fatalf("init went on after a key_id that kmsd does not hold: %v", *order)
			}
		}

	})
}

func TestInitRefusesWithoutKEK(t *testing.T) {
	t.Parallel()
	s, n, k, _, order := newEncService(t)
	k.active = map[string]string{}
	_, err := s.Encryption(context.Background(), "dev-cell-1", "init")
	if !errors.Is(err, ErrNoKEK) {
		t.Fatalf("err = %v, want ErrNoKEK", err)
	}
	for _, e := range *order {
		if e != "kmsd-state" {
			t.Fatalf("init went on after the refusal: %v", *order)
		}
	}
	if len(k.bound) != 0 || len(n.files) != 2 {
		t.Fatalf("the refusal changed state: bound %v, files %d", k.bound, len(n.files))
	}
}

func TestInitReportsRefusedRewrite(t *testing.T) {
	t.Parallel()
	s, _, _, _, order := newEncService(t)
	s.Docker = func() DockerFunc {
		n := newNodeFake(order)
		n.refuse = "argocd extra-secret"
		return n.run
	}()
	_, err := s.Encryption(context.Background(), "dev-cell-1", "init")
	if err == nil {
		t.Fatal("init passed with a refused rewrite")
	}
	for _, want := range []string{"argocd/extra-secret", "argocd-secrets-allowed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q: %v", want, err)
		}
	}
	if slices.Contains(*order, "scan") {
		t.Errorf("init scanned after a refusal: %v", *order)
	}
}

func TestInitFailsWhenPlainValuesStay(t *testing.T) {
	t.Parallel()
	s, n, _, _, _ := newEncService(t)
	n.plain = 2
	// A rewrite that leaves plain values in etcd must not pass.
	d := n.run
	s.Docker = func(ctx context.Context, args ...string) ([]byte, error) {
		out, err := d(ctx, args...)
		n.mu.Lock()
		if n.rewrites > 0 {
			n.plain = 2
		}
		n.mu.Unlock()
		return out, err
	}
	if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err == nil || !strings.Contains(err.Error(), "plain") {
		t.Fatalf("err = %v, want plain values", err)
	}
}

func TestCreateRunsInit(t *testing.T) {
	t.Parallel()
	s, n, k, rt, order := newEncService(t)
	if _, err := s.Create(context.Background(), "dev-cell-1", false); err != nil {
		t.Fatal(err)
	}
	if len(rt.created) != 1 {
		t.Fatalf("created %d clusters", len(rt.created))
	}
	if k.bound["dev-cell-1"] == "" || n.rewrites != 1 {
		t.Fatalf("a new cluster was not bound and encrypted: bound %v, rewrites %d", k.bound, n.rewrites)
	}
	if indexOf(*order, "kmsd-state") != 0 {
		t.Fatalf("kmsd was not asked before the cluster was made: %v", *order)
	}

	t.Run("a cluster with no KEK is not created", func(t *testing.T) {
		s, _, k, rt, _ := newEncService(t)
		k.active = map[string]string{}
		if _, err := s.Create(context.Background(), "dev-cell-1", false); !errors.Is(err, ErrNoKEK) {
			t.Fatalf("err = %v", err)
		}
		if len(rt.created) != 0 {
			t.Fatal("the cluster was created with no KEK")
		}
	})
	t.Run("a missing image refuses before the cluster is made", func(t *testing.T) {
		s, _, k, rt, _ := newEncService(t)
		s.PluginImage = func() (string, error) {
			return "", errors.New("build/images.env has no IMAGE_KMS_PLUGIN. Run: mise run images")
		}
		if _, err := s.Create(context.Background(), "dev-cell-1", false); err == nil || !strings.Contains(err.Error(), "mise run images") {
			t.Fatalf("err = %v", err)
		}
		if len(rt.created) != 0 || len(k.bound) != 0 {
			t.Fatalf("created %d, bound %v", len(rt.created), k.bound)
		}
	})
	t.Run("a missing TLS pin refuses before the cluster is made", func(t *testing.T) {
		s, _, k, rt, _ := newEncService(t)
		k.pin = ""
		if _, err := s.Create(context.Background(), "dev-cell-1", false); err == nil || !strings.Contains(err.Error(), "kms:create-kek") {
			t.Fatalf("err = %v", err)
		}
		if len(rt.created) != 0 {
			t.Fatal("the cluster was created")
		}
	})
	t.Run("a rerun finishes an init that failed", func(t *testing.T) {
		s, n, k, rt, _ := newEncService(t)
		img := s.PluginImage
		s.PluginImage = func() (string, error) { return "", errors.New("late failure") }
		rt.clusters["dev-cell-1"] = true
		n.traced = true
		if _, err := s.Up(context.Background(), "dev-cell-1"); err == nil || !strings.Contains(err.Error(), "kms:encrypt -- init --cluster dev-cell-1") {
			t.Fatalf("Up reports success over plain Secrets, or names no finish command: %v", err)
		}
		s.PluginImage = img
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if k.bound["dev-cell-1"] == "" || n.rewrites != 1 || n.plain != 0 {
			t.Fatalf("the rerun did not finish: bound %v, rewrites %d, plain %d", k.bound, n.rewrites, n.plain)
		}
	})
	t.Run("a cluster made before M12 is left alone, with kmsd down", func(t *testing.T) {
		s, n, k, rt, order := newEncService(t)
		k.err = errors.New("kmsd does not answer")
		rt.clusters["dev-cell-1"] = true
		var buf bytes.Buffer
		s.Log = slog.New(slog.NewJSONHandler(&buf, nil))
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"msg":"encryption_not_started"`) || !strings.Contains(buf.String(), `"cluster":"dev-cell-1"`) {
			t.Fatalf("log: %s", buf.String())
		}
		if slices.Contains(*order, "kmsd-state") || n.traced {
			t.Fatalf("kmsd was asked or the node changed: %v", *order)
		}
	})
	t.Run("a configureNode failure after the create is finished by the rerun", func(t *testing.T) {
		s, n, k, _, order := newEncService(t)
		d := n.run
		fail := true
		s.Docker = func(ctx context.Context, args ...string) ([]byte, error) {
			if fail && len(args) > 3 && args[0] == "exec" && strings.Contains(strings.Join(args, " "), "containerd config dump") {
				fail = false
				return []byte("boom"), errors.New("exit 1")
			}
			return d(ctx, args...)
		}
		if _, err := s.Create(context.Background(), "dev-cell-1", false); err == nil {
			t.Fatal("the create passed with a failed node setting")
		}
		if !n.traced || indexOf(*order, "trace") < 0 {
			t.Fatalf("no trace after the create: %v", *order)
		}
		var buf bytes.Buffer
		s.Log = slog.New(slog.NewJSONHandler(&buf, nil))
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "encryption_not_started") || k.bound["dev-cell-1"] == "" || n.rewrites != 1 {
			t.Fatalf("the rerun did not finish init: log %s, bound %v, rewrites %d", buf.String(), k.bound, n.rewrites)
		}
	})
	t.Run("a cluster made before M12 is not encrypted when kmsd holds a KEK", func(t *testing.T) {
		s, n, k, rt, _ := newEncService(t)
		rt.clusters["dev-cell-1"] = true
		for range 2 {
			if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
				t.Fatal(err)
			}
		}
		if len(k.bound) != 0 || n.rewrites != 0 || n.traced {
			t.Fatalf("Up encrypted a cluster where init never began: bound %v, rewrites %d", k.bound, n.rewrites)
		}
	})
	t.Run("a started init that is incomplete is finished", func(t *testing.T) {
		s, n, k, rt, _ := newEncService(t)
		n.traced = true
		rt.clusters["dev-cell-1"] = true
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if k.bound["dev-cell-1"] == "" || n.rewrites != 1 {
			t.Fatalf("bound %v, rewrites %d", k.bound, n.rewrites)
		}
	})
	t.Run("a finished cluster is not touched", func(t *testing.T) {
		s, n, k, rt, _ := newEncService(t)
		if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err != nil {
			t.Fatal(err)
		}
		k.bound = map[string]string{}
		rt.clusters["dev-cell-1"] = true
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if len(k.bound) != 0 || n.rewrites != 1 {
			t.Fatalf("a finished cluster got init again: bound %v, rewrites %d", k.bound, n.rewrites)
		}
	})
	t.Run("plain values after a flag still finish", func(t *testing.T) {
		s, n, _, rt, _ := newEncService(t)
		if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		n.plain = 2
		n.mu.Unlock()
		rt.clusters["dev-cell-1"] = true
		if _, err := s.Up(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		if n.rewrites != 2 {
			t.Fatalf("rewrites %d, want a second rewrite", n.rewrites)
		}
	})
	t.Run("a cluster with no admission component", func(t *testing.T) {
		s, _, k, rt, _ := newEncService(t)
		s.Prober = fakeProber{obs: matchingObs()}
		if _, err := s.Create(context.Background(), "rogue", false); err != nil {
			t.Fatal(err)
		}
		if len(rt.created) != 1 || len(k.bound) != 0 {
			t.Fatalf("rogue: created %d, bound %v", len(rt.created), k.bound)
		}
	})
	t.Run("no KMS connection means no step", func(t *testing.T) {
		s, _, _, rt, _ := newEncService(t)
		s.KMS = nil
		if _, err := s.Create(context.Background(), "dev-cell-1", false); err != nil || len(rt.created) != 1 {
			t.Fatalf("err = %v, created %d", err, len(rt.created))
		}
	})
}

func TestWritePinsWritesExactlyThese(t *testing.T) {
	t.Parallel()
	s, n, _, _, _ := newEncService(t)
	other := strings.Repeat("b", 64)
	pj, _ := json.Marshal(pluginJSON{Cluster: "dev-cell-1", Kmsd: "host.docker.internal:17447", Pins: []string{encPin}})
	n.files[pluginConfigPath] = pj
	if err := s.WritePins(context.Background(), []string{encPin, other}); err != nil {
		t.Fatal(err)
	}
	var got pluginJSON
	if err := json.Unmarshal(n.files[pluginConfigPath], &got); err != nil {
		t.Fatal(err)
	}
	if got.Cluster != "dev-cell-1" || !slices.Equal(got.Pins, []string{encPin, other}) {
		t.Fatalf("plugin.json: %+v", got)
	}
	if err := s.WritePins(context.Background(), []string{other}); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(n.files[pluginConfigPath], &got)
	if !slices.Equal(got.Pins, []string{other}) {
		t.Fatalf("the old pin stays: %+v", got)
	}
	if _, ok := n.files["/etc/kubernetes/kms/plugin.json"]; !ok || len(n.files) < 3 {
		t.Fatal("no file written")
	}
	for _, bad := range [][]string{nil, {"short"}, {encPin, other, encPin}, {strings.ToUpper(encPin)}} {
		if err := s.WritePins(context.Background(), bad); err == nil {
			t.Errorf("pins %v are accepted", bad)
		}
	}
}

func TestCanaryWaitsForNewKeyID(t *testing.T) {
	t.Parallel()
	s, n, _, _, order := newEncService(t)
	n.canaryUnder = []string{"20260101T000000Z", "20260101T000000Z", encKeyID}
	if err := s.Canary(context.Background(), "dev-cell-1", encKeyID); err != nil {
		t.Fatal(err)
	}
	if n.canaryPolls != 3 || (*order)[len(*order)-1] != "canary-delete" {
		t.Fatalf("polls %d, events %v", n.canaryPolls, *order)
	}
	s2, n2, _, _, _ := newEncService(t)
	n2.canaryUnder = []string{"20260101T000000Z"}
	if err := s2.Canary(context.Background(), "dev-cell-1", encKeyID); err == nil {
		t.Fatal("the canary passed under the old key_id")
	}
	if err := s2.Canary(context.Background(), "dev-cell-1", "not-an-id"); err == nil {
		t.Fatal("a bad key_id is accepted")
	}
}

func TestCountKeyID(t *testing.T) {
	t.Parallel()
	s, _, _, _, _ := newEncService(t)
	if n, err := s.CountKeyID(context.Background(), "dev-cell-1", "20260101T000000Z"); err != nil || n != 2 {
		t.Fatalf("count %d, %v", n, err)
	}
	if n, err := s.CountKeyID(context.Background(), "dev-cell-1", "20250101T000000Z"); err != nil || n != 0 {
		t.Fatalf("count of an unknown key_id %d, %v", n, err)
	}
}

func TestImageFromEnvFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := filepath.Join(dir, "images.env")
	if err := os.WriteFile(f, []byte("# commit abc\nIMAGE_CELLD=localhost:5001/celld@sha256:"+strings.Repeat("1", 64)+"\n"+PluginImageVar+"="+encImage+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := ImageFromEnvFile(f, PluginImageVar); err != nil || got != encImage {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := ImageFromEnvFile(f, "IMAGE_NOPE"); err == nil || !strings.Contains(err.Error(), "mise run images") {
		t.Fatalf("err = %v", err)
	}
	if err := os.WriteFile(f, []byte(PluginImageVar+"=localhost:5001/kms-plugin:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImageFromEnvFile(f, PluginImageVar); err == nil {
		t.Fatal("an image with no digest is accepted")
	}
}

func TestWritePinsRefusesStoppedNode(t *testing.T) {
	t.Parallel()
	s, n, _, _, _ := newEncService(t)
	pj, _ := json.Marshal(pluginJSON{Cluster: "dev-cell-1", Kmsd: "h:1", Pins: []string{encPin}})
	n.files[pluginConfigPath] = pj
	n.running["rogue-control-plane"] = false
	err := s.WritePins(context.Background(), []string{strings.Repeat("b", 64)})
	if err == nil || !strings.Contains(err.Error(), "does not run") {
		t.Fatalf("err = %v", err)
	}
	var got pluginJSON
	_ = json.Unmarshal(n.files[pluginConfigPath], &got)
	if got.Pins[0] != strings.Repeat("b", 64) {
		t.Fatalf("a running node was not written: %+v", got)
	}
}

func TestInitKeepsTwoPinsOfRotation(t *testing.T) {
	t.Parallel()
	s, n, _, _, _ := newEncService(t)
	other := strings.Repeat("b", 64)
	pj, _ := json.Marshal(pluginJSON{Cluster: "dev-cell-1", Kmsd: "host.docker.internal:17447", Pins: []string{encPin, other}})
	n.files[pluginConfigPath] = pj
	if _, err := s.Encryption(context.Background(), "dev-cell-1", "init"); err != nil {
		t.Fatal(err)
	}
	var got pluginJSON
	_ = json.Unmarshal(n.files[pluginConfigPath], &got)
	if !slices.Equal(got.Pins, []string{encPin, other}) {
		t.Fatalf("pins: %v", got.Pins)
	}
}

func TestNodeScriptsRunUnderTimeoutInTheNode(t *testing.T) {
	t.Parallel()
	s, n, _, _, _ := newEncService(t)
	var seen [][]string
	inner := n.run
	s.Docker = func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) > 2 && args[2] == "timeout" {
			seen = append(seen, args[2:7])
		}
		return inner(ctx, args...)
	}
	s.NodeTimeout = 60 * time.Second
	if _, err := s.CountKeyID(context.Background(), "dev-cell-1", "20260101T000000Z"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rewrite(context.Background(), "dev-cell-1"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || !slices.Equal(seen[0], []string{"timeout", "-k", "5", "50", "sh"}) || !slices.Equal(seen[1], seen[0]) {
		t.Fatalf("calls: %v, want each script under timeout inside the node, 10 s before the client limit", seen)
	}
	if nodeLimit(4*time.Second) != "2" || nodeLimit(2*time.Minute) != "110" {
		t.Fatalf("limits %s, %s", nodeLimit(4*time.Second), nodeLimit(2*time.Minute))
	}
}
