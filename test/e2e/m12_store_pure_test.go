package e2e

// The pure rules of the M12 cluster tests of Task 19: the checks of an etcd value, the status of kmsd, the restart counts of pods, the probes of the
// secret store scope and the rule that no log line holds a name. This file has no build tag.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
)

// m12EncPrefix starts the value of an encrypted Secret in etcd: the KMS v2 provider poc-kms.
const m12EncPrefix = "k8s:enc:kms:v2:poc-kms:"

// m12CheckEtcdValue lists what is wrong with the etcd value of a Secret that holds plain: no provider prefix, or the plain value or its
// base64 form in the bytes. The problems hold no value.
func m12CheckEtcdValue(value, plain []byte) []string {
	var bad []string
	if !bytes.HasPrefix(value, []byte(m12EncPrefix)) {
		bad = append(bad, "the value does not start with "+m12EncPrefix)
	}
	if len(plain) > 0 && bytes.Contains(value, plain) {
		bad = append(bad, "the value holds the plain form of the canary")
	}
	if len(plain) > 0 && bytes.Contains(value, []byte(base64.StdEncoding.EncodeToString(plain))) {
		bad = append(bad, "the value holds the base64 form of the canary")
	}
	return bad
}

// m12UnderKey reports whether an etcd value is encrypted under keyID. A KMS v2 object carries its key_id as plain text.
func m12UnderKey(value []byte, keyID string) bool {
	return keyID != "" && bytes.HasPrefix(value, []byte(m12EncPrefix)) && bytes.Contains(value, []byte(keyID))
}

// m12KeyStatus is the part of the status of one cluster in kmsd that the tests read.
type m12KeyStatus struct {
	State    string   `json:"state"`
	KeyID    string   `json:"key_id"`
	Held     int      `json:"held"`
	Retired  int      `json:"retired"`
	Retiring []string `json:"retiring"`
}

// m12Kmsd is the answer of mise run kms:serve -- status.
type m12Kmsd struct {
	Running bool `json:"running"`
	Kmsd    *struct {
		Clusters map[string]m12KeyStatus `json:"clusters"`
	} `json:"kmsd"`
}

// m12ParseKmsd decodes the last line of the output of kms:serve -- status.
func m12ParseKmsd(out string) (m12Kmsd, error) {
	var st m12Kmsd
	if err := json.Unmarshal([]byte(m12LastLine(out)), &st); err != nil {
		return st, fmt.Errorf("the status of kmsd is no JSON: %w", err)
	}
	return st, nil
}

// answers reports whether kmsd runs and answers on its control socket.
func (s m12Kmsd) answers() bool { return s.Running && s.Kmsd != nil }

// m12LastLine returns the last non-empty line of an output.
func m12LastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// m12EncStatus is the last line of mise run kms:encrypt -- status.
type m12EncStatus struct {
	KeyID   string         `json:"key_id"`
	Plain   int            `json:"plain"`
	ByKeyID map[string]int `json:"by_key_id"`
	Plugin  bool           `json:"plugin"`
}

// m12ParseEnc decodes the last line of the output of kms:encrypt -- status.
func m12ParseEnc(out string) (m12EncStatus, error) {
	var st m12EncStatus
	if err := json.Unmarshal([]byte(m12LastLine(out)), &st); err != nil {
		return st, fmt.Errorf("the encryption status is no JSON: %w", err)
	}
	return st, nil
}

// m12Pod is the restart state of one pod.
type m12Pod struct {
	UID      string
	Restarts int
	Job      bool
}

// m12ParsePods reads the JSON of a pod list into the restart state of each pod, keyed by namespace/name. It keeps no field but the
// namespace, the name, the UID and the restart counts.
func m12ParsePods(raw []byte) (map[string]m12Pod, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
				UID       string `json:"uid"`
				Owners    []struct {
					Kind string `json:"kind"`
				} `json:"ownerReferences"`
			} `json:"metadata"`
			Status struct {
				ContainerStatuses     []struct{ RestartCount int } `json:"containerStatuses"`
				InitContainerStatuses []struct{ RestartCount int } `json:"initContainerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("the pod list is no JSON: %w", err)
	}
	out := map[string]m12Pod{}
	for _, it := range list.Items {
		p := m12Pod{UID: it.Metadata.UID}
		for _, o := range it.Metadata.Owners {
			p.Job = p.Job || o.Kind == "Job"
		}
		for _, c := range it.Status.ContainerStatuses {
			p.Restarts += c.RestartCount
		}
		for _, c := range it.Status.InitContainerStatuses {
			p.Restarts += c.RestartCount
		}
		out[it.Metadata.Namespace+"/"+it.Metadata.Name] = p
	}
	return out, nil
}

// m12RestartDiff lists each pod that restarted, was replaced under the same name, went away, or appeared under a new name. A pod that a Job owns may go
// away or appear. skip drops a pod by its key.
func m12RestartDiff(before, after map[string]m12Pod, skip func(key string) bool) []string {
	var bad []string
	for key, b := range before {
		if skip != nil && skip(key) {
			continue
		}
		a, ok := after[key]
		switch {
		case !ok && !b.Job:
			bad = append(bad, key+" is gone")
		case !ok:
		case a.UID != b.UID:
			bad = append(bad, key+" was replaced")
		case a.Restarts > b.Restarts:
			bad = append(bad, fmt.Sprintf("%s restarted %d times", key, a.Restarts-b.Restarts))
		}
	}
	for key, a := range after {
		if _, ok := before[key]; !ok && !a.Job && (skip == nil || !skip(key)) {
			bad = append(bad, key+" is new")
		}
	}
	slices.Sort(bad)
	return bad
}

// m12OutsideKubeSystem and m12ProbeNamespace drop the pods that a restart check does not cover.
func m12OutsideKubeSystem(key string) bool { return strings.HasPrefix(key, "kube-system/") }

func m12ProbeNamespace(key string) bool { return strings.HasPrefix(key, "m12-probe-") }

// m12KmsWriteErr reports whether a write error is the one of a KMS provider whose data key expired.
func m12KmsWriteErr(text string) bool {
	return strings.Contains(text, "encryptedDEKSource") && strings.Contains(text, "expired")
}

// m12KmsReadErr reports whether a read error is the one of a Secret that the API server cannot decrypt.
func m12KmsReadErr(text string) bool {
	return strings.Contains(text, "not transformable") || strings.Contains(text, "StorageError")
}

// m12MovedRefusal tells which layer refused the sync of the bundle of the moved tag: the AppProject for the exact kind, or the policy
// platform-cluster-objects for the exact object. The text of an Application that the project refuses for its source or its destination answers "".
func m12MovedRefusal(text, kind, name string) string {
	switch {
	case strings.Contains(text, "rbac.authorization.k8s.io:"+kind+" is not permitted in project"):
		return "appproject"
	case strings.Contains(text, "platform-cluster-objects") && (strings.Contains(text, name) || strings.Contains(text, kind)):
		return "platform-cluster-objects"
	}
	return ""
}

// m12ScopeProbes splits the value of POC_SECRET_SCOPE_PROBES into its remote keys.
func m12ScopeProbes(env string) []string { return strings.Fields(env) }

// m12ScopeLog is the only text that the scope test writes about its probes: the count.
func m12ScopeLog(n int) string { return fmt.Sprintf("the store of dev-cp refuses %d foreign items", n) }

// m12ScopeExternalSecret is the probe ExternalSecret of the store scope test. Its target has a constant template with mergePolicy Replace, so the
// value of the store never reaches the Secret, even when the store answers a foreign item.
func m12ScopeExternalSecret(ns, name, remote, storeKind, store string, labels map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels},
		"spec": map[string]any{
			"refreshInterval": "1h",
			"secretStoreRef":  map[string]any{"kind": storeKind, "name": store},
			"target": map[string]any{"name": name, "creationPolicy": "Owner",
				"template": map[string]any{"mergePolicy": "Replace", "data": map[string]any{"v": "m12-scope-probe"}}},
			"data": []any{map[string]any{"secretKey": "v", "remoteRef": map[string]any{"key": remote}}},
		},
	}
}

// m12Scrub replaces each name in text, so a message of a tool never carries a probe or an item name into a log.
func m12Scrub(text string, names ...string) string {
	for _, n := range names {
		if n != "" {
			text = strings.ReplaceAll(text, n, "<redacted>")
		}
	}
	return text
}

// m12DropCluster removes the lines of a cluster from the text of m12-rotation.
func m12DropCluster(text, cluster string) string {
	var keep []string
	for l := range strings.SplitSeq(text, "\n") {
		if l != "" && !strings.HasPrefix(l, cluster+" ") {
			keep = append(keep, l)
		}
	}
	if len(keep) == 0 {
		return ""
	}
	return strings.Join(keep, "\n") + "\n"
}

// m12LogLeaks lists each call of t.Log, t.Error, t.Fatal or t.Skip in the Go source whose arguments name a probe, or read an environment
// variable.
func m12LogLeaks(src string, names ...string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "src.go", src, 0)
	if err != nil {
		return nil, err
	}
	logCalls := map[string]bool{"Log": true, "Logf": true, "Error": true, "Errorf": true, "Fatal": true, "Fatalf": true, "Skip": true, "Skipf": true}
	var bad []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !logCalls[sel.Sel.Name] {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "t" {
			return true
		}
		for _, arg := range call.Args {
			ast.Inspect(arg, func(a ast.Node) bool {
				switch a := a.(type) {
				case *ast.Ident:
					if a.Name == "probe" || a.Name == "probes" || slices.Contains(names, a.Name) {
						bad = append(bad, "t."+sel.Sel.Name+" names "+a.Name)
					}
				case *ast.CallExpr:
					if s, ok := a.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Getenv" {
						bad = append(bad, "t."+sel.Sel.Name+" reads the environment")
					}
				}
				return true
			})
		}
		return true
	})
	return bad, nil
}

func TestM12CheckEtcdValue(t *testing.T) {
	plain := []byte("0123456789abcdef0123456789abcdef")
	good := append([]byte(m12EncPrefix), []byte("\x00\x01 opaque 20261126T000000Z")...)
	if bad := m12CheckEtcdValue(good, plain); len(bad) != 0 {
		t.Errorf("an encrypted value gave %v", bad)
	}
	b64 := base64.StdEncoding.EncodeToString(plain)
	for name, v := range map[string][]byte{
		"plain value":   append(slices.Clone(good), plain...),
		"base64 value":  append(slices.Clone(good), b64...),
		"no prefix":     []byte("k8s\x00\x0a\x0f" + string(plain)),
		"identity form": append([]byte("k8s:enc:aescbc:v1:key1:"), plain...),
	} {
		if bad := m12CheckEtcdValue(v, plain); len(bad) == 0 {
			t.Errorf("%s gave no problem", name)
		}
	}
	for _, p := range m12CheckEtcdValue(append(slices.Clone(good), plain...), plain) {
		if strings.Contains(p, string(plain)) {
			t.Errorf("a problem holds the plain value: %q", p)
		}
	}
	if !m12UnderKey(good, "20261126T000000Z") || m12UnderKey(good, "20261126T000001Z") || m12UnderKey(plain, "20261126T000000Z") || m12UnderKey(good, "") {
		t.Error("m12UnderKey does not tell the key_id of a value")
	}
}

func TestM12ParseStatus(t *testing.T) {
	st, err := m12ParseKmsd("[kms:serve] $ x\n" + `{"running":true,"pid":7,"kmsd":{"ok":true,"clusters":{"dev-cell-2":{"state":"active","key_id":"20261126T000000Z","held":2,"retired":1,"retiring":["20261125T000000Z"]}}},"last_log":""}`)
	if err != nil || !st.answers() {
		t.Fatalf("a running kmsd gave %+v, %v", st, err)
	}
	if c := st.Kmsd.Clusters["dev-cell-2"]; c.KeyID != "20261126T000000Z" || c.Held != 2 || c.Retired != 1 || len(c.Retiring) != 1 {
		t.Errorf("the cluster status is %+v", c)
	}
	down, err := m12ParseKmsd(`{"running":false,"pid":null,"kmsd":null}`)
	if err != nil || down.answers() {
		t.Errorf("a stopped kmsd gave %+v, %v", down, err)
	}
	if _, err := m12ParseKmsd("not json"); err == nil {
		t.Error("a text that is no JSON gave no error")
	}
	enc, err := m12ParseEnc("go: downloading x\n" + `{"key_id":"k1","plain":0,"by_key_id":{"k1":4},"plugin":true}`)
	if err != nil || enc.KeyID != "k1" || enc.Plain != 0 || enc.ByKeyID["k1"] != 4 || !enc.Plugin {
		t.Errorf("the encryption status is %+v, %v", enc, err)
	}
}

func TestM12RestartDiff(t *testing.T) {
	pods := func(s string) map[string]m12Pod {
		m, err := m12ParsePods([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	const one = `{"items":[{"metadata":{"namespace":"a","name":"p","uid":"u1"},"status":{"containerStatuses":[{"restartCount":1}],"initContainerStatuses":[{"restartCount":0}]}},` +
		`{"metadata":{"namespace":"kube-system","name":"api","uid":"u2"},"status":{"containerStatuses":[{"restartCount":0}]}},` +
		`{"metadata":{"namespace":"m12-probe-ab","name":"x","uid":"u3"},"status":{}}]}`
	before := pods(one)
	if bad := m12RestartDiff(before, pods(one), nil); len(bad) != 0 {
		t.Errorf("the same pods gave %v", bad)
	}
	after := pods(strings.Replace(strings.Replace(one, `"restartCount":1`, `"restartCount":3`, 1), `"u2"`, `"u9"`, 1))
	if bad := m12RestartDiff(before, after, nil); !slices.Equal(bad, []string{"a/p restarted 2 times", "kube-system/api was replaced"}) {
		t.Errorf("the changed pods gave %v", bad)
	}
	if bad := m12RestartDiff(before, after, m12OutsideKubeSystem); !slices.Equal(bad, []string{"a/p restarted 2 times"}) {
		t.Errorf("a check that skips kube-system gave %v", bad)
	}
	gone := pods(`{"items":[]}`)
	if bad := m12RestartDiff(before, gone, nil); len(bad) != 3 {
		t.Errorf("pods that went away gave %v, want 3", bad)
	}
	renamed := pods(`{"items":[{"metadata":{"namespace":"a","name":"p-2","uid":"u7"},"status":{}},{"metadata":{"namespace":"j","name":"job-x","uid":"u8","ownerReferences":[{"kind":"Job"}]},"status":{}}]}`)
	if bad := m12RestartDiff(map[string]m12Pod{"a/p": {UID: "u1"}}, renamed, nil); !slices.Equal(bad, []string{"a/p is gone", "a/p-2 is new"}) {
		t.Errorf("a pod replaced under a new name gave %v", bad)
	}
	if bad := m12RestartDiff(map[string]m12Pod{"j/job-old": {UID: "u9", Job: true}}, renamed, func(k string) bool { return k == "a/p-2" }); len(bad) != 0 {
		t.Errorf("Job pods that come and go gave %v", bad)
	}
	if !m12ProbeNamespace("m12-probe-ab/x") || m12ProbeNamespace("a/p") {
		t.Error("m12ProbeNamespace does not tell a probe namespace")
	}
}

func TestM12DropCluster(t *testing.T) {
	text := "dev-cell-2 canary k1 k2\ndev-cell-1 created k3 k4\ndev-cell-2 promoted k1 k2\n"
	if got := m12DropCluster(text, "dev-cell-2"); got != "dev-cell-1 created k3 k4\n" {
		t.Errorf("the text holds %q", got)
	}
	if got := m12DropCluster("dev-cell-2 a b c\n", "dev-cell-2"); got != "" {
		t.Errorf("an emptied text holds %q", got)
	}
}

// TestStoreScopeLogsNoName pins that the scope test writes the count of its probes and nothing else about them.
func TestStoreScopeLogsNoName(t *testing.T) {
	probes := m12ScopeProbes("  ops/operator-key   ops/approver-key kms-items  ")
	if len(probes) != 3 || len(m12ScopeProbes("")) != 0 || len(m12ScopeProbes(" \t")) != 0 {
		t.Fatalf("the probes are %d, and an empty value gives probes", len(probes))
	}
	line := m12ScopeLog(len(probes))
	if !strings.Contains(line, "3") {
		t.Errorf("the log line %q holds no count", line)
	}
	text := "store poc-secrets: cannot read ops/operator-key: denied, then kms-items too"
	for _, p := range probes {
		if strings.Contains(line, p) {
			t.Errorf("the log line holds a probe name")
		}
		if strings.Contains(m12Scrub(text, probes...), p) {
			t.Errorf("a scrubbed message holds a probe name")
		}
	}
	if got := m12Scrub("a b", ""); got != "a b" {
		t.Errorf("a scrub with an empty name gave %q", got)
	}

	for _, file := range []string{"m12_store_test.go", "m12_encryption_test.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		if file == "m12_store_test.go" {
			names = []string{"key", "body", "ctrlKey"}
		}
		bad, err := m12LogLeaks(string(src), names...)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		if len(bad) != 0 {
			t.Errorf("%s: %v", file, bad)
		}
	}
	if bad, err := m12LogLeaks("package p\nfunc f(t T) { t.Logf(\"%s\", key); t.Fatalf(\"%s\", body) }\n", "key", "body"); err != nil || len(bad) != 2 {
		t.Errorf("a source that logs the key and the body gave %v, %v, want 2 leaks", bad, err)
	}
	bad, err := m12LogLeaks("package p\nfunc f(t T) { for _, probe := range probes { t.Logf(\"%s\", probe); t.Errorf(\"%s\", os.Getenv(\"X\")); t.Logf(\"%d\", len(probes)) } }\n")
	if err != nil || len(bad) != 3 {
		t.Errorf("a mutated source gave %v, %v, want 3 leaks", bad, err)
	}
}

// m12DropDefaultDeny returns objs without the NetworkPolicy default-deny of the namespace, and whether it held one.
func m12DropDefaultDeny(objs []map[string]any, ns string) ([]map[string]any, bool) {
	var kept []map[string]any
	dropped := false
	for _, o := range objs {
		meta, _ := o["metadata"].(map[string]any)
		if o["kind"] == "NetworkPolicy" && meta["name"] == "default-deny" && meta["namespace"] == ns {
			dropped = true
			continue
		}
		kept = append(kept, o)
	}
	return kept, dropped
}

// TestM12DefaultDenyProbeRefused runs the embedded policy on the objects of the probe namespace_default_deny: the Namespace apps-demo of the
// component namespaces, listed in objectNamespaces, with a set that holds no default-deny for it.
func TestM12DefaultDenyProbeRefused(t *testing.T) {
	ns := "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: apps-demo\n  labels: {istio-injection: enabled, cell.poc.internal/workloads: \"true\", pod-security.kubernetes.io/enforce: restricted}\n"
	policy := func(name string) string {
		return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny\n  namespace: " + name +
			"\nspec:\n  podSelector: {}\n  policyTypes: [Ingress, Egress]\n"
	}
	objs, err := bundleapply.Decode([]byte(ns), 10)
	if err != nil {
		t.Fatal(err)
	}
	for name, others := range map[string][]string{"none": nil, "others only": {"argocd", "cell-system", "istio-system"}} {
		c, err := bundleapply.NewChecker("cell", bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
		if err != nil {
			t.Fatal(err)
		}
		var denies []bundleapply.Object
		for _, o := range others {
			d, err := bundleapply.Decode([]byte(policy(o)), 10)
			if err != nil {
				t.Fatal(err)
			}
			denies = append(denies, d...)
		}
		c.AddDefaultDenies(bundleapply.DefaultDenyNamespaces(denies))
		err = c.Check(context.Background(), "namespaces", objs)
		var ref *bundleapply.Refusal
		if !errors.As(err, &ref) || ref.Detail != "namespace_default_deny" {
			t.Errorf("%s: the policy answered %v, want the detail namespace_default_deny", name, err)
		}
	}
	c, _ := bundleapply.NewChecker("cell", bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
	d, _ := bundleapply.Decode([]byte(policy("apps-demo")), 10)
	c.AddDefaultDenies(bundleapply.DefaultDenyNamespaces(d))
	if err := c.Check(context.Background(), "namespaces", objs); err != nil {
		t.Errorf("a set with the default-deny gave %v, want none", err)
	}
	kept, dropped := m12DropDefaultDeny([]map[string]any{{"kind": "NetworkPolicy", "metadata": map[string]any{"name": "default-deny", "namespace": "apps-demo"}}, {"kind": "ConfigMap"}}, "apps-demo")
	if !dropped || len(kept) != 1 {
		t.Errorf("m12DropDefaultDeny kept %d objects, dropped %v", len(kept), dropped)
	}
}

func TestM12MovedRefusal(t *testing.T) {
	const kind, name = "ClusterRoleBinding", "m12-moved-binding"
	for text, want := range map[string]string{
		`{"message":"resource rbac.authorization.k8s.io:ClusterRoleBinding is not permitted in project cell"}`: "appproject",
		`{"message":"ValidatingAdmissionPolicy 'platform-cluster-objects' denied request: m12-moved-binding"}`: "platform-cluster-objects",
		`{"message":"application destination server is not permitted in project cell"}`:                        "",
		`{"message":"resource rbac.authorization.k8s.io:ClusterRole is not permitted in project cell"}`:        "",
		`{"message":"ValidatingAdmissionPolicy 'other' denied"}`:                                               "",
	} {
		if got := m12MovedRefusal(text, kind, name); got != want {
			t.Errorf("%s gave %q, want %q", text, got, want)
		}
	}
}

func TestM12KmsErrors(t *testing.T) {
	const write = `Internal error occurred: encryptedDEKSource with keyID hash "sha256:x" expired at 2026-12-09T00:31:23Z (current time is 2026-12-09T00:31:28Z)`
	const read = `Internal error occurred: StorageError: corrupt object, Code: 7, AdditionalErrorMsg: data from the storage is not transformable revision=0: got unexpected nil transformer`
	if !m12KmsWriteErr(write) || m12KmsWriteErr("etcdserver: leader changed") || m12KmsWriteErr(read) {
		t.Error("m12KmsWriteErr does not tell the expiry of a data key")
	}
	if !m12KmsReadErr(read) || m12KmsReadErr("the server is currently unable to handle the request") || m12KmsReadErr(write) {
		t.Error("m12KmsReadErr does not tell a Secret that cannot be decrypted")
	}
}

func TestM12ScopeProbeNeverTemplatesTheStoreValue(t *testing.T) {
	es := m12ScopeExternalSecret("spire-system", "m12-scope-x-0", "remote/item", "ClusterSecretStore", "s", map[string]any{"a": "true"})
	spec := es["spec"].(map[string]any)
	target := spec["target"].(map[string]any)
	tpl, _ := target["template"].(map[string]any)
	if tpl["mergePolicy"] != "Replace" {
		t.Errorf("mergePolicy = %v, want Replace", tpl["mergePolicy"])
	}
	data, _ := tpl["data"].(map[string]any)
	if len(data) == 0 {
		t.Fatal("the template has no constant data, so the value of the store would fill the Secret")
	}
	for k, v := range data {
		if text, _ := v.(string); strings.Contains(text, "{{") {
			t.Errorf("template key %s reads a value: %s", k, text)
		}
	}
	if target["creationPolicy"] == "Merge" {
		t.Error("creationPolicy Merge would write into a foreign Secret")
	}
}
