package scripts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// writesKubectl answers the reads of check_harness_objects from files in $STUB_DIR: <namespace>.<Kind>.json for a list (_ for no namespace), and
// namespace.<name>.json for a Namespace. An absent list is empty.
const writesKubectl = `#!/usr/bin/env bash
d="$STUB_DIR"; ns=""; prev=""; kind=""; name=""
for a in "$@"; do
  [[ "$prev" == -n ]] && ns="$a"
  [[ -n "$kind" && -z "$name" && "$prev" == "$kind" ]] && name="$a"
  [[ "$prev" == get && -z "$kind" ]] && kind="$a"
  prev="$a"
done
ns="${ns:-_}"
if [[ "$kind" == namespace ]]; then cat "$d/namespace.$name.json"; exit; fi
if [[ -f "$d/$ns.$kind.json" ]]; then cat "$d/$ns.$kind.json"; else echo '{"items":[]}'; fi
`

const (
	cmFields  = `{"f:data":{"f:bundle.crt":{}}}`
	depFields = `{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{"f:cell.poc.internal/trust-bundle-sha256":{}}}}}}`
)

type writer struct{ manager, operation, subresource, fields string }

var kubectlApply = writer{manager: "kubectl", operation: "Apply"}

func objectJSON(kind, name string, labels map[string]string, ws ...writer) string {
	var mf []string
	for _, w := range ws {
		e := map[string]any{"manager": w.manager, "operation": w.operation}
		if w.subresource != "" {
			e["subresource"] = w.subresource
		}
		if w.fields != "" {
			e["fieldsV1"] = json.RawMessage(w.fields)
		}
		b, _ := json.Marshal(e)
		mf = append(mf, string(b))
	}
	l, _ := json.Marshal(labels)
	return fmt.Sprintf(`{"kind":%q,"metadata":{"name":%q,"labels":%s,"managedFields":[%s]}}`, kind, name, l, strings.Join(mf, ","))
}

func listJSON(items ...string) string { return `{"items":[` + strings.Join(items, ",") + `]}` }

type objectsCase struct {
	comp, ns string
	owned    bool
	bundle   []string // "Kind/name" of the bundle objects in ns
	files    map[string]string
}

// runObjects runs check_harness_objects for the case and returns its output and error.
func runObjects(t *testing.T, c objectsCase) (string, error) {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash")
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	if err := os.MkdirAll(stub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(writesKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	var docs []string
	if c.owned {
		docs = append(docs, "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: "+c.ns+"\n")
		files := c.files
		files["namespace."+c.ns+".json"] = `{"metadata":{"name":"` + c.ns + `","managedFields":[{"manager":"kubectl","operation":"Apply"}]}}`
		files["_.Namespace.json"] = listJSON(objectJSON("Namespace", c.ns, map[string]string{"cell.poc.internal/harness": c.comp}, kubectlApply))
	}
	for _, o := range c.bundle {
		kind, name, _ := strings.Cut(o, "/")
		api := "v1"
		if kind == "Deployment" {
			api = "apps/v1"
		}
		docs = append(docs, fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n  namespace: %s\n", api, kind, name, c.ns))
	}
	bundle := filepath.Join(dir, "build", "dev-cell-1", "bundles", c.comp)
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "manifests.yaml"), []byte(strings.Join(docs, "---\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, content := range c.files {
		if err := os.WriteFile(filepath.Join(stub, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `source "$1"; check_harness_objects "$2" "$3"`, "_", lib, c.comp, c.ns)
	cmd.Env = []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"CELL=dev-cell-1", "POC_BUILD_ROOT=" + filepath.Join(dir, "build"), "STUB_DIR=" + stub}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

var trustPairs = []struct{ comp, ns, configMap, deployment string }{
	{"cell-identity", "cell-identity-system", "spire-trust-bundle", "celld"},
	{"otel-uplink", "observability-system", "spire-trust-bundle-otel-uplink", "otel-uplink"},
	{"mesh-view", "mesh-view-system", "spire-trust-bundle-mesh-view", "mesh-view"},
	{"argocd-agent", "argocd", "spire-trust-bundle-argocd-agent", "argocd-agent"},
}

// trustCase is the bundle of a pair with the ConfigMap, the Deployment and one other object of each kind, as applied. cm and dep are
// the writers of the ConfigMap and the Deployment, and extra adds the writers of the other ConfigMap.
func trustCase(comp, ns, cmName, depName string, owned bool, cm, dep, extra []writer) objectsCase {
	label := map[string]string{"cell.poc.internal/harness": comp}
	return objectsCase{comp: comp, ns: ns, owned: owned,
		bundle: []string{"ConfigMap/" + cmName, "ConfigMap/other-config", "Deployment/" + depName, "Deployment/other"},
		files: map[string]string{
			ns + ".ConfigMap.json": listJSON(objectJSON("ConfigMap", cmName, label, cm...), objectJSON("ConfigMap", "other-config", label, extra...)),
			ns + ".Deployment.json": listJSON(objectJSON("Deployment", depName, label, dep...),
				objectJSON("Deployment", "other", label, kubectlApply)),
		}}
}

func celld(fields string) writer {
	return writer{manager: "celld", operation: "Update", fields: fields}
}

// TestHarnessObjectsAcceptsCelldTrustBundleWrites: celld owns exactly data.bundle.crt of each of the four trust bundle ConfigMaps and
// exactly the template annotation cell.poc.internal/trust-bundle-sha256 of the owner Deployment, next to the apply of the harness.
func TestHarnessObjectsAcceptsCelldTrustBundleWrites(t *testing.T) {
	t.Parallel()
	for _, p := range trustPairs {
		for _, owned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s owned=%v", p.comp, owned), func(t *testing.T) {
				t.Parallel()
				out, err := runObjects(t, trustCase(p.comp, p.ns, p.configMap, p.deployment, owned,
					[]writer{kubectlApply, celld(cmFields)}, []writer{kubectlApply, celld(depFields)}, []writer{kubectlApply}))
				if err != nil || out != "" {
					t.Fatalf("the check fails on the writes of celld: %v\n%s", err, out)
				}
			})
		}
	}
}

// TestHarnessObjectsRefusesOtherCelldWrites: any other manager on the trust bundles, any other field of celld, and any other object
// that celld writes, fail the check.
func TestHarnessObjectsRefusesOtherCelldWrites(t *testing.T) {
	t.Parallel()
	for _, p := range trustPairs {
		for _, tc := range []struct {
			name         string
			cm, dep, oth []writer
			want         string
		}{
			{name: "another manager on the ConfigMap", cm: []writer{kubectlApply, {manager: "kubectl-edit", operation: "Update", fields: cmFields}},
				want: "ConfigMap/" + p.configMap + " has the field manager kubectl-edit"},
			{name: "another manager on the Deployment", dep: []writer{kubectlApply, {manager: "kubectl-edit", operation: "Update", fields: depFields}},
				want: "Deployment/" + p.deployment + " has the field manager kubectl-edit"},
			{name: "celld on another ConfigMap field", cm: []writer{kubectlApply, celld(`{"f:data":{"f:other":{}}}`)},
				want: "ConfigMap/" + p.configMap + " has the field manager celld"},
			{name: "celld on the labels of the ConfigMap", cm: []writer{kubectlApply, celld(`{"f:metadata":{"f:labels":{"f:x":{}}}}`)},
				want: "ConfigMap/" + p.configMap + " has the field manager celld"},
			{name: "celld on the bundle and one more ConfigMap field", cm: []writer{kubectlApply, celld(`{"f:data":{"f:bundle.crt":{},"f:other":{}}}`)},
				want: "ConfigMap/" + p.configMap + " has the field manager celld"},
			{name: "celld on the replicas of the Deployment", dep: []writer{kubectlApply, celld(`{"f:spec":{"f:replicas":{}}}`)},
				want: "Deployment/" + p.deployment + " has the field manager celld"},
			{name: "celld on another annotation of the Deployment", dep: []writer{kubectlApply, celld(`{"f:metadata":{"f:annotations":{"f:x":{}}}}`)},
				want: "Deployment/" + p.deployment + " has the field manager celld"},
			{name: "celld on another template annotation", dep: []writer{kubectlApply, celld(`{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{"f:poc.internal/trust-bundle-sha256":{}}}}}}`)},
				want: "Deployment/" + p.deployment + " has the field manager celld"},
			{name: "celld on the annotation and one more field", dep: []writer{kubectlApply, celld(`{"f:spec":{"f:replicas":{},"f:template":{"f:metadata":{"f:annotations":{"f:cell.poc.internal/trust-bundle-sha256":{}}}}}}`)},
				want: "Deployment/" + p.deployment + " has the field manager celld"},
			{name: "celld as an Apply", cm: []writer{kubectlApply, {manager: "celld", operation: "Apply", fields: cmFields}},
				want: "ConfigMap/" + p.configMap + " has the field manager celld (Apply"},
			{name: "celld on a subresource", dep: []writer{kubectlApply, {manager: "celld", operation: "Update", subresource: "status", fields: depFields}},
				want: "Deployment/" + p.deployment + " has the field manager celld (Update status)"},
			{name: "celld on another ConfigMap of the bundle", oth: []writer{kubectlApply, celld(cmFields)},
				want: "ConfigMap/other-config has the field manager celld"},
		} {
			t.Run(p.comp+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				cm, dep, oth := tc.cm, tc.dep, tc.oth
				if cm == nil {
					cm = []writer{kubectlApply}
				}
				if dep == nil {
					dep = []writer{kubectlApply}
				}
				if oth == nil {
					oth = []writer{kubectlApply}
				}
				out, err := runObjects(t, trustCase(p.comp, p.ns, p.configMap, p.deployment, false, cm, dep, oth))
				if err == nil || !strings.Contains(out, tc.want) {
					t.Fatalf("err %v, output %q; want a failure that holds %q", err, out, tc.want)
				}
			})
		}
	}
	t.Run("the trust bundle of another component", func(t *testing.T) {
		t.Parallel()
		c := trustCase("mesh-view", "mesh-view-system", "spire-trust-bundle", "mesh-view", false,
			[]writer{kubectlApply, celld(cmFields)}, []writer{kubectlApply, celld(depFields)}, []writer{kubectlApply})
		out, err := runObjects(t, c)
		if err == nil || !strings.Contains(out, "ConfigMap/spire-trust-bundle has the field manager celld") {
			t.Fatalf("err %v, output %q; want a failure for the bundle of another namespace", err, out)
		}
	})
}

func opsCase(manager string, labels map[string]string) objectsCase {
	own := map[string]string{"cell.poc.internal/harness": "cell-identity"}
	return objectsCase{comp: "cell-identity", ns: "cell-ops-system", owned: true, bundle: []string{"ConfigMap/ops-config"},
		files: map[string]string{"cell-ops-system.ConfigMap.json": listJSON(objectJSON("ConfigMap", "ops-config", own, kubectlApply),
			objectJSON("ConfigMap", "keyset-state", labels, writer{manager: manager, operation: "Update"}))}}
}

// TestHarnessObjectsAcceptsKeysetState: celld writes ConfigMap cell-ops-system/keyset-state, with the marker label of celld. Another
// writer, or a missing marker, fails.
func TestHarnessObjectsAcceptsKeysetState(t *testing.T) {
	t.Parallel()
	celldMark := map[string]string{"poc.internal/made-by": "celld"}
	for _, tc := range []struct {
		name, manager string
		labels        map[string]string
		want          string
	}{
		{name: "written by celld", manager: "celld", labels: celldMark},
		{name: "written by a person", manager: "kubectl-edit", labels: celldMark, want: "ConfigMap objects 'keyset-state ops-config'"},
		{name: "written by mgmtd", manager: "mgmtd", labels: celldMark, want: "ConfigMap objects 'keyset-state ops-config'"},
		{name: "without the marker", manager: "celld", labels: map[string]string{}, want: "ConfigMap objects 'keyset-state ops-config'"},
		{name: "with the marker of another writer", manager: "celld", labels: map[string]string{"poc.internal/made-by": "mgmtd"}, want: "ConfigMap objects 'keyset-state ops-config'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := runObjects(t, opsCase(tc.manager, tc.labels))
			if tc.want == "" {
				if err != nil || out != "" {
					t.Fatalf("the check fails on keyset-state of celld: %v\n%s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("err %v, output %q; want a failure that holds %q", err, out, tc.want)
			}
		})
	}
}

// TestHarnessObjectsAcceptsMgmtKeysets: mgmtd publishes ConfigMap mgmt-system/keysets with the field manager mgmtd, the harness label
// mgmt-api and the marker label of mgmtd. Another writer, or a missing marker, fails.
func TestHarnessObjectsAcceptsMgmtKeysets(t *testing.T) {
	t.Parallel()
	good := map[string]string{"cell.poc.internal/harness": "mgmt-api", "poc.internal/made-by": "mgmtd"}
	for _, tc := range []struct {
		name, manager string
		labels        map[string]string
		want          string
	}{
		{name: "published by mgmtd", manager: "mgmtd", labels: good},
		{name: "written by a person", manager: "kubectl-edit", labels: good, want: "ConfigMap objects 'keysets mgmtd-config'"},
		{name: "written by celld", manager: "celld", labels: good, want: "ConfigMap objects 'keysets mgmtd-config'"},
		{name: "without the marker", manager: "mgmtd", labels: map[string]string{"cell.poc.internal/harness": "mgmt-api"}, want: "ConfigMap objects 'keysets mgmtd-config'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			own := map[string]string{"cell.poc.internal/harness": "mgmt-api"}
			out, err := runObjects(t, objectsCase{comp: "mgmt-api", ns: "mgmt-system", owned: true, bundle: []string{"ConfigMap/mgmtd-config"},
				files: map[string]string{"mgmt-system.ConfigMap.json": listJSON(objectJSON("ConfigMap", "mgmtd-config", own, kubectlApply),
					objectJSON("ConfigMap", "keysets", tc.labels, writer{manager: tc.manager, operation: "Update"}))}})
			if tc.want == "" {
				if err != nil || out != "" {
					t.Fatalf("the check fails on keysets of mgmtd: %v\n%s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("err %v, output %q; want a failure that holds %q", err, out, tc.want)
			}
		})
	}
}
