package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

// Live fetches facts from the clusters and the Mac. Each fact runs the bash helper that the render
// scripts used, so the checks of those helpers (pin guards, digest matches, the approver directory check)
// still apply.
type Live struct {
	// Root is the repository root.
	Root string
	// BuildRoot is the build directory, build/ by default.
	BuildRoot string
	// Env is added to the environment of each helper, after the environment of this process.
	Env []string
}

// Fetch runs the reader of name. Lookup has checked the name and its argument.
func (l Live) Fetch(ctx context.Context, name string) (json.RawMessage, error) {
	prefix, arg, _ := strings.Cut(name, "/")
	switch prefix {
	case "cluster":
		return l.clusterFacts(arg)
	case "live-cells":
		return l.lines(ctx, "components/lib/live-cells.sh", "live_cells")
	case "kind-clusters":
		return l.lines(ctx, "components/lib/live-cells.sh", "kind_clusters")
	case "hostsvc-cluster":
		return l.json(ctx, "components/lib/live-cells.sh", "mise run hostsvc -- facts --cluster "+arg+" 2>/dev/null")
	case "registry":
		return l.json(ctx, "components/lib/live-cells.sh", "mise run hostsvc -- facts --registry 2>/dev/null")
	case "hostsvc-address":
		return l.text(ctx, "components/lib/hostsvc-pin.sh", "hostsvc_address "+arg)
	case "hostsvc-pin":
		return l.hostsvcPin(ctx)
	case "api-resources":
		return l.apiResources(ctx, arg)
	case "spire-server-exists":
		return l.lines(ctx, "components/lib/live-cells.sh",
			`kubectl --context "kind-`+arg+`" -n spire-system get statefulset spire-server -o name --ignore-not-found`)
	case "mgmt-signing-pub":
		return l.text(ctx, "components/lib/mgmt-key.sh", "mgmt_signing_pub")
	case "mgmt-signing-next-pub":
		return l.text(ctx, "components/lib/mgmt-key.sh", "mgmt_signing_next_pub")
	case "approvers-pin":
		// The pin is checked with the live key of mgmtd and the staged one, as the cell-identity render did. The value
		// is the exact bytes of directory.json: celld pins them and the pod carries their SHA-256, so trailing
		// newlines stay.
		out, err := l.helper(ctx, "components/lib/mgmt-key.sh", `pub="$(mgmt_signing_pub)"; next="$(mgmt_signing_next_pub)"
mgmt_approvers_pin `+arg+` "$pub" ${next:+"$next"} >&2; printf '%s' "$MGMT_APPROVERS_PIN"`)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	case "operator-keys":
		return l.lines(ctx, "components/lib/operator-key.sh", "operator_pub_keys "+arg)
	case "operator-keys-mgmtd":
		return l.lines(ctx, "components/lib/operator-key.sh", "operator_pub_keys "+arg+" mgmtd")
	case "operator-pub":
		out, err := l.helper(ctx, "components/lib/operator-key.sh", "operator_pub_cm")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(out) == "" {
			return json.RawMessage("null"), nil
		}
		return json.RawMessage(out), nil
	case "peer-root":
		cluster, td, _ := strings.Cut(arg, "/")
		return l.text(ctx, "components/lib/peer-root.sh", "peer_root_pem "+cluster+" "+td)
	case "image":
		return l.text(ctx, "scripts/ko-image.sh", "ko_image "+arg)
	case "binary-sha256":
		return l.text(ctx, "scripts/ko-image.sh", `ko_binary_sha256 "$(ko_image `+arg+`)" /ko-app/`+arg)
	case "bundle-objects":
		return l.bundleObjects(arg)
	case "keytest":
		return l.lines(ctx, "scripts/gate-traces.sh", "keytest_leftover "+arg)
	}
	return nil, fmt.Errorf("no live reader for %s", name)
}

// hostsvcPin runs hostsvc_pin_configmap, which starts the host service when it does not serve, and reads
// the certificate and its SHA-256 from the ConfigMap that it prints.
func (l Live) hostsvcPin(ctx context.Context) (json.RawMessage, error) {
	out, err := l.helper(ctx, "components/lib/hostsvc-pin.sh", "hostsvc_pin_configmap x")
	if err != nil {
		return nil, err
	}
	var cm struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := yaml.Unmarshal([]byte(out), &cm); err != nil {
		return nil, fmt.Errorf("hostsvc_pin_configmap: %w", err)
	}
	pem, sum := cm.Data["hostsvc.crt"], cm.Metadata.Annotations["poc.internal/hostsvc-pin-sha256"]
	if pem == "" || sum == "" {
		return nil, fmt.Errorf("hostsvc_pin_configmap printed no certificate or no SHA-256")
	}
	return json.Marshal(map[string]string{"pem": pem, "sha256": sum})
}

// apiResources reads kubectl api-resources as the argocd-agent render did: NAME, SHORTNAMES (may be empty),
// APIVERSION, NAMESPACED and KIND, into plural, group, namespaced and kind.
func (l Live) apiResources(ctx context.Context, cluster string) (json.RawMessage, error) {
	out, err := l.helper(ctx, "components/lib/live-cells.sh", `kubectl --context "kind-`+cluster+`" api-resources --no-headers`)
	if err != nil {
		return nil, err
	}
	type resource struct {
		Plural     string `json:"plural"`
		Group      string `json:"group"`
		Namespaced bool   `json:"namespaced"`
		Kind       string `json:"kind"`
	}
	list := []resource{}
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		group, _, ok := strings.Cut(f[len(f)-3], "/")
		if !ok {
			group = ""
		}
		list = append(list, resource{Plural: f[0], Group: group, Namespaced: f[len(f)-2] == "true", Kind: f[len(f)-1]})
	}
	return json.Marshal(list)
}

// bundleObjects summarises each object of build/<cluster>/bundles/*/manifests.yaml, as the argocd-agent render read
// them: the bundle, apiVersion, kind, namespace and harness label of each object, and the names of a CRD. AGENT_BUNDLES
// names another directory. A missing directory, or one with no bundle, is an error, so a render never reads it as no
// object.
func (l Live) bundleObjects(cluster string) (json.RawMessage, error) {
	dir := l.env("AGENT_BUNDLES")
	if dir == "" {
		build := l.BuildRoot
		if build == "" {
			build = filepath.Join(l.Root, "build")
		}
		dir = filepath.Join(build, cluster, "bundles")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*", "manifests.yaml"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no bundles in %s. Run: CELL=%s mise run cell:hydrate", dir, cluster)
	}
	type crd struct {
		Group  string `json:"group"`
		Kind   string `json:"kind"`
		Plural string `json:"plural"`
		Scope  string `json:"scope"`
	}
	type summary struct {
		Bundle     string `json:"bundle"`
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		NS         string `json:"ns"`
		Harness    string `json:"harness"`
		// A JSON null would reach the config as top, so only a CRD has the field.
		CRD *crd `json:"crd,omitempty"`
	}
	list := []summary{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for doc := range strings.SplitSeq("\n"+string(data), "\n---\n") {
			var o struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Metadata   struct {
					Namespace string            `json:"namespace"`
					Labels    map[string]string `json:"labels"`
				} `json:"metadata"`
				Spec struct {
					Group string `json:"group"`
					Scope string `json:"scope"`
					Names struct {
						Kind   string `json:"kind"`
						Plural string `json:"plural"`
					} `json:"names"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			if o.Kind == "" {
				continue
			}
			s := summary{Bundle: filepath.Base(filepath.Dir(f)), APIVersion: o.APIVersion, Kind: o.Kind, NS: o.Metadata.Namespace,
				Harness: o.Metadata.Labels["cell.poc.internal/harness"]}
			if o.Kind == "CustomResourceDefinition" {
				s.CRD = &crd{Group: o.Spec.Group, Kind: o.Spec.Names.Kind, Plural: o.Spec.Names.Plural, Scope: o.Spec.Scope}
			}
			list = append(list, s)
		}
	}
	return json.Marshal(list)
}

// env returns the value of name in Env, which overrides the environment of this process, as for a helper.
func (l Live) env(name string) string {
	v := os.Getenv(name)
	for _, e := range l.Env {
		if k, val, ok := strings.Cut(e, "="); ok && k == name {
			v = val
		}
	}
	return v
}

// clusterFacts reads build/<cluster>/facts.env, which scripts/facts.sh writes.
func (l Live) clusterFacts(cluster string) (json.RawMessage, error) {
	build := l.BuildRoot
	if build == "" {
		build = filepath.Join(l.Root, "build")
	}
	data, err := os.ReadFile(filepath.Join(build, cluster, "facts.env"))
	if err != nil {
		return nil, fmt.Errorf("%w. Run: CELL=%s mise run cell:hydrate", err, cluster)
	}
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && k != "" && !strings.HasPrefix(k, "#") {
			m[k] = strings.Trim(v, `'"`)
		}
	}
	return json.Marshal(m)
}

func (l Live) text(ctx context.Context, lib, call string) (json.RawMessage, error) {
	out, err := l.helper(ctx, lib, call)
	if err != nil {
		return nil, err
	}
	return json.Marshal(strings.TrimRight(out, "\n"))
}

func (l Live) json(ctx context.Context, lib, call string) (json.RawMessage, error) {
	out, err := l.helper(ctx, lib, call)
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(out)) {
		return nil, fmt.Errorf("%s printed no JSON: %s", call, strings.TrimSpace(out))
	}
	return json.RawMessage(out), nil
}

func (l Live) lines(ctx context.Context, lib, call string) (json.RawMessage, error) {
	out, err := l.helper(ctx, lib, call)
	if err != nil {
		return nil, err
	}
	list := []string{}
	for f := range strings.FieldsSeq(out) {
		list = append(list, f)
	}
	return json.Marshal(list)
}

// helper sources lib and runs call in bash, with the repository root as the working directory.
func (l Live) helper(ctx context.Context, lib, call string) (string, error) {
	cmd := exec.CommandContext(ctx, "bash", "-c", `set -euo pipefail; source "$1"; `+call, "_", filepath.Join(l.Root, lib))
	cmd.Dir = l.Root
	if l.Env != nil {
		cmd.Env = append(os.Environ(), l.Env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", call, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}
