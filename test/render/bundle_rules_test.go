package render

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
	"github.com/joshwrightcodes/cell-identity-poc/internal/topology"
)

// These tests render every component of every cluster, as scripts/hydrate.sh does, and check the
// rules that keep a clean harness:up working. The component sets and waves come from scripts/lib.sh.

// component is one entry of a component set: a bundle with its sync wave, a harness component or a
// link component.
type component struct {
	name, ns string
	wave     int
	// kind is "bundle", "harness" or "link".
	kind string
	objs []object
	// raw is the text of the render after hydrate replaced its tokens.
	raw string
}

type clusterRender struct {
	name       string
	components []*component
	bootstrap  []string
}

// bundleFacts are stub cluster facts for every render.
var bundleFacts = []string{"POD_CIDR=10.11.0.0/16", "SERVICE_CIDR=10.111.0.0/16", "NODE_IPS=172.18.0.4",
	"API_SERVER_IPS=172.18.0.4", "API_SERVER_PORT=6443", "API_SERVICE_IP=10.111.0.1", "DNS_SERVICE_IP=10.111.0.10",
	"NODE_DNS_UDP_PORT=49560", "NODE_DNS_TCP_PORT=38155"}

// stubBinaries names the binary that the stub image must hold for each render that checks one.
var stubBinaries = map[string]string{"spire-server": "/ko-app/cluster-jwt-server", "cell-identity": "/ko-app/cluster-jwt-agent", "argocd-agent": "/ko-app/cluster-jwt-agent", "otel-uplink": "/ko-app/cluster-jwt-agent", "mesh-view": "/ko-app/cluster-jwt-agent"}

var (
	renderAllMu  sync.Mutex
	renderAllOut []*clusterRender
	kustomized   = map[string]string{}
)

// componentSets reads the component sets of a cluster from scripts/lib.sh.
func componentSets(t *testing.T, cluster string) (*clusterRender, error) {
	t.Helper()
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("bash", "-c", `source "$1"
for e in "${COMPONENTS[@]}"; do echo "bundle $e"; done
for e in ${HARNESS_COMPONENTS[@]+"${HARNESS_COMPONENTS[@]}"}; do echo "harness $e"; done
for e in ${LINK_COMPONENTS[@]+"${LINK_COMPONENTS[@]}"}; do echo "link $e"; done
for e in "${BOOTSTRAP[@]}"; do echo "bootstrap $e"; done`, "_", lib)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "CELL=" + cluster, "POC_BUILD_ROOT=" + t.TempDir()}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("read the component sets of %s: %v: %s", cluster, err, stderr.String())
	}
	cr := &clusterRender{name: cluster}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		kind, entry, _ := strings.Cut(line, " ")
		parts := strings.Split(entry, ":")
		switch {
		case kind == "bootstrap":
			cr.bootstrap = append(cr.bootstrap, entry)
		case kind == "bundle" && len(parts) == 3:
			wave, err := strconv.Atoi(parts[1])
			if err != nil {
				return nil, fmt.Errorf("%s: bundle entry %q has no numeric wave", cluster, entry)
			}
			cr.components = append(cr.components, &component{name: parts[0], wave: wave, ns: parts[2], kind: kind})
		case (kind == "harness" || kind == "link") && len(parts) == 2:
			cr.components = append(cr.components, &component{name: parts[0], ns: parts[1], kind: kind})
		default:
			return nil, fmt.Errorf("%s: cannot read the component line %q", cluster, line)
		}
	}
	return cr, nil
}

// parseDocs parses a multi-document render into objects.
func parseDocs(out string) ([]object, error) {
	var objs []object
	for _, d := range regexp.MustCompile(`(?m)^---\s*$`).Split(out, -1) {
		var o object
		if err := yaml.Unmarshal([]byte(d), &o); err != nil {
			return nil, fmt.Errorf("document does not parse: %v", err)
		}
		if o != nil && o["kind"] != nil {
			objs = append(objs, o)
		}
	}
	return objs, nil
}

// renderComponent renders one component of a cluster as hydrate does.
func renderComponent(t *testing.T, cluster string, c *component) (string, error) {
	t.Helper()
	dir, err := filepath.Abs("../../components/" + c.name)
	if err != nil {
		return "", err
	}
	var out string
	if info, err := os.Stat(filepath.Join(dir, "render.sh")); err == nil && info.Mode()&0o111 != 0 {
		binary := stubBinaries[c.name]
		if binary == "" {
			binary = "/ko-app/stub"
		}
		r := runStubbed(t, binary, "", []string{filepath.Join(dir, "render.sh")}, append([]string{"STUB_CELL=" + cluster}, bundleFacts...)...)
		if r.err != nil {
			return "", fmt.Errorf("render %s for %s: %v\n%s", c.name, cluster, r.err, r.stderr)
		}
		out = r.stdout
	} else {
		cached, ok := kustomized[c.name]
		if !ok {
			cmd := exec.Command("kustomize", "build", "--enable-helm", "--load-restrictor", "LoadRestrictionsNone", dir)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			b, err := cmd.Output()
			if err != nil {
				return "", fmt.Errorf("kustomize build %s: %v\n%s", c.name, err, stderr.String())
			}
			cached = string(b)
			kustomized[c.name] = cached
		}
		out = cached
	}
	out = strings.NewReplacer("@CELL_NAME@", cluster, "@CELL_MESH_TRUST_DOMAIN@", cluster+".mesh.poc.internal").Replace(out)
	return hydrateTokens(t, cluster, out), nil
}

// hydrateTokens replaces @CELL_PROXY_IMAGE@ and @BUNDLE_STORE_WRITER@ as scripts/hydrate.sh does, through
// hydrate_store_tokens of scripts/lib.sh with the stub image list. A render with no token passes unchanged.
func hydrateTokens(t *testing.T, cluster, text string) string {
	t.Helper()
	if !strings.Contains(text, "@CELL_PROXY_IMAGE@") && !strings.Contains(text, "@BUNDLE_STORE_WRITER@") {
		return text
	}
	lib := filepath.Join(repoRoot(t), "scripts", "lib.sh")
	r := runStubbed(t, "/ko-app/stub", text, []string{"bash", "-c", `source "$1"; hydrate_store_tokens`, "_", lib},
		"CELL="+cluster, "POC_BUILD_ROOT="+t.TempDir())
	if r.err != nil {
		t.Fatalf("hydrate_store_tokens for %s: %v\n%s", cluster, r.err, r.stderr)
	}
	return r.stdout
}

// renderAll renders every component of every cluster with components in harness/topology.yaml.
// The tests of this file share one render.
func renderAll(t *testing.T) []*clusterRender {
	t.Helper()
	testtool.Need(t, "yq", "jq", "helm", "kustomize", "bash", "tar", "go")
	renderAllMu.Lock()
	defer renderAllMu.Unlock()
	if renderAllOut != nil {
		return renderAllOut
	}
	topo, err := topology.Load("../../harness/topology.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var all []*clusterRender
	for _, cluster := range topo.WithComponents() {
		cr, err := componentSets(t, cluster)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cr.components {
			out, err := renderComponent(t, cluster, c)
			if err != nil {
				t.Fatal(err)
			}
			c.raw = out
			if c.objs, err = parseDocs(out); err != nil {
				t.Fatalf("%s/%s: %v", cluster, c.name, err)
			}
		}
		all = append(all, cr)
	}
	renderAllOut = all
	return all
}

// builtinGroups are the API groups that the API server serves without a CRD.
var builtinGroups = []string{"", "apps", "batch", "policy", "autoscaling", "networking.k8s.io", "rbac.authorization.k8s.io",
	"admissionregistration.k8s.io", "apiextensions.k8s.io", "storage.k8s.io", "coordination.k8s.io", "discovery.k8s.io",
	"scheduling.k8s.io", "certificates.k8s.io", "node.k8s.io", "apiregistration.k8s.io", "flowcontrol.apiserver.k8s.io"}

func groupOf(o object) string {
	apiVersion, _ := o["apiVersion"].(string)
	if group, _, ok := strings.Cut(apiVersion, "/"); ok {
		return group
	}
	return ""
}

func objName(o object) string {
	ns, _ := lookup(o, "metadata", "namespace")
	name, _ := lookup(o, "metadata", "name")
	if ns != nil {
		return fmt.Sprintf("%v %v/%v", o["kind"], ns, name)
	}
	return fmt.Sprintf("%v %v", o["kind"], name)
}

// podSpecs returns the pod specs of a workload object with the namespace of the workload.
func podSpecs(o object) []map[string]any {
	var path []any
	switch o["kind"] {
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		path = []any{"spec", "template", "spec"}
	case "CronJob":
		path = []any{"spec", "jobTemplate", "spec", "template", "spec"}
	case "Pod":
		path = []any{"spec"}
	default:
		return nil
	}
	if spec, ok := lookup(o, path...); ok {
		if m, ok := spec.(map[string]any); ok {
			return []map[string]any{m}
		}
	}
	return nil
}

func containersOf(spec map[string]any) []map[string]any {
	var out []map[string]any
	for _, key := range []string{"initContainers", "containers"} {
		list, _ := spec[key].([]any)
		for _, c := range list {
			if m, ok := c.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func (cr *clusterRender) waveOf(name string) (int, bool) {
	for _, c := range cr.components {
		if c.kind == "bundle" && c.name == name {
			return c.wave, true
		}
	}
	return 0, false
}

// TestRootBundleWaveOrder checks that no bundle depends on a later wave, a harness component or a
// link component, so a clean harness:up never waits for something that comes later.
func TestRootBundleWaveOrder(t *testing.T) {
	t.Parallel()
	// The relay comes at wave 8 in dev-cp, after spire-server, and each cell runs the agent as a
	// harness component, so the loop below checks both.
	// The collector comes at wave 3 in every cluster. The uplink is a harness component in dev-cp (the
	// SPIRE server does not exist at the first hydrate) and in each cell.
	want := map[string][]string{
		"management": {"bundle observability-store 8 observability-system", "bundle observability-system 3 observability-system", "link mesh-view-hub 0 mesh-view-system", "link mgmt-api 0 mgmt-system"},
		"dev-cp":     {"bundle relay-system 8 relay-system", "bundle observability-system 3 observability-system", "harness otel-uplink 0 observability-system", "harness cell-controller 0 cell-controller-system", "harness envd 0 envd-system", "harness cell-gateway 0 gateway-system"},
		"dev-cell-1": {"harness argocd-agent 0 argocd", "bundle observability-system 3 observability-system", "harness otel-uplink 0 observability-system", "harness mesh-view 0 mesh-view-system"},
		"dev-cell-2": {"harness argocd-agent 0 argocd", "bundle observability-system 3 observability-system", "harness otel-uplink 0 observability-system", "harness mesh-view 0 mesh-view-system"},
	}
	for _, cr := range renderAll(t) {
		if ws, ok := want[cr.name]; ok {
			for _, w := range ws {
				found := false
				for _, c := range cr.components {
					found = found || fmt.Sprintf("%s %s %d %s", c.kind, c.name, c.wave, c.ns) == w
				}
				if !found {
					t.Errorf("%s has no component %q", cr.name, w)
				}
			}
			delete(want, cr.name)
		}
	}
	if len(want) > 0 {
		t.Errorf("the topology has no cluster %v", want)
	}
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			// Each CRD by group and kind, with the component that holds it.
			crds := map[string]*component{}
			for _, c := range cr.components {
				for _, o := range c.objs {
					if o["kind"] == "CustomResourceDefinition" {
						crds[get[string](t, o, "spec", "group")+"/"+get[string](t, o, "spec", "names", "kind")] = c
					}
				}
			}
			esoWave, hasESO := cr.waveOf("external-secrets")
			spireWave, hasSpire := cr.waveOf("spire-server")
			// ConfigMaps and Secrets that bundles make, and those that only harness and link components make.
			bundleMade, otherMade := map[string]bool{}, map[string]string{}
			for _, c := range cr.components {
				for _, o := range c.objs {
					if o["kind"] != "ConfigMap" && o["kind"] != "Secret" {
						continue
					}
					key := objName(o)
					if c.kind == "bundle" {
						bundleMade[key] = true
					} else {
						otherMade[key] = c.name
					}
				}
			}
			for _, c := range cr.components {
				if c.kind != "bundle" {
					continue
				}
				bootstrap := slices.Contains(cr.bootstrap, c.name)
				for _, o := range c.objs {
					group, kind := groupOf(o), o["kind"].(string)
					if !slices.Contains(builtinGroups, group) {
						def, ok := crds[group+"/"+kind]
						switch {
						case !ok:
							t.Errorf("%s in bundle %s has no CRD in any component of %s", objName(o), c.name, cr.name)
						case slices.Contains(cr.bootstrap, def.name):
						case def.kind != "bundle":
							t.Errorf("%s in bundle %s uses a CRD of the %s component %s", objName(o), c.name, def.kind, def.name)
						case !bootstrap && def.wave >= c.wave:
							t.Errorf("%s in bundle %s (wave %d) uses a CRD of bundle %s (wave %d), not of a lower wave or the bootstrap set",
								objName(o), c.name, c.wave, def.name, def.wave)
						}
					}
					if group == "external-secrets.io" && kind == "ExternalSecret" || group == "generators.external-secrets.io" {
						if !hasESO || c.wave <= esoWave {
							t.Errorf("%s in bundle %s (wave %d) is not above the external-secrets wave of %s", objName(o), c.name, c.wave, cr.name)
						}
					}
					ns, _ := lookup(o, "metadata", "namespace")
					for _, spec := range podSpecs(o) {
						if runsSpireAgent(spec) && (!hasSpire || c.wave <= spireWave) {
							t.Errorf("%s in bundle %s (wave %d) runs a SPIRE agent, and is not above the spire-server wave of %s", objName(o), c.name, c.wave, cr.name)
						}
						for _, bad := range requiredRecordsMounts(spec) {
							t.Errorf("%s in bundle %s mounts ConfigMap cell-records without optional: true (%s)", objName(o), c.name, bad)
						}
						for _, ref := range podRefs(spec) {
							key := fmt.Sprintf("%s %v/%s", ref[0], ns, ref[1])
							if owner, ok := otherMade[key]; ok && !bundleMade[key] {
								t.Errorf("%s in bundle %s uses %s, which only the component %s makes", objName(o), c.name, key, owner)
							}
						}
					}
				}
			}
		})
	}
}

// TestHarnessWritesOnlyIntoExistingNamespaces checks the order of the harness and link components of each cluster: no
// component renders an object into a namespace that a later component creates. The apply of the earlier component
// would stop with "namespace not found". The Role envd-steps lives in the namespace of the cell controller, so it belongs to
// the component that creates that namespace, and that component comes first.
func TestHarnessWritesOnlyIntoExistingNamespaces(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			creator := map[string]int{}
			for i, c := range cr.components {
				for _, o := range c.objs {
					if o["kind"] == "Namespace" {
						creator[fmt.Sprint(lookupOr(o, "metadata", "name"))] = i
					}
				}
			}
			for i, c := range cr.components {
				if c.kind == "bundle" {
					continue
				}
				for _, o := range c.objs {
					ns, ok := lookup(o, "metadata", "namespace")
					if !ok {
						continue
					}
					if at, made := creator[fmt.Sprint(ns)]; made && at > i {
						t.Errorf("%s: the %s component %s renders %s, and the later component %s creates namespace %v", cr.name, c.kind, c.name, objName(o), cr.components[at].name, ns)
					}
				}
			}
		})
	}
}

// TestCellControllerComesBeforeEnvd: the new envd needs the namespace cell-controller-system and the Role envd-steps at its first
// round, and both come with the cell controller component. Without them each round ends with store_failed.
func TestCellControllerComesBeforeEnvd(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		if cr.name != "dev-cp" {
			continue
		}
		index := map[string]int{}
		for i, c := range cr.components {
			index[c.name] = i
		}
		cc, okCC := index["cell-controller"]
		envd, okEnvd := index["envd"]
		if !okCC || !okEnvd || cc >= envd {
			t.Errorf("the components of dev-cp are %v, want cell-controller before envd", index)
		}
	}
}

// runsSpireAgent reports whether a container of the pod runs the SPIRE agent image. A bundle pod that does
// needs a SPIRE server of its own cluster, which only a later wave or a harness component can provide.
func runsSpireAgent(spec map[string]any) bool {
	for _, ctr := range containersOf(spec) {
		if image, _ := ctr["image"].(string); strings.HasPrefix(image, "ghcr.io/spiffe/spire-agent:") {
			return true
		}
	}
	return false
}

// requiredRecordsMounts returns one description for each mount of ConfigMap cell-records that lacks
// optional: true. envd makes that ConfigMap at run time, so no bundle may wait for it, and it is the one
// ConfigMap that a bundle pod may mount without a render that prints it.
func requiredRecordsMounts(spec map[string]any) []string {
	var bad []string
	volumes, _ := spec["volumes"].([]any)
	for _, v := range volumes {
		if name, ok := lookup(v, "configMap", "name"); ok && name == "cell-records" {
			if opt, _ := lookup(v, "configMap", "optional"); opt != true {
				bad = append(bad, fmt.Sprintf("volume %v", lookupOr(v, "name")))
			}
		}
		sources, _ := lookup(v, "projected", "sources")
		list, _ := sources.([]any)
		for _, src := range list {
			if name, ok := lookup(src, "configMap", "name"); ok && name == "cell-records" {
				if opt, _ := lookup(src, "configMap", "optional"); opt != true {
					bad = append(bad, fmt.Sprintf("projected volume %v", lookupOr(v, "name")))
				}
			}
		}
	}
	return bad
}

// TestCellRecordsMountMustBeOptional pins the two rules that the wave test applies to a bundle pod: the mount
// of cell-records must be optional, and a SPIRE agent sidecar of its own cluster stays refused.
func TestCellRecordsMountMustBeOptional(t *testing.T) {
	t.Parallel()
	pod := func(volume string) map[string]any {
		var spec map[string]any
		if err := yaml.Unmarshal([]byte(volume), &spec); err != nil {
			t.Fatal(err)
		}
		return spec
	}
	for _, tc := range []struct {
		name, spec string
		bad        int
	}{
		{"optional ConfigMap volume", "volumes: [{name: records, configMap: {name: cell-records, optional: true}}]", 0},
		{"required ConfigMap volume", "volumes: [{name: records, configMap: {name: cell-records}}]", 1},
		{"explicitly required volume", "volumes: [{name: records, configMap: {name: cell-records, optional: false}}]", 1},
		{"required projected source", "volumes: [{name: records, projected: {sources: [{configMap: {name: cell-records}}]}}]", 1},
		{"optional projected source", "volumes: [{name: records, projected: {sources: [{configMap: {name: cell-records, optional: true}}]}}]", 0},
		{"another ConfigMap", "volumes: [{name: other, configMap: {name: spire-server}}]", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := requiredRecordsMounts(pod(tc.spec)); len(got) != tc.bad {
				t.Errorf("requiredRecordsMounts found %v, want %d", got, tc.bad)
			}
		})
	}
	if !runsSpireAgent(pod("containers: [{name: spire-agent, image: 'ghcr.io/spiffe/spire-agent:1.15.5@sha256:abc'}]")) {
		t.Error("a pod with the SPIRE agent image is not recognised")
	}
	if runsSpireAgent(pod("containers: [{name: app, image: 'localhost:5001/celld@sha256:abc'}]")) {
		t.Error("a pod with another image counts as a SPIRE agent")
	}
}

// podRefs returns the ConfigMaps and Secrets that a pod spec mounts or reads, as [kind, name] pairs.
func podRefs(spec map[string]any) [][2]string {
	var refs [][2]string
	add := func(kind string, v any, path ...any) {
		if x, ok := lookup(v, path...); ok {
			if name, ok := x.(string); ok {
				refs = append(refs, [2]string{kind, name})
			}
		}
	}
	volumes, _ := spec["volumes"].([]any)
	for _, v := range volumes {
		add("ConfigMap", v, "configMap", "name")
		add("Secret", v, "secret", "secretName")
		sources, _ := lookup(v, "projected", "sources")
		list, _ := sources.([]any)
		for _, s := range list {
			add("ConfigMap", s, "configMap", "name")
			add("Secret", s, "secret", "name")
		}
	}
	for _, c := range containersOf(spec) {
		env, _ := c["env"].([]any)
		for _, e := range env {
			add("ConfigMap", e, "valueFrom", "configMapKeyRef", "name")
			add("Secret", e, "valueFrom", "secretKeyRef", "name")
		}
		envFrom, _ := c["envFrom"].([]any)
		for _, e := range envFrom {
			add("ConfigMap", e, "configMapRef", "name")
			add("Secret", e, "secretRef", "name")
		}
	}
	return refs
}

// The containers below came with M2 or earlier, from the vendored Argo CD manifest, the Istio charts
// and the demo workloads. Each key is "<component> <kind> <namespace>/<name> <container>". The test
// fails when a key no longer matches a rendered container, so a fixed container leaves the list.
var (
	// unpinnedBefore holds images by tag. The Istio gateway image "auto" is a placeholder that the
	// sidecar injector replaces.
	unpinnedBefore = map[string]bool{
		"argocd Deployment argocd/argocd-applicationset-controller argocd-applicationset-controller": true,
		"argocd Deployment argocd/argocd-redis redis":                                                true,
		"argocd Deployment argocd/argocd-redis secret-init":                                          true,
		"argocd Deployment argocd/argocd-repo-server argocd-repo-server":                             true,
		"argocd Deployment argocd/argocd-repo-server copyutil":                                       true,
		"argocd StatefulSet argocd/argocd-application-controller argocd-application-controller":      true,
		"istio-cni DaemonSet istio-system/istio-cni-node install-cni":                                true,
		"istio-egress Deployment istio-egress/istio-egressgateway istio-proxy":                       true,
		"istiod Deployment istio-system/istiod discovery":                                            true,
	}
	// unboundedBefore holds containers without CPU and memory requests or a memory limit.
	unboundedBefore = map[string]bool{
		"apps-demo Deployment apps-demo/client curl":                                                 true,
		"apps-demo Deployment apps-demo/echo echo":                                                   true,
		"apps-demo Deployment apps-demo/intruder curl":                                               true,
		"apps-demo Deployment apps-demo/plaintext curl":                                              true,
		"argocd Deployment argocd/argocd-applicationset-controller argocd-applicationset-controller": true,
		"argocd Deployment argocd/argocd-redis redis":                                                true,
		"argocd Deployment argocd/argocd-redis secret-init":                                          true,
		"argocd Deployment argocd/argocd-repo-server argocd-repo-server":                             true,
		"argocd Deployment argocd/argocd-repo-server copyutil":                                       true,
		"argocd StatefulSet argocd/argocd-application-controller argocd-application-controller":      true,
		"istio-cni DaemonSet istio-system/istio-cni-node install-cni":                                true,
		"istiod Deployment istio-system/istiod discovery":                                            true,
	}
)

// TestRenderedPodsPinnedAndBounded checks every container of every render: its image is pinned by
// digest, and it has CPU and memory requests and a memory limit.
func TestRenderedPodsPinnedAndBounded(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, cr := range renderAll(t) {
		for _, c := range cr.components {
			for _, o := range c.objs {
				for _, spec := range podSpecs(o) {
					for _, ctr := range containersOf(spec) {
						name := fmt.Sprintf("%s %s %s", c.name, objName(o), ctr["name"])
						seen[name] = true
						if image, _ := ctr["image"].(string); !unpinnedBefore[name] && !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(image) {
							t.Errorf("%s: %s image %q is not pinned by digest", cr.name, name, image)
						}
						if unboundedBefore[name] {
							continue
						}
						for _, path := range [][]any{{"requests", "cpu"}, {"requests", "memory"}, {"limits", "memory"}} {
							if _, ok := lookup(ctr, append([]any{"resources"}, path...)...); !ok {
								t.Errorf("%s: %s has no resources %v", cr.name, name, path)
							}
						}
					}
				}
			}
		}
	}
	for _, name := range []string{"relay-system Deployment relay-system/relay-view relay", "relay-system Deployment relay-system/relay-telemetry relay",
		"envd Deployment envd-system/envd envd", "envd Deployment envd-system/envd spire-agent",
		"cell-controller Deployment cell-controller-system/cell-controller cell-controller", "cell-controller Deployment cell-controller-system/cell-controller spire-agent",
		"cell-gateway StatefulSet gateway-system/cell-gateway cellgw", "cell-gateway StatefulSet gateway-system/cell-gateway spire-agent",
		"argocd-agent Deployment argocd/argocd-agent argocd-agent", "argocd-agent Deployment argocd/argocd-agent cell-proxy",
		"argocd-agent Deployment argocd/argocd-agent spire-agent", "argocd-agent Deployment argocd/argocd-agent install-agent-plugin",
		"observability-store StatefulSet observability-system/lgtm lgtm", "telemetry-gateway Deployment observability-system/telemetry-gateway cell-proxy",
		"observability-system StatefulSet observability-system/otel-collector otel-collector", "otel-uplink Deployment observability-system/otel-uplink cell-proxy",
		"otel-uplink Deployment observability-system/otel-uplink spire-agent", "otel-uplink Deployment observability-system/otel-uplink install-agent-plugin",
		"telemetry-gateway Deployment observability-system/telemetry-gateway spire-agent",
		"mesh-view-hub Deployment mesh-view-system/mesh-view-hub cell-proxy", "mesh-view-hub Deployment mesh-view-system/mesh-view-hub spire-agent",
		"mesh-view-hub Deployment mesh-view-system/kiali kiali", "mesh-view Deployment mesh-view-system/mesh-view cell-proxy",
		"mesh-view Deployment mesh-view-system/mesh-view spire-agent", "mesh-view Deployment mesh-view-system/mesh-view install-agent-plugin",
		"observability-store Deployment observability-system/prom-readonly cell-proxy",
		"mgmt-api StatefulSet mgmt-system/mgmtd mgmtd", "mgmt-api StatefulSet mgmt-system/mgmtd spire-agent"} {
		if !seen[name] {
			t.Errorf("no render holds the container %q", name)
		}
	}
	for _, list := range []map[string]bool{unpinnedBefore, unboundedBefore} {
		for name := range list {
			if !seen[name] {
				t.Errorf("the exception %q matches no rendered container. Remove it", name)
			}
		}
	}
}

// emptyPeerRules returns one line for each NetworkPolicy rule in objs that has ports, or any other field, and
// names no peer. A rule with an empty or missing from or to list admits every peer.
func emptyPeerRules(label string, objs []object) []string {
	var out []string
	for _, o := range objs {
		if o["kind"] != "NetworkPolicy" {
			continue
		}
		for _, dir := range [][2]string{{"ingress", "from"}, {"egress", "to"}} {
			rules, _ := lookup(o, "spec", dir[0])
			list, _ := rules.([]any)
			for i, rule := range list {
				peers, _ := lookup(rule, dir[1])
				if l, ok := peers.([]any); !ok || len(l) == 0 {
					out = append(out, fmt.Sprintf("%s: %s rule %d of %s has no %s peers", label, dir[0], i, objName(o), dir[1]))
				}
			}
		}
	}
	return out
}

// liveCellVariants are the clusters that kind lists in the renders of dev-cp that admit cells by node address: none of
// the cells, and one of them.
var liveCellVariants = map[string]string{
	"no live cell":  "STUB_KIND_CLUSTERS=management dev-cp rogue",
	"one live cell": "STUB_KIND_CLUSTERS=management dev-cp rogue dev-cell-2",
}

// TestNoEmptyPeerList checks that every NetworkPolicy rule in every render names its peers. A rule
// with an empty or missing from or to list admits every peer. The renders of SPIRE server, relay, cell-gateway and envd in
// dev-cp run again with no live cell and with one, because their cell rules lose the peers when a cell is absent, and
// the rule must then go, not stay with an empty list.
func TestNoEmptyPeerList(t *testing.T) {
	t.Parallel()
	// The collector policies and both forms of the uplink must be among the policies that the loop sees.
	seen := map[string]bool{}
	defer func() {
		for _, cluster := range []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2"} {
			if !seen[cluster+" collector"] || !seen[cluster+" collector-egress"] {
				t.Errorf("the loop saw no collector policy in %s", cluster)
			}
			if cluster != "management" && !seen[cluster+" otel-uplink"] {
				t.Errorf("the loop saw no uplink policy in %s", cluster)
			}
		}
		if !seen["management mgmtd"] {
			t.Error("the loop saw no mgmtd policy in management")
		}
		if !seen["dev-cp envd"] || !seen["dev-cp cell-gateway"] || !seen["dev-cp relay-view"] || !seen["dev-cp cell-controller"] {
			t.Error("the loop saw no envd, cell-gateway, cell-controller or relay-view policy in dev-cp")
		}
	}()
	for _, cr := range renderAll(t) {
		for _, c := range cr.components {
			for _, o := range c.objs {
				if o["kind"] == "NetworkPolicy" {
					seen[cr.name+" "+fmt.Sprint(lookupOr(o, "metadata", "name"))] = true
				}
			}
			for _, p := range emptyPeerRules(cr.name+" "+c.name, c.objs) {
				t.Error(p)
			}
		}
	}
	for label, kindEnv := range liveCellVariants {
		for _, tc := range []struct{ component, binary string }{
			{"spire-server", "/ko-app/cluster-jwt-server"}, {"relay-system", "/ko-app/stub"}, {"cell-gateway", "/ko-app/stub"}, {"envd", "/ko-app/stub"},
		} {
			t.Run(label+" "+tc.component, func(t *testing.T) {
				script, err := filepath.Abs("../../components/" + tc.component + "/render.sh")
				if err != nil {
					t.Fatal(err)
				}
				r := runStubbed(t, tc.binary, "", []string{script}, append([]string{"STUB_CELL=dev-cp", kindEnv}, bundleFacts...)...)
				if r.err != nil {
					t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
				}
				objs, err := parseDocs(r.stdout)
				if err != nil {
					t.Fatal(err)
				}
				policies := 0
				for _, o := range objs {
					if o["kind"] == "NetworkPolicy" {
						policies++
					}
				}
				if policies == 0 {
					t.Fatalf("the %s render of %s holds no NetworkPolicy, so the check proves nothing", label, tc.component)
				}
				for _, p := range emptyPeerRules(label+" "+tc.component, objs) {
					t.Error(p)
				}
			})
		}
	}
}

// TestHarnessObjectsHaveOneOwner checks that no harness or link component renders an object with
// the kind, namespace and name of a bundle object of the same cluster. cell:up would take such an
// object from its Application, and Argo CD would take it back on each sync.
func TestHarnessObjectsHaveOneOwner(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		bundleObjs := map[string]string{}
		for _, c := range cr.components {
			if c.kind == "bundle" {
				for _, o := range c.objs {
					bundleObjs[objName(o)] = c.name
				}
			}
		}
		for _, c := range cr.components {
			if c.kind == "bundle" {
				continue
			}
			for _, o := range c.objs {
				if owner, ok := bundleObjs[objName(o)]; ok {
					t.Errorf("%s: the %s component %s renders %s, which the bundle %s also renders", cr.name, c.kind, c.name, objName(o), owner)
				}
			}
		}
	}
}

// TestRendersRefuseEmptyAddressLists renders each component that builds a NetworkPolicy peer list
// from an address list of build/<cluster>/facts.env. A blank or malformed list must stop the
// render, because a rule with no peers admits every peer.
func TestRendersRefuseEmptyAddressLists(t *testing.T) {
	t.Parallel()
	type render func(t *testing.T, env ...string) (string, string, error)
	script := func(component, cluster string) render {
		return func(t *testing.T, env ...string) (string, string, error) {
			r := renderScript(t, component, stubBinaries[component], append(append([]string{"STUB_CELL=" + cluster}, bundleFacts...), env...)...)
			return r.stdout, r.stderr, r.err
		}
	}
	eso := func(t *testing.T, env ...string) (string, string, error) {
		return renderExternalSecrets(t, append(slices.Clone(esoFacts), env...)...)
	}
	cases := []struct {
		name   string
		render render
		vars   []string
	}{
		{"spire-server of management", script("spire-server", "management"), []string{"API_SERVER_IPS"}},
		{"cell-identity", script("cell-identity", "dev-cell-1"), []string{"API_SERVER_IPS"}},
		{"external-secrets", eso, []string{"API_SERVER_IPS"}},
		{"network-policy", script("network-policy", "dev-cell-1"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"relay-system", script("relay-system", "dev-cp"), []string{"NODE_IPS"}},
		{"argocd-agent", script("argocd-agent", "dev-cell-1"), []string{"API_SERVER_IPS"}},
		{"observability-system", script("observability-system", "dev-cell-1"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"otel-uplink of a cell", script("otel-uplink", "dev-cell-1"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"otel-uplink of dev-cp", script("otel-uplink", "dev-cp"), []string{"NODE_IPS"}},
		{"mgmt-api", script("mgmt-api", "management"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"envd", script("envd", "dev-cp"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"cell-controller", script("cell-controller", "dev-cp"), []string{"API_SERVER_IPS", "NODE_IPS"}},
		{"cell-gateway", script("cell-gateway", "dev-cp"), []string{"NODE_IPS"}},
	}
	for _, tc := range cases {
		for _, v := range tc.vars {
			for value, want := range map[string]string{" ": v + " holds no address", "172.18.0": "is not IPv4: 172.18.0"} {
				t.Run(fmt.Sprintf("%s %s=%q", tc.name, v, value), func(t *testing.T) {
					out, stderr, err := tc.render(t, v+"="+value)
					if err == nil || out != "" || !strings.Contains(stderr, want) {
						t.Fatalf("err %v, stdout %d bytes, stderr %q; want a stop that says %q", err, len(out), stderr, want)
					}
				})
			}
		}
	}
}

// TestNetworkPolicyAppsSample checks, in every cluster, the policies of the namespace of the app class. The namespace denies
// all traffic by default, with one policy that has no rule. The other policies admit DNS, the node addresses for the probes
// of the kubelet, and the pods of the namespace itself, plus the one flow to istiod that a sidecar needs. No policy admits
// a pod of apps-demo, so a pod of the app class has no path to the platform workloads.
func TestNetworkPolicyAppsSample(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			policies := map[string]object{}
			for _, c := range cr.components {
				if c.name != "network-policy" {
					continue
				}
				for _, o := range c.objs {
					if o["kind"] == "NetworkPolicy" && lookupOr(o, "metadata", "namespace") == "apps-sample" {
						policies[fmt.Sprint(lookupOr(o, "metadata", "name"))] = o
					}
				}
			}
			if got, want := slices.Sorted(mapKeys(policies)), []string{"allow-dns", "allow-from-nodes", "default-deny", "workloads"}; !slices.Equal(got, want) {
				t.Fatalf("apps-sample holds the policies %v in %s, want %v", got, cr.name, want)
			}
			// Each policy has a fixed spec. A rule that is added, such as an empty namespaceSelector or an ipBlock, fails the comparison.
			for name, want := range appsSamplePolicySpecs {
				// The /32 addresses of the DNS Service and the nodes differ between clusters, so the comparison masks them.
				got := cidrMask.ReplaceAllString(jsonOf(t, get[any](t, policies[name], "spec")), `"cidr":"ADDR/32"`)
				if got != want {
					t.Errorf("the policy %s of apps-sample in %s has the spec\n%s\nwant\n%s", name, cr.name, got, want)
				}
			}
		})
	}
}

// appsSamplePolicySpecs are the specs of the NetworkPolicies of apps-sample. default-deny has no rule. allow-dns and
// allow-from-nodes are the policies of every namespace. workloads admits the pods of the namespace, the collector on 15090 and 15020
// (flow N15) and, as egress, the pods of the namespace and istiod on 15012. No rule names apps-demo.
var appsSamplePolicySpecs = map[string]string{
	"default-deny":     `{"podSelector":{},"policyTypes":["Ingress","Egress"]}`,
	"allow-dns":        `{"egress":[{"ports":[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"}],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}},{"ipBlock":{"cidr":"ADDR/32"}}]}],"podSelector":{},"policyTypes":["Egress"]}`,
	"allow-from-nodes": `{"ingress":[{"from":[{"ipBlock":{"cidr":"ADDR/32"}}]}],"podSelector":{},"policyTypes":["Ingress"]}`,
	"workloads":        `{"egress":[{"to":[{"podSelector":{}}]},{"ports":[{"port":15012,"protocol":"TCP"}],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"istio-system"}}}]}],"ingress":[{"from":[{"podSelector":{}}]},{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"observability-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"otel-collector"}}}],"ports":[{"port":15090,"protocol":"TCP"}]},{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"observability-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"otel-collector"}}}],"ports":[{"port":15020,"protocol":"TCP"}]}],"podSelector":{},"policyTypes":["Ingress","Egress"]}`,
}

var cidrMask = regexp.MustCompile(`"cidr":"[0-9.]+/32"`)

// TestMeshDenyAllAppsSample checks, in every cluster, that the mesh denies each request to a workload of apps-sample by default:
// an AuthorizationPolicy with an empty spec, as in apps-demo, and no policy of the mesh component that allows a request there.
func TestMeshDenyAllAppsSample(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			found := 0
			for _, c := range cr.components {
				for _, o := range c.objs {
					if o["kind"] != "AuthorizationPolicy" || lookupOr(o, "metadata", "namespace") != "apps-sample" {
						continue
					}
					found++
					if name := lookupOr(o, "metadata", "name"); name != "deny-all" || c.name != "mesh-policy" || jsonOf(t, get[any](t, o, "spec")) != "{}" {
						t.Errorf("apps-sample holds the AuthorizationPolicy %v of %s with the spec %s, want only deny-all of mesh-policy with an empty spec", name, c.name, jsonOf(t, get[any](t, o, "spec")))
					}
				}
			}
			if found != 1 {
				t.Errorf("apps-sample holds %d AuthorizationPolicies in %s, want deny-all alone", found, cr.name)
			}
		})
	}
}

// TestNamespaceAppsSample checks, in every cluster, the labels of Namespace apps-sample. Pod Security restricted refuses a
// privileged or hostNetwork pod, which would bypass every NetworkPolicy. The mesh label gives each pod a sidecar. The label
// cell.poc.internal/workloads stays off, because the policy of the egress gateway admits each namespace that carries it.
func TestNamespaceAppsSample(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			var ns object
			for _, c := range cr.components {
				if c.name != "namespaces" {
					continue
				}
				for _, o := range c.objs {
					if o["kind"] == "Namespace" && lookupOr(o, "metadata", "name") == "apps-sample" {
						ns = o
					}
				}
			}
			if ns == nil {
				t.Fatalf("the namespaces component of %s renders no Namespace apps-sample", cr.name)
			}
			want := `{"istio-injection":"enabled","pod-security.kubernetes.io/enforce":"restricted"}`
			if got := jsonOf(t, get[any](t, ns, "metadata", "labels")); got != want {
				t.Errorf("the labels of Namespace apps-sample in %s are %s, want %s", cr.name, got, want)
			}
		})
	}
}
