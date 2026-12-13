package bundle_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

//go:embed allow.json
var allowFile []byte

var (
	platformNS = []string{"argocd", "cell-system", "istio-system", "istio-egress", "observability-system", "apps-demo", "apps-sample"}
	// platformAppsSample is what the platform classes may hold in the namespace of the app class: its Namespace, its NetworkPolicies and its AuthorizationPolicies.
	platformAppsSample = map[string][]string{"apps-sample": {"networking.k8s.io/NetworkPolicy", "security.istio.io/AuthorizationPolicy"}}
	clusterKs          = []string{"Namespace", "apiextensions.k8s.io/CustomResourceDefinition",
		"rbac.authorization.k8s.io/ClusterRole", "rbac.authorization.k8s.io/ClusterRoleBinding",
		"admissionregistration.k8s.io/ValidatingWebhookConfiguration", "admissionregistration.k8s.io/MutatingWebhookConfiguration",
		"admissionregistration.k8s.io/ValidatingAdmissionPolicy", "admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding"}
	cellComps = []string{"namespaces", "argocd", "cell-system", "network-policy", "istio-base", "istio-cni", "istiod",
		"observability-system", "istio-egress", "mesh-policy", "apps-demo"}
	cpExtra = []string{"external-secrets", "spire-server", "relay-system"}
)

// bindingPins lists each platform ClusterRoleBinding with its pinned role and ServiceAccount, written out
// from the bundle renders of Task 1 (Step 4) and not derived from allow.json.
var bindingPins = map[string][3]string{
	"argocd-application-controller":          {"argocd-application-controller", "argocd-application-controller", "argocd"},
	"bundle-store-auth-delegator":            {"system:auth-delegator", "bundle-store", "cell-system"},
	"istio-cni":                              {"istio-cni", "istio-cni", "istio-system"},
	"istio-cni-repair-rolebinding":           {"istio-cni-repair-role", "istio-cni", "istio-system"},
	"istio-reader-clusterrole-istio-system":  {"istio-reader-clusterrole-istio-system", "istio-reader-service-account", "istio-system"},
	"istiod-clusterrole-istio-system":        {"istiod-clusterrole-istio-system", "istiod", "istio-system"},
	"istiod-gateway-controller-istio-system": {"istiod-gateway-controller-istio-system", "istiod", "istio-system"},
	"otel-collector":                         {"otel-collector", "otel-collector", "observability-system"},
	"otel-collector-apiserver-metrics":       {"otel-collector-apiserver-metrics", "otel-collector", "observability-system"},
	"spire-server-psat":                      {"spire-server-psat", "spire-server", "spire-system"},
}

// wantClusterObjects returns the cluster objects of a platform class: the shared names, and the
// objects of the Spire server when cp is true.
func wantClusterObjects(cp bool, got []bundle.ClusterObject) []bundle.ClusterObject {
	svc := []bundle.ServiceRef{{Namespace: "istio-system", Name: "istiod"}}
	roles := []string{"argocd-application-controller", "istio-cni", "istio-cni-repair-role", "istio-reader-clusterrole-istio-system",
		"istiod-clusterrole-istio-system", "istiod-gateway-controller-istio-system", "otel-collector", "otel-collector-apiserver-metrics"}
	bindings := []string{"argocd-application-controller", "bundle-store-auth-delegator", "istio-cni", "istio-cni-repair-rolebinding",
		"istio-reader-clusterrole-istio-system", "istiod-clusterrole-istio-system", "istiod-gateway-controller-istio-system",
		"otel-collector", "otel-collector-apiserver-metrics"}
	if cp {
		roles = append(roles, "spire-server-psat")
		bindings = append(bindings, "spire-server-psat")
	}
	var out []bundle.ClusterObject
	for _, n := range roles {
		out = append(out, bundle.ClusterObject{Kind: "ClusterRole", Name: n})
	}
	for _, n := range bindings {
		pin := bindingPins[n]
		out = append(out, bundle.ClusterObject{Kind: "ClusterRoleBinding", Name: n,
			RoleRef:  &bundle.RoleRef{Kind: "ClusterRole", Name: pin[0]},
			Subjects: []bundle.BindingSubject{{Kind: "ServiceAccount", Name: pin[1], Namespace: pin[2]}}})
	}
	out = append(out,
		bundle.ClusterObject{Kind: "MutatingWebhookConfiguration", Name: "istio-sidecar-injector", Services: svc},
		bundle.ClusterObject{Kind: "ValidatingAdmissionPolicy", Name: "argocd-cell-project"},
		bundle.ClusterObject{Kind: "ValidatingAdmissionPolicy", Name: "argocd-secrets-allowed"},
		bundle.ClusterObject{Kind: "ValidatingAdmissionPolicyBinding", Name: "argocd-cell-project"},
		bundle.ClusterObject{Kind: "ValidatingAdmissionPolicyBinding", Name: "argocd-secrets-allowed"},
		bundle.ClusterObject{Kind: "ValidatingWebhookConfiguration", Name: "istio-validator-istio-system", Services: svc},
		bundle.ClusterObject{Kind: "ValidatingWebhookConfiguration", Name: "istiod-default-validator", Services: svc})
	// The content digests are opaque. TestClusterContentPinsMatchRenders checks them against the renders.
	for i, o := range out {
		for _, g := range got {
			if g.Kind == o.Kind && g.Name == o.Name {
				out[i].ContentSHA256 = g.ContentSHA256
			}
		}
	}
	return out
}

var (
	refusedVerbs   = []string{"*", "bind", "escalate", "impersonate"}
	istiodVerbPass = []bundle.VerbException{{Name: "argocd-application-controller", APIGroup: "networking.k8s.io", Resource: "ingresses/status", Verbs: []string{"*"}, Reason: "the controller holds what the istiod role grants"}, {Name: "istiod-clusterrole-istio-system", APIGroup: "networking.k8s.io", Resource: "ingresses/status", Verbs: []string{"*"}, Reason: "upstream istiod role"}}
)

func harnessObjects(rbac []string, extra ...string) []bundle.ObjectRef {
	var out []bundle.ObjectRef
	for _, n := range rbac {
		out = append(out, bundle.ObjectRef{Kind: "ClusterRole", Name: n}, bundle.ObjectRef{Kind: "ClusterRoleBinding", Name: n})
	}
	for _, n := range extra {
		out = append(out, bundle.ObjectRef{Kind: "ValidatingAdmissionPolicy", Name: n}, bundle.ObjectRef{Kind: "ValidatingAdmissionPolicyBinding", Name: n})
	}
	slices.SortFunc(out, func(a, b bundle.ObjectRef) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func TestDefaultPolicy(t *testing.T) {
	p := bundle.DefaultPolicy()
	if p.Version != 1 {
		t.Errorf("version %d", p.Version)
	}
	catList := func(parts ...[]string) []string { return slices.Concat(parts...) }

	want := map[string]bundle.Class{
		"platform": {
			Project: "cell", ObjectNamespaces: platformNS,
			DestinationNamespaces: catList(platformNS, []string{"default"}),
			ClusterKinds:          clusterKs, NamespacedKinds: []string{"*"}, NamespaceKinds: platformAppsSample,
			ClusterObjects: wantClusterObjects(false, p.Classes["platform"].ClusterObjects), ClusterRoleVerbsRefused: refusedVerbs, ClusterRoleVerbExceptions: istiodVerbPass,
		},
		"cp-platform": {
			Project:               "cell",
			ObjectNamespaces:      catList(platformNS, []string{"external-secrets", "spire-system", "relay-system"}),
			DestinationNamespaces: catList(platformNS, []string{"default", "external-secrets", "spire-system", "relay-system"}),
			ClusterKinds:          clusterKs, NamespacedKinds: []string{"*"}, NamespaceKinds: platformAppsSample,
			ClusterObjects: wantClusterObjects(true, p.Classes["cp-platform"].ClusterObjects), ClusterRoleVerbsRefused: refusedVerbs, ClusterRoleVerbExceptions: istiodVerbPass,
		},
		"app": {
			Project: "cell-app", ObjectNamespaces: []string{"apps-sample"}, DestinationNamespaces: []string{"apps-sample"},
			ClusterKinds:         []string{},
			NamespacedKinds:      []string{"ConfigMap", "Secret", "ServiceAccount", "Service", "apps/Deployment"},
			ServiceClusterIPOnly: true, NoSidecarOptOut: true, OwnServiceAccountsOnly: true,
			NoReservedObjects: true,
		},
	}
	if !reflect.DeepEqual(p.Classes, want) {
		t.Errorf("classes differ\n got %+v\nwant %+v", p.Classes, want)
	}

	comps := func(names []string, class string) map[string]string {
		m := map[string]string{}
		for _, n := range names {
			m[n] = class
		}
		return m
	}
	m12 := []string{"exposure-limits", "harness-writers", "identity-connect", "identity-pods", "identity-tokens", "namespace-default-deny", "platform-cluster-objects"}
	wantRoles := map[string]bundle.Role{
		"cell": {
			Components:        func() map[string]string { m := comps(cellComps, "platform"); m["apps-sample"] = "app"; return m }(),
			HarnessNamespaces: []string{"cell-identity-system", "cell-ops-system", "mesh-view-system"},
			HarnessClusterObjects: harnessObjects([]string{"argocd-agent-read", "celld-netpol-read", "mesh-view-read"},
				append([]string{"argocd-agent-read-only", "bundles-app-limits", "bundles-spare-harness", "celld-owner-restart-only", "mesh-view-read-only"}, m12...)...),
			MeshGuarded:   []string{"argocd", "cell-system", "observability-system"},
			AppComponents: []string{"apps-sample"},
			AppProjects:   []string{"cell", "cell-app"},
			PlanePolicies: []bundle.PolicyRef{{Namespace: "cell-identity-system", Name: "celld"}, {Namespace: "argocd", Name: "argocd-agent"},
				{Namespace: "observability-system", Name: "otel-uplink"}, {Namespace: "mesh-view-system", Name: "mesh-view"},
				{Namespace: "cell-system", Name: "plane-celld-store"}},
		},
		"cp": {
			Components:            comps(catList(cellComps, cpExtra), "cp-platform"),
			HarnessNamespaces:     []string{"envd-system", "gateway-system", "cell-controller-system"},
			HarnessClusterObjects: harnessObjects([]string{"envd-netpol-read"}, append([]string{"bundles-spare-harness"}, m12...)...),
			MeshGuarded:           []string{"argocd", "cell-system", "observability-system", "spire-system", "relay-system", "external-secrets"},
			AppComponents:         []string{},
			AppProjects:           []string{"cell"},
			PlanePolicies: []bundle.PolicyRef{{Namespace: "envd-system", Name: "envd"}, {Namespace: "cell-system", Name: "plane-envd-store"},
				{Namespace: "spire-system", Name: "plane-cells"}, {Namespace: "spire-system", Name: "plane-envd"}, {Namespace: "spire-system", Name: "plane-workloads"},
				{Namespace: "relay-system", Name: "plane-cells"}, {Namespace: "relay-system", Name: "plane-upstream"}},
		},
		"open": {
			Components: map[string]string{}, HarnessNamespaces: []string{}, HarnessClusterObjects: []bundle.ObjectRef{},
			MeshGuarded: []string{}, AppComponents: []string{},
			AppProjects: []string{}, PlanePolicies: []bundle.PolicyRef{},
		},
	}
	if !reflect.DeepEqual(p.Roles, wantRoles) {
		t.Errorf("roles differ\n got %+v\nwant %+v", p.Roles, wantRoles)
	}
	if len(p.Roles["cell"].Components) != 12 || len(p.Roles["cp"].Components) != 14 {
		t.Errorf("component counts %d %d", len(p.Roles["cell"].Components), len(p.Roles["cp"].Components))
	}

	// The app class owns apps-sample alone. The platform classes keep apps-demo and reach apps-sample only for its Namespace,
	// its NetworkPolicies and its AuthorizationPolicies. No class other than the app class may place a workload object there.
	if app := p.Classes["app"]; slices.Contains(app.ObjectNamespaces, "apps-demo") || slices.Contains(app.DestinationNamespaces, "apps-demo") {
		t.Errorf("the app class still reaches apps-demo: %+v", app)
	}
	for name, cl := range p.Classes {
		if name == "app" {
			continue
		}
		if !slices.Contains(cl.ObjectNamespaces, "apps-demo") {
			t.Errorf("class %s lost apps-demo", name)
		}
		if !reflect.DeepEqual(cl.NamespaceKinds, platformAppsSample) {
			t.Errorf("class %s limits the kinds of apps-sample to %v, want %v", name, cl.NamespaceKinds, platformAppsSample)
		}
	}

	// ClassOf follows the data. The role open has no class, so management has no signed root.
	if cl, ok := p.ClassOf("cell", "apps-sample"); !ok || cl.Project != "cell-app" {
		t.Errorf("cell/apps-sample: %v %+v", ok, cl)
	}
	for _, c := range []string{"apps-sample", "argocd", "istiod", "namespaces"} {
		for _, role := range []string{"open", "", "Cell", "nope"} {
			if _, ok := p.ClassOf(role, c); ok {
				t.Errorf("role %q has a class for %s", role, c)
			}
		}
	}
	if _, ok := p.ClassOf("cp", "apps-sample"); ok {
		t.Error("apps-sample must exist only in role cell")
	}
	if _, ok := p.ClassOf("cell", "external-secrets"); ok {
		t.Error("external-secrets must exist only in role cp")
	}
	if _, ok := p.ClassOf("cell", "nope"); ok {
		t.Error("unknown component has a class")
	}

	// No class lists a network-policy kind that an operator of the cluster network owns.
	for name, cl := range p.Classes {
		for _, k := range []string{"AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"} {
			if slices.Contains(cl.ClusterKinds, k) || slices.Contains(cl.NamespacedKinds, k) {
				t.Errorf("class %s lists %s", name, k)
			}
		}
	}
}

func TestAppProjectsNeverDefault(t *testing.T) {
	for role, r := range bundle.DefaultPolicy().Roles {
		if slices.Contains(r.AppProjects, "default") {
			t.Errorf("role %s allows the AppProject default", role)
		}
	}
}

// harnessComponents are the harness components of scripts/lib.sh and the planned harness names. No
// role may let a bundle write to one of them.
var harnessComponents = []string{"cell-identity", "cell-ops", "mesh-view", "envd", "gateway", "cell-controller"}

func TestPolicyInvariants(t *testing.T) {
	p := bundle.DefaultPolicy()
	var harnessNS []string
	for _, r := range p.Roles {
		harnessNS = append(harnessNS, r.HarnessNamespaces...)
	}
	for name, cl := range p.Classes {
		for _, ns := range slices.Concat(cl.ObjectNamespaces, cl.DestinationNamespaces) {
			if slices.Contains(harnessNS, ns) {
				t.Errorf("class %s names the harness namespace %s", name, ns)
			}
		}
		for _, ns := range cl.ObjectNamespaces {
			if !slices.Contains(cl.DestinationNamespaces, ns) {
				t.Errorf("class %s has object namespace %s outside its destinations", name, ns)
			}
		}
	}
	for role, r := range p.Roles {
		for comp, class := range r.Components {
			if slices.Contains(harnessComponents, comp) {
				t.Errorf("role %s lists the harness component %s", role, comp)
			}
			if _, ok := p.Classes[class]; !ok {
				t.Errorf("role %s: %s has the unknown class %s", role, comp, class)
			}
		}
		for _, a := range r.AppComponents {
			if p.Classes[r.Components[a]].Project != "cell-app" {
				t.Errorf("role %s: app component %s is not in the app class", role, a)
			}
		}
	}
}

func TestAllowJSONShape(t *testing.T) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(allowFile, &top); err != nil {
		t.Fatal(err)
	}
	if len(top) != 4 {
		t.Errorf("top-level keys %v", top)
	}
	for _, k := range []string{"version", "classes", "roles", "lockedAppProjects"} {
		if _, ok := top[k]; !ok {
			t.Errorf("no %q key", k)
		}
	}
	if _, ok := top["flows"]; ok {
		t.Error("allow.json has a flows key")
	}
	var roles map[string]map[string]json.RawMessage
	if err := json.Unmarshal(top["roles"], &roles); err != nil {
		t.Fatal(err)
	}
	for role, r := range roles {
		for _, k := range []string{"components", "harnessNamespaces", "harnessClusterObjects", "meshGuarded", "appComponents", "appProjects", "planePolicies"} {
			if _, ok := r[k]; !ok {
				t.Errorf("role %s has no %q", role, k)
			}
		}
		if _, ok := r["flows"]; ok {
			t.Errorf("role %s has a flows key", role)
		}
	}
	sum := sha256.Sum256(allowFile)
	if bundle.AllowSHA256() != hex.EncodeToString(sum[:]) {
		t.Error("AllowSHA256 is not the digest of allow.json")
	}
}

func TestParsePolicyRefuses(t *testing.T) {
	for name, in := range map[string]string{
		"unknown_member": `{"version":1,"classes":{},"roles":{},"flows":[]}`,
		"version_2":      `{"version":2,"classes":{},"roles":{}}`,
		"unknown_class":  `{"version":1,"classes":{},"roles":{"cell":{"components":{"a":"nope"}}}}`,
		"not_json":       `x`,
	} {
		if _, err := bundle.ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
}

// TestLockedDefaultProjectMatchesTheComponent checks that the locked spec of AppProject default in
// allow.json is the spec of components/argocd/default-project.yaml, value for value.
func TestLockedDefaultProjectMatchesTheComponent(t *testing.T) {
	raw, err := os.ReadFile("../../components/argocd/default-project.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var obj struct {
		Spec map[string]any `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	locked, ok := bundle.DefaultPolicy().LockedAppProjects["default"]
	if !ok {
		t.Fatal("allow.json has no locked spec for AppProject default")
	}
	if len(obj.Spec) == 0 || !reflect.DeepEqual(locked, obj.Spec) {
		t.Fatalf("locked spec %v, want the component spec %v", locked, obj.Spec)
	}
}

// TestClusterObjectNamesNoGlob checks that no cluster object name holds a glob character, because
// Argo CD reads the name of a whitelist or blacklist entry as a glob.
func TestClusterObjectNamesNoGlob(t *testing.T) {
	p := bundle.DefaultPolicy()
	count := 0
	check := func(where, name string) {
		count++
		if name == "" || strings.ContainsAny(name, "*?[") {
			t.Errorf("%s: the name %q is empty or holds a glob character", where, name)
		}
	}
	for cn, c := range p.Classes {
		for _, o := range c.ClusterObjects {
			check("class "+cn, o.Name)
		}
		for _, e := range c.ClusterRoleVerbExceptions {
			check("class "+cn+" exception", e.Name)
		}
	}
	for rn, r := range p.Roles {
		for _, o := range r.HarnessClusterObjects {
			check("role "+rn, o.Name)
		}
	}
	if count < 80 {
		t.Fatalf("checked %d names", count)
	}
	for _, name := range []string{"a*", "a?", "a[b]", `a\b`, "*", ""} {
		in := `{"version":1,"classes":{"c":{"clusterObjects":[{"kind":"ClusterRole","name":` + strconv.Quote(name) + `}]}},"roles":{}}`
		if _, err := bundle.ParsePolicy([]byte(in)); err == nil {
			t.Errorf("ParsePolicy accepts the class object name %q", name)
		}
		in = `{"version":1,"classes":{},"roles":{"r":{"components":{},"harnessClusterObjects":[{"kind":"ClusterRole","name":` + strconv.Quote(name) + `}]}}}`
		if _, err := bundle.ParsePolicy([]byte(in)); err == nil {
			t.Errorf("ParsePolicy accepts the harness object name %q", name)
		}
	}
}

func TestParsePolicyRefusesClusterObjects(t *testing.T) {
	const sum = `"contentSHA256":"0000000000000000000000000000000000000000000000000000000000000000"`
	const bind = `{"kind":"ClusterRoleBinding","name":"b","roleRef":{"kind":"ClusterRole","name":"r"},"subjects":[{"kind":"ServiceAccount","name":"s","namespace":"n"}]}`
	cases := map[string]string{
		"unknown kind":           `{"kind":"Role","name":"r"}`,
		"duplicate":              `{"kind":"ClusterRole","name":"r"},{"kind":"ClusterRole","name":"r"}`,
		"binding with no pin":    `{"kind":"ClusterRoleBinding","name":"b"}`,
		"binding with no users":  `{"kind":"ClusterRoleBinding","name":"b","roleRef":{"kind":"ClusterRole","name":"r"}}`,
		"role with a pin":        `{"kind":"ClusterRole","name":"r",` + sum + `,"roleRef":{"kind":"ClusterRole","name":"r"}}`,
		"services on a role":     `{"kind":"ClusterRole","name":"r",` + sum + `,"services":[{"namespace":"n","name":"s"}]}`,
		"exception without role": `{"kind":"ClusterRole","name":"r",` + sum + `}],"clusterRoleVerbExceptions":[{"name":"x","apiGroup":"g","resource":"r","verbs":["*"],"reason":"why"}`,
		"exception no reason":    `{"kind":"ClusterRole","name":"r"}],"clusterRoleVerbExceptions":[{"name":"r","apiGroup":"g","resource":"r","verbs":["*"]}`,
	}
	for name, objs := range cases {
		in := `{"version":1,"classes":{"c":{"clusterObjects":[` + objs + `]}},"roles":{}}`
		if _, err := bundle.ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s: ParsePolicy accepts it", name)
		}
	}
	good := `{"version":1,"classes":{"c":{"clusterObjects":[{"kind":"ClusterRole","name":"r",` + sum + `},` + bind + `]}},"roles":{}}`
	if _, err := bundle.ParsePolicy([]byte(good)); err != nil {
		t.Errorf("ParsePolicy refuses a valid list: %v", err)
	}
	both := `{"version":1,"classes":{"c":{"clusterObjects":[{"kind":"ClusterRole","name":"r",` + sum + `}]}},"roles":{"x":{"components":{"a":"c"},"harnessClusterObjects":[{"kind":"ClusterRole","name":"r"}]}}}`
	if _, err := bundle.ParsePolicy([]byte(both)); err == nil {
		t.Error("ParsePolicy accepts a cluster object that is also a harness object")
	}
}

func TestParsePolicyRoleBindingClusterRoles(t *testing.T) {
	list := func(entries string) string {
		return `{"version":1,"classes":{"c":{"roleBindingClusterRoles":[` + entries + `]}},"roles":{}}`
	}
	e := func(ns, name, cr string) string {
		return `{"namespace":` + strconv.Quote(ns) + `,"name":` + strconv.Quote(name) + `,"clusterRole":` + strconv.Quote(cr) + `}`
	}
	if _, err := bundle.ParsePolicy([]byte(list(e("a", "b", "view") + "," + e("a", "c", "view")))); err != nil {
		t.Fatalf("a sorted list is refused: %v", err)
	}
	for name, in := range map[string]string{
		"glob name":    list(e("a", "b*", "view")),
		"glob role":    list(e("a", "b", "v[")),
		"backslash":    list(e("a", `b\`, "view")),
		"empty":        list(e("", "b", "view")),
		"no name":      list(e("a", "", "view")),
		"duplicate":    list(e("a", "b", "view") + "," + e("a", "b", "view")),
		"out of order": list(e("a", "c", "view") + "," + e("a", "b", "view")),
	} {
		if _, err := bundle.ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s: ParsePolicy accepts it", name)
		}
	}
}
