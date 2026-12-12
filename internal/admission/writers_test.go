package admission

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	celldUser    = "system:serviceaccount:cell-identity-system:celld"
	envdUser     = "system:serviceaccount:envd-system:envd"
	mgmtdUser    = "system:serviceaccount:mgmt-system:mgmtd"
	viewkeysUser = "system:serviceaccount:central-view-system:viewkeys"
	spireServer  = "system:serviceaccount:spire-system:spire-server"
	extSecrets   = "system:serviceaccount:external-secrets:external-secrets"
	cellCtl      = "system:serviceaccount:cell-controller-system:cell-controller"
	stranger     = "system:serviceaccount:default:stranger"
	harnessName  = "kubernetes-admin"
)

var requestName = regexp.MustCompile(`request\.name\b`)

var (
	quoted   = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)
	mapEntry = regexp.MustCompile(`'((?:[^'\\]|\\.)*)': \[([^\]]*)\]`)
)

func quotedAll(s string) []string {
	var out []string
	for _, m := range quoted.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

func parseUserMap(s string) map[string][]string {
	out := map[string][]string{}
	for _, m := range mapEntry.FindAllStringSubmatch(s, -1) {
		out[m[1]] = quotedAll(m[2])
	}
	return out
}

// renderedWriters reads the lists of the rendered harness-writers policy and applies its terms.
type renderedWriters struct {
	namespaces, keys, deleters []string
	objects, nsUsers, system   map[string][]string
}

func writersOf(t *testing.T, role string) renderedWriters {
	t.Helper()
	p, ok := renderTest(t, role, false)["ValidatingAdmissionPolicy/harness-writers"]
	if !ok {
		t.Fatalf("role %s: no policy harness-writers", role)
	}
	if len(p.Spec.MatchConditions) != 1 {
		t.Fatalf("match conditions = %d", len(p.Spec.MatchConditions))
	}
	if got := p.Spec.Validations[0].Expression; len(p.Spec.Validations) != 1 || got != writersValidationExpr {
		t.Fatalf("role %s: validation = %q, the test model needs %q", role, got, writersValidationExpr)
	}
	if got := p.variable(t, "deleter"); !strings.HasPrefix(got, "request.operation == 'DELETE' && request.userInfo.username in [") {
		t.Fatalf("role %s: deleter = %q", role, got)
	}
	lists := strings.SplitN(p.Spec.MatchConditions[0].Expression, "] || ", 2)
	return renderedWriters{
		namespaces: quotedAll(lists[0]),
		keys:       quotedAll(lists[1]),
		deleters:   quotedAll(strings.TrimPrefix(p.variable(t, "deleter"), "request.operation == 'DELETE' && ")),
		objects:    parseUserMap(p.variable(t, "objectUsers")),
		nsUsers:    parseUserMap(p.variable(t, "namespaceUsers")),
		system:     parseUserMap(p.variable(t, "systemUsers")),
	}
}

func (w renderedWriters) guarded(ns, kind, name string) bool {
	return slices.Contains(w.namespaces, ns) || slices.Contains(w.keys, ns+"/"+kind+"/"+name)
}

// admits reports whether a non-harness user passes the validation of the policy for a request that changes the content, the labels,
// the annotations or immutable of the object. The metadataOnly clause is modelled by admitsMetadataOnly.
func (w renderedWriters) admits(op, user, ns, kind, name string) bool {
	if !w.guarded(ns, kind, name) {
		return true
	}
	return (op == "DELETE" && slices.Contains(w.deleters, user)) ||
		slices.Contains(w.objects[ns+"/"+kind+"/"+name], user) ||
		slices.Contains(w.nsUsers[ns], user) ||
		slices.Contains(w.system[kind+"/"+name], user)
}

// admitsMetadataOnly is admits for an UPDATE that leaves content, labels, annotations and immutable as they are.
func (w renderedWriters) admitsMetadataOnly(op, user, ns, kind, name string) bool {
	return (op == "UPDATE" && user == garbageCollector) || w.admits(op, user, ns, kind, name)
}

const writersValidationExpr = "variables.harness || variables.deleter || variables.objectWriter || variables.namespaceWriter || variables.systemWriter || variables.metadataOnly"

const deleteNameExpr = "(request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)"

type writeCase struct {
	role, ns, kind, name string
	users                []string
}

func checkCase(t *testing.T, c writeCase) {
	t.Helper()
	w := writersOf(t, c.role)
	id := c.role + " " + c.ns + "/" + c.kind + "/" + c.name
	if !w.guarded(c.ns, c.kind, c.name) {
		t.Errorf("%s is not guarded", id)
		return
	}
	for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
		for _, u := range c.users {
			if !w.admits(op, u, c.ns, c.kind, c.name) {
				t.Errorf("%s: %s %s is refused", id, op, u)
			}
		}
		if w.admits(op, stranger, c.ns, c.kind, c.name) {
			t.Errorf("%s: %s by a stranger is admitted", id, op)
		}
		for _, other := range []string{celldUser, envdUser, mgmtdUser, viewkeysUser, spireServer, extSecrets, cellCtl} {
			if !slices.Contains(c.users, other) && w.admits(op, other, c.ns, c.kind, c.name) {
				t.Errorf("%s: %s by %s is admitted", id, op, other)
			}
		}
	}
}

func TestWritersCoverM10M11ConfigMaps(t *testing.T) {
	cases := []writeCase{
		{"cell", "cell-ops-system", "ConfigMap", "op-0123456789abcdef0123456789abcdef", []string{celldUser}},
		{"cell", "cell-ops-system", "ConfigMap", "demo-log", []string{celldUser}},
		{"cell", "cell-ops-system", "ConfigMap", "keyset-state", []string{celldUser}},
		{"cell", "cell-ops-system", "ConfigMap", "approval-state", []string{celldUser}},
		{"cell", "cell-ops-system", "ConfigMap", "bundle-state", []string{celldUser}},
		{"cp", "envd-system", "ConfigMap", "bundle-state", []string{envdUser}},
		{"cp", "envd-system", "ConfigMap", "local-revocations", nil},
		{"cp", "cell-controller-system", "ConfigMap", "cell-steps", []string{envdUser}},
		{"cp", "cell-controller-system", "ConfigMap", "step-status", []string{cellCtl}},
		{"open", "central-view-system", "ConfigMap", "cell-registry", []string{mgmtdUser}},
		{"open", "observability-system", "ConfigMap", "cell-registry", []string{mgmtdUser}},
		{"open", "mesh-view-system", "ConfigMap", "cell-registry", []string{mgmtdUser}},
		{"open", "mgmt-system", "ConfigMap", "mgmt-signing-pub", []string{mgmtdUser}},
		{"open", "mgmt-system", "ConfigMap", "approvers", []string{mgmtdUser}},
		{"open", "mgmt-system", "ConfigMap", "keysets", []string{mgmtdUser}},
		{"open", "mgmt-system", "ConfigMap", "operator-pub", nil},
		{"cp", "spire-system", "ConfigMap", "cell-records", []string{envdUser}},
		{"cell", "kube-system", "ConfigMap", "poc-provisioned", nil},
		{"cp", "observability-system", "ConfigMap", "peer-root", nil},
	}
	for _, c := range cases {
		t.Run(c.role+"/"+c.ns+"/"+c.name, func(t *testing.T) { checkCase(t, c) })
	}
}

func TestWritersHarnessOnlyPinsRefuseEveryAccount(t *testing.T) {
	cases := []writeCase{
		{"cell", "cell-identity-system", "ConfigMap", "approvers-pin", nil},
		{"cell", "cell-identity-system", "ConfigMap", "keysets-pin", nil},
		{"cell", "cell-identity-system", "ConfigMap", "mgmt-op-key", nil},
		{"open", "mgmt-system", "ConfigMap", "mgmt-intent", nil},
		{"open", "mgmt-system", "ConfigMap", "hostsvc-pin", nil},
		{"cp", "cell-controller-system", "ConfigMap", "hostsvc-pin", nil},
		{"cp", "cell-controller-system", "ConfigMap", "mgmt-spec-key", nil},
		{"open", "observability-system", "ConfigMap", "peer-root", nil},
		{"open", "observability-system", "ConfigMap", "registry-signer", nil},
		{"open", "observability-system", "ConfigMap", "spire-agent-telemetry-gateway", nil},
		{"open", "observability-system", "ConfigMap", "spire-trust-bundle-telemetry-gateway", nil},
		{"open", "mgmt-system", "ConfigMap", "operator-pub", nil},
		{"cp", "envd-system", "ConfigMap", "local-revocations", nil},
		{"cp", "envd-system", "ConfigMap", "recovery-pin", nil},
		{"cp", "envd-system", "ConfigMap", "mgmt-spec-key", nil},
		{"cp", "gateway-system", "ConfigMap", "mgmt-spec-key", nil},
	}
	for _, c := range cases {
		t.Run(c.role+"/"+c.ns+"/"+c.name, func(t *testing.T) { checkCase(t, c) })
	}
}

func TestWritersCoverSecrets(t *testing.T) {
	var cases []writeCase
	for _, n := range []string{"argocd-agent-ca", "argocd-agent-jwt", "argocd-agent-resource-proxy-tls", "argocd-secret", "cluster-dev-dev-cell-1", "cluster-dev-dev-cell-2"} {
		cases = append(cases, writeCase{"open", "central-view-system", "Secret", n, []string{viewkeysUser}})
	}
	cases = append(cases,
		writeCase{"open", "central-view-system", "Secret", "argocd-redis", []string{"system:serviceaccount:central-view-system:argocd-redis"}},
		writeCase{"open", "argocd", "Secret", "argocd-redis", []string{"system:serviceaccount:argocd:argocd-redis"}},
		writeCase{"cell", "argocd", "Secret", "argocd-redis", []string{"system:serviceaccount:argocd:argocd-redis"}},
		writeCase{"cp", "argocd", "Secret", "argocd-redis", []string{"system:serviceaccount:argocd:argocd-redis"}},
		writeCase{"open", "observability-system", "Secret", "grafana-admin", []string{extSecrets}},
		writeCase{"cp", "spire-system", "Secret", "spire-upstream", []string{extSecrets}},
		writeCase{"cp", "spire-system", "Secret", "spire-datastore", []string{extSecrets}},
		writeCase{"cp", "spire-system", "Secret", "poc-secrets-token", nil},
	)
	for _, c := range cases {
		t.Run(c.role+"/"+c.ns+"/"+c.name, func(t *testing.T) { checkCase(t, c) })
	}
	t.Run("viewkeys writes exactly six Secrets", func(t *testing.T) {
		w := writersOf(t, "open")
		n := 0
		for k, users := range w.objects {
			if slices.Contains(users, viewkeysUser) {
				n++
				if !strings.HasPrefix(k, "central-view-system/Secret/") {
					t.Errorf("viewkeys writes %s", k)
				}
			}
		}
		if n != 6 {
			t.Errorf("viewkeys writes %d objects, want 6", n)
		}
	})
}

func TestWritersSharedNamespacesByObject(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		w := writersOf(t, role)
		for _, ns := range []string{"spire-system", "argocd", "observability-system", "kube-system"} {
			if slices.Contains(w.namespaces, ns) {
				t.Errorf("role %s: shared namespace %s is guarded as a whole", role, ns)
			}
			if _, ok := w.nsUsers[ns]; ok {
				t.Errorf("role %s: shared namespace %s has namespace writers", role, ns)
			}
		}
		for _, other := range []string{"ConfigMap/lgtm-grafana", "ConfigMap/collector-config", "Secret/unlisted"} {
			for _, ns := range []string{"spire-system", "argocd", "observability-system"} {
				kind, name, _ := strings.Cut(other, "/")
				if w.guarded(ns, kind, name) {
					t.Errorf("role %s: %s/%s is guarded", role, ns, other)
				}
			}
		}
	}
	w := writersOf(t, RoleCP)
	if w.guarded("spire-system", "ConfigMap", "other") || !w.guarded("spire-system", "ConfigMap", "attest-hints") {
		t.Errorf("spire-system guards the wrong objects: %v", w.keys)
	}
	if w.admits("UPDATE", spireServer, "spire-system", "ConfigMap", "cell-records") {
		t.Error("spire-server writes cell-records")
	}
}

var fieldManagers = []struct {
	manager string
	writeCase
}{
	{"kubectl-create", writeCase{"cell", "cell-ops-system", "ConfigMap", "bundle-state", []string{celldUser}}},
	{"operator", writeCase{"cp", "envd-system", "ConfigMap", "local-revocations", nil}},
	{"operator", writeCase{"open", "mgmt-system", "ConfigMap", "operator-pub", nil}},
	{"harness-floor", writeCase{"cell", "cell-ops-system", "ConfigMap", "approval-state", []string{celldUser}}},
	{"secrets-connect", writeCase{"cp", "spire-system", "Secret", "poc-secrets-token", nil}},
	{"hostsvc", writeCase{"cell", "kube-system", "ConfigMap", "poc-provisioned", nil}},
	{"kubectl-patch", writeCase{"open", "observability-system", "Secret", "grafana-admin", []string{extSecrets}}},
	{"kubectl-rollout", writeCase{"cell", "cell-identity-system", "ConfigMap", "spire-trust-bundle", []string{celldUser}}},
}

func TestWritersFieldManagersAreHarness(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if r.Harness.User != harnessName {
		t.Fatalf("harness user = %s", r.Harness.User)
	}
	for _, fm := range fieldManagers {
		t.Run(fm.manager+"/"+fm.role+"/"+fm.ns+"/"+fm.name, func(t *testing.T) {
			p := renderTest(t, fm.role, false)["ValidatingAdmissionPolicy/harness-writers"]
			for _, e := range p.allExpressions() {
				if strings.Contains(e, fm.manager) {
					t.Errorf("the policy names the field manager %s: %s", fm.manager, e)
				}
			}
			if !strings.HasPrefix(validationOf(t, p, "harness-writers:"), "variables.harness || ") {
				t.Error("the harness term is not the first term of the validation")
			}
			if got := p.variable(t, "harness"); got != HarnessExpr(r) {
				t.Errorf("harness = %s", got)
			}
			w := writersOf(t, fm.role)
			if !w.guarded(fm.ns, fm.kind, fm.name) {
				t.Fatalf("%s/%s is not guarded, so the harness is not what admits it", fm.ns, fm.name)
			}
			for _, name := range []string{fm.manager, harnessName} {
				if w.admits("UPDATE", name, fm.ns, fm.kind, fm.name) {
					t.Errorf("the non-harness check admits %s", name)
				}
			}
			for _, users := range w.objects {
				if slices.Contains(users, harnessName) {
					t.Error("an object entry names the harness user")
				}
			}
		})
	}
}

func TestWritersClusterControllers(t *testing.T) {
	const (
		rootCA = "system:serviceaccount:kube-system:root-ca-cert-publisher"
		istiod = "system:serviceaccount:istio-system:istiod"
		gc     = "system:serviceaccount:kube-system:generic-garbage-collector"
		nsCtl  = "system:serviceaccount:kube-system:namespace-controller"
	)
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		w := writersOf(t, role)
		pol := renderTest(t, role, false)["ValidatingAdmissionPolicy/harness-writers"]
		if got, want := pol.variable(t, "systemWriter"), "variables.systemKey in variables.systemUsers && request.userInfo.username in variables.systemUsers[variables.systemKey]"; got != want {
			t.Errorf("%s: systemWriter = %s, want %s", role, got, want)
		}
		for _, ns := range w.namespaces {
			for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
				for _, name := range []string{"istio-ca-root-cert", "istio-ca-crl"} {
					if !w.admits(op, istiod, ns, "ConfigMap", name) {
						t.Errorf("%s: istiod %s on %s/%s refused", role, op, ns, name)
					}
					if w.admits(op, rootCA, ns, "ConfigMap", name) {
						t.Errorf("%s: root-ca-cert-publisher writes %s", role, name)
					}
				}
				if !w.admits(op, rootCA, ns, "ConfigMap", "kube-root-ca.crt") || w.admits(op, istiod, ns, "ConfigMap", "kube-root-ca.crt") {
					t.Errorf("%s: kube-root-ca.crt in %s is not for root-ca-cert-publisher only", role, ns)
				}
				for _, name := range []string{"other", "spire-trust-bundle", "bundle-state"} {
					for _, kind := range []string{"ConfigMap", "Secret"} {
						if w.admits(op, istiod, ns, kind, name) || w.admits(op, rootCA, ns, kind, name) {
							t.Errorf("%s: a cluster controller writes %s/%s in %s", role, kind, name, ns)
						}
					}
				}
				if w.admits(op, istiod, ns, "Secret", "istio-ca-crl") || w.admits(op, istiod, ns, "Secret", "istio-ca-root-cert") {
					t.Errorf("%s: istiod writes a Secret in %s", role, ns)
				}
				for _, del := range []string{gc, nsCtl} {
					want := op == "DELETE"
					for _, kind := range []string{"ConfigMap", "Secret"} {
						if got := w.admits(op, del, ns, kind, "any-name"); got != want {
							t.Errorf("%s: %s %s with a content change on %s/%s = %v, want %v", role, del, op, ns, kind, got, want)
						}
						wantMeta := op != "CREATE" && (op == "DELETE" || del == gc)
						if got := w.admitsMetadataOnly(op, del, ns, kind, "any-name"); got != wantMeta {
							t.Errorf("%s: %s %s metadata-only on %s/%s = %v, want %v", role, del, op, ns, kind, got, wantMeta)
						}
					}
				}
			}
		}
		if got, want := pol.variable(t, "deleter"), "request.operation == 'DELETE' && request.userInfo.username in ['"+gc+"', '"+nsCtl+"']"; got != want {
			t.Errorf("%s: deleter = %s, want %s", role, got, want)
		}
		if len(w.deleters) != 2 || !slices.Contains(w.deleters, gc) || !slices.Contains(w.deleters, nsCtl) {
			t.Errorf("%s: deleters = %v", role, w.deleters)
		}
	}
}

func TestWritersAttestHintsTwoWriters(t *testing.T) {
	w := writersOf(t, RoleCP)
	got := w.objects["spire-system/ConfigMap/attest-hints"]
	if !slices.Equal(got, []string{envdUser, spireServer}) {
		t.Fatalf("attest-hints writers = %v", got)
	}
	checkCase(t, writeCase{"cp", "spire-system", "ConfigMap", "attest-hints", []string{envdUser, spireServer}})
	if w.admits("UPDATE", spireServer, "spire-system", "ConfigMap", "cell-records") {
		t.Error("spire-server writes cell-records")
	}
}

func TestWritersOwnAccounts(t *testing.T) {
	cases := []struct {
		role, user, ns, kind, name string
		want                       bool
	}{
		{"cell", celldUser, "cell-ops-system", "ConfigMap", "approval-state", true},
		{"cell", celldUser, "cell-identity-system", "ConfigMap", "spire-trust-bundle", true},
		{"cell", celldUser, "argocd", "ConfigMap", "spire-trust-bundle-argocd-agent", true},
		{"cell", celldUser, "argocd", "ConfigMap", "spire-agent-argocd-agent", false},
		{"cell", celldUser, "argocd", "ConfigMap", "mgmt-root", false},
		{"cell", celldUser, "cell-identity-system", "ConfigMap", "approvers-pin", false},
		{"cell", celldUser, "cell-identity-system", "ConfigMap", "keysets-pin", false},
		{"cell", celldUser, "cell-identity-system", "ConfigMap", "mgmt-op-key", false},
		{"cell", celldUser, "mesh-view-system", "ConfigMap", "cell-registry", false},
		{"cp", envdUser, "envd-system", "ConfigMap", "bundle-state", true},
		{"cp", envdUser, "cell-controller-system", "ConfigMap", "cell-steps", true},
		{"cp", envdUser, "cell-controller-system", "ConfigMap", "step-status", false},
		{"cp", envdUser, "envd-system", "ConfigMap", "local-revocations", false},
		{"cp", envdUser, "envd-system", "ConfigMap", "recovery-pin", false},
		{"cp", cellCtl, "cell-controller-system", "ConfigMap", "step-status", true},
		{"cp", cellCtl, "cell-controller-system", "ConfigMap", "cell-steps", false},
		{"open", mgmtdUser, "mgmt-system", "ConfigMap", "keysets", true},
		{"open", mgmtdUser, "mgmt-system", "ConfigMap", "operator-pub", false},
		{"open", mgmtdUser, "mgmt-system", "ConfigMap", "mgmt-intent", false},
		{"open", mgmtdUser, "central-view-system", "Secret", "argocd-secret", false},
		{"open", viewkeysUser, "central-view-system", "Secret", "argocd-secret", true},
		{"open", viewkeysUser, "central-view-system", "Secret", "argocd-redis", false},
		{"open", viewkeysUser, "central-view-system", "ConfigMap", "cell-registry", false},
	}
	for _, tc := range cases {
		w := writersOf(t, tc.role)
		if got := w.admits("UPDATE", tc.user, tc.ns, tc.kind, tc.name); got != tc.want {
			t.Errorf("%s: %s on %s/%s/%s = %v, want %v", tc.role, tc.user, tc.ns, tc.kind, tc.name, got, tc.want)
		}
	}
}

func TestWritersMatchConstraints(t *testing.T) {
	p := policyOf(t, "harness-writers")
	for _, res := range []string{"configmaps", "secrets"} {
		for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
			if !p.covers(op, "", res) {
				t.Errorf("no rule covers %s of %s", op, res)
			}
		}
	}
	if p.covers("CONNECT", "", "configmaps") || p.covers("UPDATE", "apps", "deployments") {
		t.Error("the policy matches more than ConfigMaps and Secrets")
	}
	if p.Spec.FailurePolicy != "Fail" {
		t.Errorf("failurePolicy = %s", p.Spec.FailurePolicy)
	}
}

func TestWritersEveryRoleRenders(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		docs := renderTest(t, role, false)
		if _, ok := docs["ValidatingAdmissionPolicy/harness-writers"]; !ok {
			t.Errorf("role %s: no policy", role)
		}
		b, ok := docs["ValidatingAdmissionPolicyBinding/harness-writers"]
		if !ok || b.Metadata.Labels[harnessLabelKey] != harnessLabelValue {
			t.Errorf("role %s: binding %v", role, ok)
		}
	}
}

// A DELETE COLLECTION request has an empty request.name and a null object. The name of each item comes from oldObject.
func TestWritersDeleteNamesFromOldObject(t *testing.T) {
	argocdCtl := "system:serviceaccount:argocd:argocd-application-controller"
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		p := renderTest(t, role, false)["ValidatingAdmissionPolicy/harness-writers"]
		for _, e := range []string{p.Spec.MatchConditions[0].Expression, p.variable(t, "objectKey"), p.variable(t, "systemKey")} {
			if !strings.Contains(e, deleteNameExpr) || requestName.MatchString(e) {
				t.Errorf("role %s: %s does not read the name through oldObject on DELETE", role, e)
			}
		}
		if !strings.Contains(p.variable(t, "objectKey"), "(request.operation == 'DELETE' ? oldObject.metadata.namespace : object.metadata.namespace)") {
			t.Errorf("role %s: objectKey reads no namespace from oldObject", role)
		}
	}
	for _, c := range []struct{ role, ns, kind, name string }{
		{"cell", "argocd", "ConfigMap", "mgmt-root"},
		{"cell", "kube-system", "ConfigMap", "poc-provisioned"},
		{"cp", "spire-system", "ConfigMap", "attest-hints"},
		{"cp", "spire-system", "Secret", "spire-upstream"},
		{"cp", "spire-system", "Secret", "spire-datastore"},
		{"open", "observability-system", "Secret", "grafana-admin"},
		{"open", "observability-system", "ConfigMap", "registry-signer"},
	} {
		w := writersOf(t, c.role)
		if !w.guarded(c.ns, c.kind, c.name) {
			t.Errorf("%s/%s/%s is not guarded for the name of oldObject", c.ns, c.kind, c.name)
		}
		if w.admits("DELETE", argocdCtl, c.ns, c.kind, c.name) || w.admits("DELETE", stranger, c.ns, c.kind, c.name) {
			t.Errorf("%s/%s/%s: a DELETE by a user outside the entry is admitted", c.ns, c.kind, c.name)
		}
	}
}

func TestWritersGarbageCollectorMetadataOnly(t *testing.T) {
	p := policyOf(t, "harness-writers")
	e := p.variable(t, "metadataOnly")
	if !strings.HasPrefix(e, "request.operation == 'UPDATE' && request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector' && ") {
		t.Errorf("metadataOnly = %s", e)
	}
	for _, f := range []string{"data", "binaryData", "stringData", "type", "metadata.labels", "metadata.annotations", "immutable"} {
		term := "(has(object." + f + ") == has(oldObject." + f + ") && (!has(object." + f + ") || object." + f + " == oldObject." + f + "))"
		if strings.Count(e, term) != 1 {
			t.Errorf("metadataOnly lacks the unchanged term of %s: %s", f, e)
		}
	}
	for _, op := range []string{"CREATE", "DELETE"} {
		if strings.Contains(e, "'"+op+"'") {
			t.Errorf("metadataOnly names %s: %s", op, e)
		}
	}
}
