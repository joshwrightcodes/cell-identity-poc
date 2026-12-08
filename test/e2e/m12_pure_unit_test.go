package e2e

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// defaultDenyPolicy returns the NetworkPolicy that namespace-default-deny requires: every pod, both policy types, no rule.
func defaultDenyPolicy(ns string) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "default-deny", "namespace": ns},
		"spec": map[string]any{
			"podSelector": map[string]any{},
			"policyTypes": []string{"Ingress", "Egress"},
		},
	}
}

// openPolicy returns the NetworkPolicy e2e-open, which allows all ingress and egress of a namespace.
func openPolicy(ns string) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "e2e-open", "namespace": ns},
		"spec": map[string]any{
			"podSelector": map[string]any{},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     []any{map[string]any{}},
			"egress":      []any{map[string]any{}},
		},
	}
}

// egressPolicy returns a NetworkPolicy with egress rules for every pod of a namespace.
func egressPolicy(ns, name string, rules []map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"spec": map[string]any{
			"podSelector": map[string]any{},
			"policyTypes": []string{"Egress"},
			"egress":      rules,
		},
	}
}

// dnsEgressRule allows DNS, port 53 over TCP and UDP, to CoreDNS in kube-system.
func dnsEgressRule() map[string]any {
	return map[string]any{
		"to": []any{map[string]any{
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "kube-system"}},
			"podSelector":       map[string]any{"matchLabels": map[string]any{"k8s-app": "kube-dns"}},
		}},
		"ports": []any{
			map[string]any{"protocol": "UDP", "port": 53},
			map[string]any{"protocol": "TCP", "port": 53},
		},
	}
}

// asUser returns the kubectl flags that impersonate user.
func asUser(user string) []string { return []string{"--as", user} }

// tempRoleObjects returns the Role and the RoleBinding of tempRole.
func tempRoleObjects(ns, account, name string, rules []map[string]any) (role, binding map[string]any) {
	role = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"rules":    rules,
	}
	binding = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": account, "namespace": ns}},
	}
	return role, binding
}

// The line formats of the breadcrumbs build/gate/m12-*, which gate-m12-repair.sh reads.
// A field holds no white space.
func m12Line(fields ...string) string {
	for _, f := range fields {
		if f == "" || strings.ContainsAny(f, " \t\n") {
			panic(fmt.Sprintf("breadcrumb field %q is empty or holds white space", f))
		}
	}
	return strings.Join(fields, " ")
}

// m12RolesLine is a line of m12-roles: <cluster> <namespace> <kind> <name>.
func m12RolesLine(cluster, ns, kind, name string) string { return m12Line(cluster, ns, kind, name) }

// m12WarnLine is a line of m12-warn: <cluster>.
func m12WarnLine(cluster string) string { return m12Line(cluster) }

// m12KmsdLine is a line of m12-kmsd: stopped <UTC>.
func m12KmsdLine(at time.Time) string { return m12Line("stopped", at.UTC().Format(time.RFC3339)) }

// m12RotationLine is a line of m12-rotation: <cluster> <phase> <old key_id> <new key_id>.
func m12RotationLine(cluster, phase, oldKeyID, newKeyID string) string {
	return m12Line(cluster, phase, oldKeyID, newKeyID)
}

// m12SetsLine is a line of m12-sets: <cluster> <last good root digest>.
func m12SetsLine(cluster, digest string) string { return m12Line(cluster, digest) }

var namespaceKindText = regexp.MustCompile(`(?m)kind:\s*Namespace\b|"kind":\s*"Namespace"`)

// namespaceCreatesWithoutDeny scans dir and returns each place that makes a namespace without
// default-deny: a Go function with a Namespace manifest that never calls ensureDefaultDeny, and
// a manifest text that holds a Namespace and no NetworkPolicy default-deny.
func namespaceCreatesWithoutDeny(t *testing.T, dir string) []string {
	t.Helper()
	var bad []string
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range paths {
		if strings.HasSuffix(path, "m12_pure_unit_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		src, _ := os.ReadFile(path)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			body := string(src[fset.Position(fn.Body.Pos()).Offset:fset.Position(fn.Body.End()).Offset])
			if namespaceKindText.MatchString(body) && !strings.Contains(body, "ensureDefaultDeny(") {
				bad = append(bad, fmt.Sprintf("%s: func %s", filepath.Base(path), fn.Name.Name))
			}
		}
		// A package-level manifest text.
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok == token.FUNC {
				continue
			}
			text := string(src[fset.Position(gen.Pos()).Offset:fset.Position(gen.End()).Offset])
			if namespaceKindText.MatchString(text) && !hasDefaultDenyText(text) {
				bad = append(bad, fmt.Sprintf("%s: declaration at line %d", filepath.Base(path), fset.Position(gen.Pos()).Line))
			}
		}
	}
	yamls, _ := filepath.Glob(filepath.Join(dir, "testdata", "*.yaml"))
	for _, path := range yamls {
		b, _ := os.ReadFile(path)
		if namespaceKindText.Match(b) && !hasDefaultDenyText(string(b)) {
			bad = append(bad, filepath.Base(path))
		}
	}
	slices.Sort(bad)
	return bad
}

func hasDefaultDenyText(text string) bool {
	return regexp.MustCompile(`kind:\s*NetworkPolicy`).MatchString(text) && regexp.MustCompile(`name:\s*default-deny\b`).MatchString(text)
}

func TestEveryNamespaceHelperAddsDefaultDeny(t *testing.T) {
	if bad := namespaceCreatesWithoutDeny(t, "."); len(bad) != 0 {
		t.Errorf("these namespace creates add no default-deny NetworkPolicy:\n%s", strings.Join(bad, "\n"))
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("good.go", "package e2e\nfunc good() { m := `{\"kind\": \"Namespace\"}`; _ = m; ensureDefaultDeny() }\n")
	write("bad.go", "package e2e\nfunc bad() { m := `{\"kind\": \"Namespace\"}`; _ = m }\n")
	write("badtext.go", "package e2e\nconst x = `kind: Namespace`\n")
	want := []string{"bad.go: func bad", "badtext.go: declaration at line 2"}
	if got := namespaceCreatesWithoutDeny(t, dir); !reflect.DeepEqual(got, want) {
		t.Errorf("the scan of a mutated copy gave %v, want %v", got, want)
	}
}

func TestDefaultDenyPolicyShape(t *testing.T) {
	p := defaultDenyPolicy("x")
	spec := p["spec"].(map[string]any)
	if p["metadata"].(map[string]any)["name"] != "default-deny" ||
		!reflect.DeepEqual(spec["podSelector"], map[string]any{}) ||
		!reflect.DeepEqual(spec["policyTypes"], []string{"Ingress", "Egress"}) || len(spec) != 2 {
		t.Errorf("default-deny has the wrong shape: %v", p)
	}
}

// TestOpenEgressHelpersNamed pins which helpers pass openEgress: the callers of createNamespaceWith,
// and the one call of ensureDefaultDeny that forwards it.
func TestOpenEgressHelpersNamed(t *testing.T) {
	callers := map[string][]string{}
	call := regexp.MustCompile(`createNamespaceWith\(t, [^)]*, (true|false)\)`)
	fset := token.NewFileSet()
	paths, _ := filepath.Glob("*.go")
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		src, _ := os.ReadFile(path)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "createNamespaceWith" {
				continue
			}
			body := string(src[fset.Position(fn.Body.Pos()).Offset:fset.Position(fn.Body.End()).Offset])
			for _, m := range call.FindAllStringSubmatch(body, -1) {
				callers[m[1]] = append(callers[m[1]], fn.Name.Name)
			}
		}
	}
	want := map[string][]string{"true": {"createNamespaceAt"}, "false": {"m12Namespace"}}
	if !reflect.DeepEqual(callers, want) {
		t.Errorf("callers of createNamespaceWith by openEgress: %v, want %v", callers, want)
	}
	src, _ := os.ReadFile("helpers_test.go")
	if n := strings.Count(string(src), "ensureDefaultDeny(t, cluster, ns, openEgress)"); n != 1 {
		t.Errorf("createNamespaceWith forwards openEgress %d times, want 1", n)
	}
	if open := openPolicy("x")["spec"].(map[string]any); len(open["egress"].([]any)) != 1 || len(open["ingress"].([]any)) != 1 {
		t.Errorf("e2e-open does not allow all traffic: %v", open)
	}
	rule := dnsEgressRule()
	if ports := rule["ports"].([]any); len(ports) != 2 {
		t.Errorf("the DNS rule holds %d ports, want TCP and UDP 53", len(ports))
	}
}

func TestDryRunArgs(t *testing.T) {
	if got := asUser("poc:harness"); !reflect.DeepEqual(got, []string{"--as", "poc:harness"}) {
		t.Errorf("asUser gave %v", got)
	}
	role, binding := tempRoleObjects("ns", "sa", "m12-temp-sa", []map[string]any{{"verbs": []string{"get"}}})
	if role["kind"] != "Role" || binding["kind"] != "RoleBinding" {
		t.Errorf("tempRoleObjects gave %v and %v", role, binding)
	}
	subject := binding["subjects"].([]any)[0].(map[string]any)
	if subject["name"] != "sa" || subject["namespace"] != "ns" {
		t.Errorf("the binding subject is %v", subject)
	}
}

func TestM12BreadcrumbFormats(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for got, want := range map[string]string{
		m12RolesLine("dev-cp", "m12-probe-ab", "role", "m12-temp-sa"): "dev-cp m12-probe-ab role m12-temp-sa",
		m12WarnLine("dev-cell-1"):                                     "dev-cell-1",
		m12KmsdLine(at):                                               "stopped 2026-12-08T10:00:00Z",
		m12RotationLine("dev-cp", "mid", "k1", "k2"):                  "dev-cp mid k1 k2",
		m12SetsLine("dev-cp", "sha256:abc"):                           "dev-cp sha256:abc",
	} {
		if got != want {
			t.Errorf("line %q, want %q", got, want)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("a field with white space gave no panic")
		}
	}()
	m12WarnLine("a b")
}

func TestM12BreadcrumbMarkRoundTrip(t *testing.T) {
	t.Setenv("POC_BUILD_ROOT", t.TempDir())
	line := m12RolesLine("dev-cp", "ns", "role", "r")
	if !m10Mark(t, "m12-roles", line) {
		t.Fatal("the mark did not add the line")
	}
	b, _ := os.ReadFile(m10GateFile("m12-roles"))
	if string(b) != line+"\n" {
		t.Errorf("the file holds %q", b)
	}
	m10Unmark(t, "m12-roles", line)
	if _, err := os.Stat(m10GateFile("m12-roles")); !os.IsNotExist(err) {
		t.Errorf("the file stays: %v", err)
	}
}
