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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
)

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

// asUser returns the kubectl flags that impersonate user, with one --as-group for each group.
func asUser(user string, groups ...string) []string {
	flags := []string{"--as", user}
	for _, g := range groups {
		flags = append(flags, "--as-group", g)
	}
	return flags
}

// tempRoleObjects returns the Role in ns and the RoleBinding to the account of subjectNs, as tempRole makes them.
func tempRoleObjects(ns, subjectNs, account, name string, rules []map[string]any) (role, binding map[string]any) {
	role = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"rules":    rules,
	}
	binding = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": account, "namespace": subjectNs}},
	}
	return role, binding
}

// clusterRoleObjects returns the ClusterRole and the ClusterRoleBinding of tempClusterRole.
func clusterRoleObjects(subjectNs, account, name string, rules []map[string]any) (role, binding map[string]any) {
	role = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": name},
		"rules":    rules,
	}
	binding = map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": name},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": account, "namespace": subjectNs}},
	}
	return role, binding
}

// m12Request is one HTTP request that a probe pod sends to the API server.
type m12Request struct {
	method, path, contentType, body string
	headers                         []string
}

func curlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// m12CurlConfig returns the curl config of a request. The config goes to curl on standard input, so no token reaches an argument list.
func m12CurlConfig(r m12Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "url = %s\nrequest = %s\n", curlQuote("https://kubernetes.default.svc"+r.path), curlQuote(r.method))
	if r.contentType != "" {
		fmt.Fprintf(&b, "header = %s\n", curlQuote("Content-Type: "+r.contentType))
	}
	for _, h := range r.headers {
		fmt.Fprintf(&b, "header = %s\n", curlQuote(h))
	}
	if r.body != "" {
		fmt.Fprintf(&b, "data-binary = %s\n", curlQuote(r.body))
	}
	return b.String()
}

// m12ParseReply turns the output of curl with -w '\n%{http_code}' into an error: nil for a 2xx status, else the status and the body.
func m12ParseReply(out string) error {
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return fmt.Errorf("no status line in the reply %q", out)
	}
	code, body := strings.TrimSpace(out[i+1:]), out[:i]
	if strings.HasPrefix(code, "2") {
		return nil
	}
	return fmt.Errorf("status %s: %s", code, body)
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

var (
	namespaceKindText = regexp.MustCompile(`(?m)kind:\s*["']?Namespace\b|"kind":\s*"Namespace"`)
	createNamespaceRE = regexp.MustCompile(`\bcreate\s+(namespace|ns)\b`)
	yamlNameRE        = regexp.MustCompile(`name:\s*["']?([A-Za-z0-9.-]+)`)
	yamlNamespaceRE   = regexp.MustCompile(`namespace:\s*["']?([A-Za-z0-9.-]+)`)
	docSplitRE        = regexp.MustCompile(`(?m)^---\s*$`)
)

// textCreatesNamespace reports whether a manifest or command text makes a namespace, and whether the text itself
// pairs every YAML Namespace with a NetworkPolicy default-deny of the same name.
func textCreatesNamespace(text string) (creates, covered bool) {
	if strings.Contains(text, "CreateNamespace=true") || (createNamespaceRE.MatchString(text) && !strings.Contains(text, "--dry-run")) {
		return true, false
	}
	if !namespaceKindText.MatchString(text) {
		return false, false
	}
	var namespaces []string
	denied := map[string]bool{}
	for _, doc := range docSplitRE.Split(text, -1) {
		switch {
		case regexp.MustCompile(`(?m)kind:\s*["']?Namespace\b`).MatchString(doc):
			if m := yamlNameRE.FindStringSubmatch(doc); m != nil {
				namespaces = append(namespaces, m[1])
			} else {
				namespaces = append(namespaces, "")
			}
		case regexp.MustCompile(`(?m)kind:\s*["']?NetworkPolicy\b`).MatchString(doc) && regexp.MustCompile(`name:\s*["']?default-deny\b`).MatchString(doc):
			if m := yamlNamespaceRE.FindStringSubmatch(doc); m != nil {
				denied[m[1]] = true
			}
		default:
			if namespaceKindText.MatchString(doc) {
				namespaces = append(namespaces, "")
			}
		}
	}
	for _, ns := range namespaces {
		if ns == "" || !denied[ns] {
			return true, false
		}
	}
	return true, len(namespaces) > 0
}

// namespaceCreatesWithoutDeny scans the Go files and the testdata files of dir for namespace creates that
// neither call ensureDefaultDeny nor carry a default-deny NetworkPolicy for the same namespace.
// It reads string literals and calls, not comments.
func namespaceCreatesWithoutDeny(t *testing.T, dir string) []string {
	t.Helper()
	var bad []string
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range paths {
		if base := filepath.Base(path); base == "m12_pure_unit_test.go" || base == "m12_store_pure_test.go" {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			creates, covered, calls := false, true, false
			var lits []string
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind == token.STRING {
						if s, err := strconv.Unquote(n.Value); err == nil {
							lits = append(lits, s)
							c, cov := textCreatesNamespace(s)
							creates = creates || c
							if c && !cov {
								covered = false
							}
						}
					}
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "ensureDefaultDeny" {
						calls = true
					}
					if argsCreateNamespace(n) {
						creates, covered = true, false
					}
				}
				return true
			})
			if creates && !covered && !calls {
				name := "declaration"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = "func " + fn.Name.Name
				}
				bad = append(bad, fmt.Sprintf("%s: %s at line %d", filepath.Base(path), name, fset.Position(decl.Pos()).Line))
			}
		}
	}
	_ = filepath.WalkDir(filepath.Join(dir, "testdata"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(path)
		if creates, covered := textCreatesNamespace(string(b)); creates && !covered {
			bad = append(bad, strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(dir)+"/"))
		}
		return nil
	})
	slices.Sort(bad)
	return bad
}

// argsCreateNamespace reports whether a call has the literal arguments "create", then "namespace" or "ns", and no --dry-run flag.
func argsCreateNamespace(c *ast.CallExpr) bool {
	var args []string
	for _, a := range c.Args {
		if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)
			args = append(args, s)
		} else {
			args = append(args, "\x00")
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--dry-run") {
			return false
		}
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "create" && (args[i+1] == "namespace" || args[i+1] == "ns") {
			return true
		}
	}
	return false
}

func TestEveryNamespaceHelperAddsDefaultDeny(t *testing.T) {
	if bad := namespaceCreatesWithoutDeny(t, "."); len(bad) != 0 {
		t.Errorf("these namespace creates add no default-deny NetworkPolicy:\n%s", strings.Join(bad, "\n"))
	}
	dir := t.TempDir()
	write := func(name, body string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	denyDoc := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny\n  namespace: %s\n"
	nsDoc := "kind: Namespace\nmetadata:\n  name: %s\n"
	write("good.go", "package e2e\nfunc good() { m := `{\"kind\": \"Namespace\"}`; _ = m; ensureDefaultDeny() }\n")
	write("comment.go", "package e2e\n// kind: Namespace\nfunc comment() {}\n")
	write("dry.go", "package e2e\nfunc dry() { f(\"create\", \"namespace\", \"x\", \"--dry-run=server\") }\n")
	write("bad.go", "package e2e\nfunc bad() { m := `{\"kind\": \"Namespace\"}`; _ = m }\n")
	write("escaped.go", "package e2e\nfunc escaped() { m := \"{\\\"kind\\\": \\\"Namespace\\\"}\"; _ = m }\n")
	write("badtext.go", "package e2e\nconst x = `kind: Namespace`\n")
	write("quoted.go", "package e2e\nconst x = `kind: \"Namespace\"`\n")
	write("args.go", "package e2e\nfunc args() { kubectl(t, c, \"\", \"create\", \"namespace\", \"x\") }\n")
	write("argsns.go", "package e2e\nfunc argsns() { kubectl(t, c, \"\", \"create\", \"ns\", \"x\") }\n")
	write("cmd.go", "package e2e\nfunc cmd() { sh(\"kubectl create namespace x\") }\n")
	write("argo.go", "package e2e\nfunc argo() { f(\"CreateNamespace=true\") }\n")
	write("goodtext.go", "package e2e\nconst x = `"+fmt.Sprintf(nsDoc, "a")+"---\n"+fmt.Sprintf(denyDoc, "a")+"`\n")
	write("othertext.go", "package e2e\nconst x = `"+fmt.Sprintf(nsDoc, "a")+"---\n"+fmt.Sprintf(denyDoc, "b")+"`\n")
	write("testdata/deep/ns.yml", fmt.Sprintf(nsDoc, "a"))
	write("testdata/deep/ns.json", `{"kind": "Namespace"}`)
	write("testdata/ok.yaml", fmt.Sprintf(nsDoc, "a")+"---\n"+fmt.Sprintf(denyDoc, "a"))
	want := []string{
		"argo.go: func argo at line 2", "args.go: func args at line 2", "argsns.go: func argsns at line 2",
		"bad.go: func bad at line 2", "badtext.go: declaration at line 2", "cmd.go: func cmd at line 2",
		"escaped.go: func escaped at line 2", "othertext.go: declaration at line 2", "quoted.go: declaration at line 2",
		"testdata/deep/ns.json", "testdata/deep/ns.yml",
	}
	if got := namespaceCreatesWithoutDeny(t, dir); !reflect.DeepEqual(got, want) {
		t.Errorf("the scan of a mutated copy gave\n%v\nwant\n%v", got, want)
	}
}

func TestDefaultDenyPolicyIsShared(t *testing.T) {
	p := admission.DefaultDenyNetworkPolicy("x")
	if p["metadata"].(map[string]any)["namespace"] != "x" || p["metadata"].(map[string]any)["name"] != "default-deny" {
		t.Errorf("the shared default-deny holds %v", p["metadata"])
	}
	src, _ := os.ReadFile("m12_helpers_test.go")
	if !strings.Contains(string(src), "admission.DefaultDenyNetworkPolicy(ns)") {
		t.Error("ensureDefaultDeny does not use admission.DefaultDenyNetworkPolicy")
	}
}

// TestOpenEgressHelpersNamed pins every caller of createNamespaceWith by its openEgress value, and the one call
// of ensureDefaultDeny that forwards it. A caller with false owns the policies that prove its refusal.
func TestOpenEgressHelpersNamed(t *testing.T) {
	callers := map[string][]string{}
	fset := token.NewFileSet()
	paths, _ := filepath.Glob("*.go")
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "createNamespaceWith" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "createNamespaceWith" {
					last := c.Args[len(c.Args)-1]
					v := "other"
					if lid, ok := last.(*ast.Ident); ok {
						v = lid.Name
					}
					callers[v] = append(callers[v], fn.Name.Name)
				}
				return true
			})
		}
	}
	for _, v := range callers {
		slices.Sort(v)
	}
	want := map[string][]string{"true": {"createNamespaceAt"}, "false": {"m12Namespace", "m13Namespace", "m7NamespaceDenied"}}
	if !reflect.DeepEqual(callers, want) {
		t.Errorf("callers of createNamespaceWith by openEgress: %v, want %v", callers, want)
	}
	src, _ := os.ReadFile("helpers_test.go")
	if n := strings.Count(string(src), "ensureDefaultDeny(t, cluster, ns, openEgress)"); n != 1 {
		t.Errorf("createNamespaceWith forwards openEgress %d times, want 1", n)
	}
	scan, _ := os.ReadFile("m7_scan_test.go")
	if !strings.Contains(string(scan), "ns := m7NamespaceDenied(t, cell)\n\tif _, err := kubectl(t, cell, celldRBAC(ns)") {
		t.Error("TestM7PolicyWindow does not make its policy namespace with m7NamespaceDenied")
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
	if got := asUser("u", "g1", "g2"); !reflect.DeepEqual(got, []string{"--as", "u", "--as-group", "g1", "--as-group", "g2"}) {
		t.Errorf("asUser with groups gave %v", got)
	}
	role, binding := tempRoleObjects("ns", "subject-ns", "sa", "m12-temp-sa", []map[string]any{{"verbs": []string{"get"}}})
	if role["kind"] != "Role" || binding["kind"] != "RoleBinding" {
		t.Errorf("tempRoleObjects gave %v and %v", role, binding)
	}
	subject := binding["subjects"].([]any)[0].(map[string]any)
	if subject["name"] != "sa" || subject["namespace"] != "subject-ns" {
		t.Errorf("the binding subject is %v", subject)
	}
	if role["metadata"].(map[string]any)["namespace"] != "ns" || binding["metadata"].(map[string]any)["namespace"] != "ns" {
		t.Errorf("the Role and its binding are not in ns: %v and %v", role, binding)
	}
	crole, cbinding := clusterRoleObjects("subject-ns", "sa", "m12-temp-sa", []map[string]any{{"verbs": []string{"get"}}})
	if crole["kind"] != "ClusterRole" || cbinding["kind"] != "ClusterRoleBinding" || cbinding["roleRef"].(map[string]any)["kind"] != "ClusterRole" {
		t.Errorf("clusterRoleObjects gave %v and %v", crole, cbinding)
	}
	if subject := cbinding["subjects"].([]any)[0].(map[string]any); subject["namespace"] != "subject-ns" {
		t.Errorf("the cluster binding subject is %v", subject)
	}
}

func TestM12CurlConfig(t *testing.T) {
	got := m12CurlConfig(m12Request{method: "POST", path: "/api/v1/x", contentType: "application/json", body: `{"a":"b\c"}`, headers: []string{"Authorization: Bearer t"}})
	want := `url = "https://kubernetes.default.svc/api/v1/x"` + "\n" +
		`request = "POST"` + "\n" +
		`header = "Content-Type: application/json"` + "\n" +
		`header = "Authorization: Bearer t"` + "\n" +
		`data-binary = "{\"a\":\"b\\c\"}"` + "\n"
	if got != want {
		t.Errorf("config\n%q\nwant\n%q", got, want)
	}
	if strings.Contains(m12CurlConfig(m12Request{method: "GET", path: "/p"}), "data-binary") {
		t.Error("a request with no body has a data-binary line")
	}
}

func TestM12ParseReply(t *testing.T) {
	if err := m12ParseReply("{}\n201"); err != nil {
		t.Errorf("a 201 reply gave %v", err)
	}
	err := m12ParseReply(`{"message":"denied"}` + "\n403\n")
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "denied") {
		t.Errorf("a 403 reply gave %v", err)
	}
	if m12ParseReply("") == nil {
		t.Error("an empty reply gave no error")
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
