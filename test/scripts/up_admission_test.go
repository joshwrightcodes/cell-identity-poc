package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// admissionRender is the stub render of the component admission: a policy and its binding, the staged binding with the label that the real
// render gives it, and a default-deny policy.
const admissionRender = `#!/usr/bin/env bash
echo "render admission" >>"$STUB_LOG"
cat <<'YAML'
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: identity-pods, labels: {cell.poc.internal/harness: admission}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: identity-pods, labels: {cell.poc.internal/harness: admission}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: namespace-default-deny, labels: {cell.poc.internal/harness: admission, cell.poc.internal/admission-stage: after-check}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: kube-system, labels: {cell.poc.internal/harness: admission}}
YAML
`

// admissionKubectl answers the reads of the two stages and keeps a copy of each applied file in $STUB_APPLIED. Every other call goes to the stub of
// linkRoot. STUB_NAMESPACES and STUB_POLICIES are the JSON lists of namespaces and NetworkPolicies, and the live list of bindings holds the staged one.
const admissionKubectl = `#!/usr/bin/env bash
case " $* " in
  *" apply "*" -f "*)
    n=$(( $(ls "$STUB_APPLIED" | wc -l) + 1 ))
    cp "${@: -1}" "$STUB_APPLIED/$n.yaml"
    echo "kubectl $*" >>"$STUB_LOG"
    echo "apply $n" >>"$STUB_LOG"
    exit 0 ;;
  *" get namespaces -o json "*) cat "$STUB_NAMESPACES"; exit 0 ;;
  *" get networkpolicies -A -o json "*) cat "$STUB_POLICIES"; exit 0 ;;
  *" get ValidatingAdmissionPolicyBinding -A -l cell.poc.internal/harness=admission -o json "*)
    echo '{"items":[{"metadata":{"name":"identity-pods"}},{"metadata":{"name":"namespace-default-deny"}}]}'; exit 0 ;;
esac
exec "$(dirname "$0")/kubectl.orig" "$@"
`

const (
	nsList        = `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}},{"metadata":{"name":"kube-system"},"status":{"phase":"Active"}},{"metadata":{"name":"old"},"status":{"phase":"Terminating"}}]}`
	denyPolicy    = `{"metadata":{"name":"default-deny","namespace":"%s"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}`
	policiesAllOK = `{"items":[` + `{"metadata":{"name":"default-deny","namespace":"default"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}},` +
		`{"metadata":{"name":"default-deny","namespace":"kube-system"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}]}`
)

// admissionRoot is linkRoot with the stub render and the stub kubectl of the two stages. The cluster is management.
func admissionRoot(t *testing.T, namespaces, policies string) (root, logFile, applied string) {
	t.Helper()
	root, logFile = linkRoot(t)
	applied = filepath.Join(root, "applied")
	if err := os.MkdirAll(applied, 0o755); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(filepath.Join(root, "bin", "kubectl"))
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{"components/admission/render.sh": admissionRender, "bin/kubectl.orig": string(orig), "bin/kubectl": admissionKubectl,
		"ns.json": namespaces, "np.json": policies} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root, logFile, applied
}

// runAdmissionUp runs scripts/up.sh of the root and returns its output, the call log and its error.
func runAdmissionUp(t *testing.T, root, logFile, applied string, env ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join(root, "scripts", "up.sh"))
	cmd.Env = append([]string{"PATH=" + filepath.Join(root, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "CELL=management",
		"POC_BUILD_ROOT=" + filepath.Join(root, "build"), "STUB_LOG=" + logFile, "STUB_APPLIED=" + applied,
		"STUB_NAMESPACES=" + filepath.Join(root, "ns.json"), "STUB_POLICIES=" + filepath.Join(root, "np.json")}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	calls, _ := os.ReadFile(logFile)
	return out.String(), string(calls), err
}

func lineIndex(calls, want string) int {
	for i, l := range strings.Split(calls, "\n") {
		if l == want {
			return i
		}
	}
	return -1
}

// appliedKinds returns, for each file that kubectl applied with an object of the component admission, the kinds and names that the file holds.
func appliedKinds(t *testing.T, applied string) [][]string {
	t.Helper()
	var out [][]string
	for n := 1; ; n++ {
		b, err := os.ReadFile(filepath.Join(applied, strconv.Itoa(n)+".yaml"))
		if err != nil {
			return out
		}
		if !strings.Contains(string(b), "cell.poc.internal/harness: admission") {
			continue
		}
		cmd := exec.Command("yq", "-N", `.kind + "/" + .metadata.name`, "-")
		cmd.Stdin = bytes.NewReader(b)
		names, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Fields(string(names)))
	}
}

// admissionConflictCheck is the first call of the apply of the component admission, which reads the objects of its render.
func admissionConflictCheck(calls string) int {
	for i, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, "get -f ") && strings.Contains(l, "/bundles/admission/manifests.yaml") {
			return i
		}
	}
	return -1
}

// TestUpAppliesAdmissionLast: cell:up applies the component admission after the link phase, with no apply of it before.
func TestUpAppliesAdmissionLast(t *testing.T) {
	t.Parallel()
	root, logFile, applied := admissionRoot(t, nsList, policiesAllOK)
	out, calls, err := runAdmissionUp(t, root, logFile, applied)
	if err != nil {
		t.Fatalf("up.sh failed: %v\n%s\n%s", err, out, calls)
	}
	link, first := lineIndex(calls, "link"), admissionConflictCheck(calls)
	if link < 0 || first < link {
		t.Fatalf("link at %d, the first call of admission at %d, want admission after the link phase:\n%s", link, first, calls)
	}
	if strings.Count(calls, "/bundles/admission/manifests.yaml") != 1 {
		t.Errorf("admission is read more than once:\n%s", calls)
	}
}

// TestUpAppliesAdmissionWhenLinkSkipped: CELL_UP_SKIP_LINK=1 skips the link phase and still applies admission.
func TestUpAppliesAdmissionWhenLinkSkipped(t *testing.T) {
	t.Parallel()
	root, logFile, applied := admissionRoot(t, nsList, policiesAllOK)
	out, calls, err := runAdmissionUp(t, root, logFile, applied, "CELL_UP_SKIP_LINK=1")
	if err != nil {
		t.Fatalf("up.sh failed: %v\n%s\n%s", err, out, calls)
	}
	if lineIndex(calls, "link") >= 0 || admissionConflictCheck(calls) < 0 || len(appliedKinds(t, applied)) != 2 {
		t.Fatalf("with the link skipped, calls:\n%s\nwant two applies of admission and no link", calls)
	}
}

// TestUpStagesDefaultDenyBinding: stage 1 applies every object but the binding with the label admission-stage=after-check, and deletes nothing, so
// the staged binding that the cluster holds stays. Stage 2 applies the binding alone after default_deny_everywhere finds no gap. A gap stops
// before stage 2 and names the namespace.
func TestUpStagesDefaultDenyBinding(t *testing.T) {
	t.Parallel()
	t.Run("no gap", func(t *testing.T) {
		t.Parallel()
		root, logFile, applied := admissionRoot(t, nsList, policiesAllOK)
		out, calls, err := runAdmissionUp(t, root, logFile, applied)
		if err != nil {
			t.Fatalf("up.sh failed: %v\n%s\n%s", err, out, calls)
		}
		got := appliedKinds(t, applied)
		if len(got) != 2 {
			t.Fatalf("%d applies of admission, want 2: %v", len(got), got)
		}
		if strings.Join(got[0], " ") != "ValidatingAdmissionPolicy/identity-pods ValidatingAdmissionPolicyBinding/identity-pods NetworkPolicy/default-deny" {
			t.Errorf("stage 1 applied %v, want everything but the staged binding", got[0])
		}
		if strings.Join(got[1], " ") != "ValidatingAdmissionPolicyBinding/namespace-default-deny" {
			t.Errorf("stage 2 applied %v, want the staged binding alone", got[1])
		}
		if strings.Contains(calls, " delete ") {
			t.Errorf("stage 1 pruned an object that the render holds:\n%s", calls)
		}
	})
	t.Run("a namespace has no default-deny", func(t *testing.T) {
		t.Parallel()
		root, logFile, applied := admissionRoot(t, nsList, `{"items":[`+strings.Replace(denyPolicy, "%s", "default", 1)+`]}`)
		out, calls, err := runAdmissionUp(t, root, logFile, applied)
		if err == nil {
			t.Fatalf("up.sh passed with a gap:\n%s", out)
		}
		if !strings.Contains(out, "kube-system") || !strings.Contains(out, "namespace-default-deny stays off") || strings.Contains(out, "\ndefault\n") {
			t.Errorf("output:\n%s\nwant the gap kube-system named, and not default", out)
		}
		if got := appliedKinds(t, applied); len(got) != 1 {
			t.Errorf("applies %v, want stage 1 only", got)
		}
		if strings.Contains(calls, " delete ") {
			t.Errorf("a delete ran:\n%s", calls)
		}
	})
	t.Run("a default-deny with a rule is a gap", func(t *testing.T) {
		t.Parallel()
		bad := `{"metadata":{"name":"default-deny","namespace":"kube-system"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"egress":[{}]}}`
		root, logFile, applied := admissionRoot(t, nsList, `{"items":[`+strings.Replace(denyPolicy, "%s", "default", 1)+`,`+bad+`]}`)
		out, _, err := runAdmissionUp(t, root, logFile, applied)
		if err == nil || !strings.Contains(out, "kube-system") {
			t.Fatalf("err %v, output:\n%s\nwant a failure that names kube-system", err, out)
		}
	})
}

// TestHarnessOnlyAdmission: HARNESS_ONLY=admission applies the component in two stages, with no host service and no bootstrap.
func TestHarnessOnlyAdmission(t *testing.T) {
	t.Parallel()
	root, logFile, applied := admissionRoot(t, nsList, policiesAllOK)
	out, calls, err := runAdmissionUp(t, root, logFile, applied, "HARNESS_ONLY=admission")
	if err != nil {
		t.Fatalf("up.sh failed: %v\n%s\n%s", err, out, calls)
	}
	got := appliedKinds(t, applied)
	if len(got) != 2 || !strings.Contains(strings.Join(got[1], " "), "namespace-default-deny") || strings.Contains(strings.Join(got[0], " "), "namespace-default-deny") {
		t.Fatalf("applies %v, want stage 1 without and stage 2 with the staged binding", got)
	}
	if strings.Contains(calls, "hostsvc") || lineIndex(calls, "link") >= 0 {
		t.Errorf("HARNESS_ONLY ran more than the component:\n%s", calls)
	}
}
