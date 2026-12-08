package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// admissionVerifyKubectl serves the reads of the checks of the least privilege policies from the files of STUB_DIR.
const admissionVerifyKubectl = `#!/usr/bin/env bash
args=" $* "
serve() { if [[ -f "$STUB_DIR/$1" ]]; then cat "$STUB_DIR/$1"; else echo '{"items":[]}'; fi; }
case "$args" in
  *" get validatingadmissionpolicybindings "*) [[ ! -f "$STUB_DIR/bindings.fail" ]] || { echo "refused" >&2; exit 1; }; serve bindings.json ;;
  *" get namespaces "*) serve namespaces.json ;;
  *" get networkpolicies -A "*) serve netpol.json ;;
  *" get clusterrolebindings "*) serve crb.json ;;
  *" get rolebindings -A "*) serve rb.json ;;
  *" get clusterroles "*) serve cr.json ;;
  *" get roles -A "*) serve roles.json ;;
  *" get services -A "*) serve svcs.json ;;
  *" get pods -A "*) serve pods.json ;;
  *" get replicasets -A "*) serve rs.json ;;
  *" auth can-i "*)
    verb="${5:-}"; res="${6:-}"
    [[ " ${STUB_CAN_I_YES:-} " == *" $verb:$res "* ]] && echo yes || echo no ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// admissionVerifyMise answers mise run kms:encrypt -- status with STUB_ENCRYPTION_STATUS after a line of trace.
const admissionVerifyMise = `#!/usr/bin/env bash
case "$*" in
  "run kms:encrypt -- status --cluster management") [[ -z "${STUB_ENCRYPTION_FAIL:-}" ]] || exit 1; printf 'trace\n%s\n' "$STUB_ENCRYPTION_STATUS" ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

const admissionBindingsRender = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: alpha
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: namespace-default-deny
`

const bindingsAllDeny = `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}},{"metadata":{"name":"namespace-default-deny"},"spec":{"validationActions":["Deny","Audit"]}}]}`

// verifyRig is a directory with the files that the stub kubectl serves, and the render of admission.
type verifyRig struct {
	t   *testing.T
	dir string
	env []string
}

func newVerifyRig(t *testing.T) *verifyRig {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash")
	dir := t.TempDir()
	r := &verifyRig{t: t, dir: dir}
	r.write("bin/kubectl", admissionVerifyKubectl)
	r.write("bin/mise", admissionVerifyMise)
	r.write("build/management/bundles/admission/manifests.yaml", admissionBindingsRender)
	r.write("stub/bindings.json", bindingsAllDeny)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}}]}`)
	r.write("stub/netpol.json", verifyDenyList("default"))
	r.write("stub/pods.json", `{"items":[]}`)
	return r
}

func (r *verifyRig) write(name, body string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

// run sources the libraries as CELL=management (the role open) and runs the call. It returns the output and the exit error.
func (r *verifyRig) run(call string, env ...string) (string, error) {
	r.t.Helper()
	lib, _ := filepath.Abs("../../scripts/lib.sh")
	verifyLib, _ := filepath.Abs("../../scripts/verify-lib.sh")
	cmd := exec.Command("bash", "-c", `source "$1"; source "$2"; `+call, "_", lib, verifyLib)
	cmd.Env = append([]string{"PATH=" + filepath.Join(r.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"CELL=management", "POC_BUILD_ROOT=" + filepath.Join(r.dir, "build"), "STUB_DIR=" + filepath.Join(r.dir, "stub"),
		"POC_ENVRC_LOCAL=/dev/null"}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func verifyDenyList(ns string) string {
	return `{"items":[{"metadata":{"name":"default-deny","namespace":"` + ns + `"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}]}`
}

// expect fails the test unless the call fails and its output holds each text, or the call passes and want is empty.
func (r *verifyRig) expect(call string, want ...string) {
	r.t.Helper()
	out, err := r.run(call)
	if len(want) == 0 {
		if err != nil {
			r.t.Errorf("%s failed: %v\n%s", call, err, out)
		}
		return
	}
	if err == nil {
		r.t.Errorf("%s passed, want a failure that names %q:\n%s", call, want, out)
		return
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			r.t.Errorf("%s output lacks %q:\n%s", call, w, out)
		}
	}
}

func TestVerifyAdmissionBound(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_admission_bound")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}}]}`)
	r.expect("check_admission_bound", "binding namespace-default-deny is missing", "break glass", "second stage")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Warn"]}},{"metadata":{"name":"namespace-default-deny"},"spec":{"validationActions":["Deny"]}}]}`)
	r.expect("check_admission_bound", "binding alpha has the actions Warn")

	r.write("stub/bindings.fail", "")
	r.expect("check_admission_bound", "could not list the admission bindings")
}

func TestVerifyAdmissionWarnOnly(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_admission_warn_only")

	r.write("stub/bindings.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny","Warn"]}}]}`)
	r.expect("check_admission_warn_only", "bindings alpha warn")
}

func TestVerifyDefaultDenyEverywhere(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_default_deny_everywhere")

	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"default"},"status":{"phase":"Active"}},{"metadata":{"name":"apps-demo"},"status":{"phase":"Active"}},{"metadata":{"name":"gone"},"status":{"phase":"Terminating"}}]}`)
	r.expect("check_default_deny_everywhere", "namespace apps-demo has no default-deny")
	if out, _ := r.run("check_default_deny_everywhere"); strings.Contains(out, "namespace gone") {
		t.Errorf("a namespace in deletion needs no default-deny:\n%s", out)
	}

	r.write("stub/netpol.json", `{"items":[{"metadata":{"name":"default-deny","namespace":"default"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}},
{"metadata":{"name":"default-deny","namespace":"apps-demo"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{}]}}]}`)
	r.expect("check_default_deny_everywhere", "namespace apps-demo has no default-deny")
}

func TestVerifyPrivilegedListed(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/cr.json", `{"items":[{"metadata":{"name":"power"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}]},
{"metadata":{"name":"reader"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}]}`)
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"reader-bind"},"roleRef":{"kind":"ClusterRole","name":"reader"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"viewer"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"builder"}]}]}`)
	r.expect("check_privileged_listed", "apps/builder holds a strong right through ClusterRoleBinding/power-bind")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"system:power"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"builder"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"argocd","name":"argocd-application-controller"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"power-bind"},"roleRef":{"kind":"ClusterRole","name":"power"},"subjects":[{"kind":"ServiceAccount","namespace":"mgmt-system","name":"mgmtd"}]}]}`)
	r.expect("check_privileged_listed")

	r.write("stub/rb.json", `{"items":[{"metadata":{"name":"wild","namespace":"apps"},"roleRef":{"kind":"Role","name":"all"},"subjects":[{"kind":"ServiceAccount","name":"runner"}]}]}`)
	r.write("stub/roles.json", `{"items":[{"metadata":{"name":"all","namespace":"apps"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`)
	r.write("stub/crb.json", `{"items":[]}`)
	r.expect("check_privileged_listed", "apps/runner holds a strong right through RoleBinding/apps/wild")

	r.write("stub/cr.json", `{"items":[{"metadata":{"name":"secrets"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}]}`)
	r.write("stub/rb.json", `{"items":[{"metadata":{"name":"s","namespace":"apps"},"roleRef":{"kind":"ClusterRole","name":"secrets"},"subjects":[{"kind":"ServiceAccount","name":"runner"}]}]}`)
	r.expect("check_privileged_listed")
	r.write("stub/crb.json", `{"items":[{"metadata":{"name":"s"},"roleRef":{"kind":"ClusterRole","name":"secrets"},"subjects":[{"kind":"ServiceAccount","namespace":"apps","name":"runner"}]}]}`)
	r.expect("check_privileged_listed", "apps/runner holds a strong right through ClusterRoleBinding/s")
}

func TestVerifyExposureListed(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("stub/namespaces.json", `{"items":[{"metadata":{"name":"apps"}},{"metadata":{"name":"e2e-1","labels":{"cell.poc.internal/e2e":"true"}}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"otel-collector-kmsd","namespace":"observability-system"},"spec":{"type":"NodePort","ports":[{"nodePort":31447}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"otel-collector-kmsd","namespace":"observability-system"},"spec":{"type":"NodePort","ports":[{"nodePort":31999}]}}]}`)
	r.expect("check_exposure_listed", "Service observability-system/otel-collector-kmsd uses a node port that its entry does not list")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"extra","namespace":"apps"},"spec":{"type":"NodePort","ports":[{"nodePort":31001}]}}]}`)
	r.expect("check_exposure_listed", "Service apps/extra is a NodePort and the exposure list has no entry for it")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"lb","namespace":"apps"},"spec":{"type":"LoadBalancer"}},{"metadata":{"name":"ext","namespace":"apps"},"spec":{"type":"ClusterIP","externalIPs":["10.0.0.1"]}}]}`)
	r.expect("check_exposure_listed", "Service apps/lb is a LoadBalancer", "Service apps/ext sets externalIPs")

	r.write("stub/svcs.json", `{"items":[{"metadata":{"name":"extra","namespace":"e2e-1"},"spec":{"type":"NodePort","ports":[{"nodePort":31001}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/svcs.json", `{"items":[]}`)
	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"rogue-1","namespace":"apps"},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod apps/rogue-1 uses host fields")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"kp","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"kube-proxy","controller":true}]},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"kp","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"kube-proxy","controller":true}]},"spec":{"hostNetwork":true,"volumes":[{"name":"v","hostPath":{"path":"/etc/shadow"}}],"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod kube-system/kp mounts the host path /etc/shadow")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"hp","namespace":"apps"},"spec":{"hostPID":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed", "pod apps/hp uses hostPID or hostIPC")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"helper","namespace":"local-path-storage"},"spec":{"volumes":[{"name":"v","hostPath":{"path":"/var/local-path-provisioner/pvc-1"}}],"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")

	r.write("stub/pods.json", `{"items":[{"metadata":{"name":"mirror","namespace":"kube-system","ownerReferences":[{"kind":"Node","name":"n"}]},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}]}`)
	r.expect("check_exposure_listed")
}

func TestVerifyControllerRoleNarrow(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.expect("check_controller_role_narrow")

	out, err := r.run("check_controller_role_narrow", "STUB_CAN_I_YES=escalate:clusterroles")
	if err == nil || !strings.Contains(out, "may escalate clusterroles") {
		t.Errorf("a controller that may escalate passed:\n%s", out)
	}
	out, err = r.run("check_controller_role_narrow", "STUB_CAN_I_YES=impersonate:serviceaccounts")
	if err == nil || !strings.Contains(out, "may impersonate serviceaccounts") {
		t.Errorf("a controller that may impersonate passed:\n%s", out)
	}
	out, err = r.run("check_controller_role_narrow", "STUB_CAN_I_YES=bind:roles")
	if err == nil || !strings.Contains(out, "may bind roles") {
		t.Errorf("a controller that may bind passed:\n%s", out)
	}
}

func TestVerifyEncryptionActive(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	for _, c := range []struct {
		name, status, fail string
		want               []string
	}{
		{"active", `{"key_id":"K1","plain":0,"by_key_id":{"K1":5},"plugin":true}`, "", nil},
		{"plain secrets", `{"key_id":"K1","plain":2,"by_key_id":{"K1":3},"plugin":true}`, "", []string{"plain Secrets 2"}},
		{"no plugin", `{"key_id":"","plain":0,"by_key_id":{},"plugin":false}`, "", []string{"plugin false"}},
		{"no JSON", `not json`, "", []string{"printed no JSON object"}},
		{"command fails", ``, "1", []string{"kms:encrypt -- status failed for management"}},
	} {
		env := []string{"STUB_ENCRYPTION_STATUS=" + c.status}
		if c.fail != "" {
			env = append(env, "STUB_ENCRYPTION_FAIL=1")
		}
		out, err := r.run("check_encryption_active", env...)
		if len(c.want) == 0 {
			if err != nil {
				t.Errorf("%s: failed: %v\n%s", c.name, err, out)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: passed, want a failure:\n%s", c.name, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", c.name, w, out)
			}
		}
	}
}

func TestVerifyStoreSettingsLegacyIsAWarningOnly(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	for _, c := range []struct {
		name, value string
		warn        bool
	}{
		{"unset", "", false},
		{"one block", `{"kind":"x"}`, true},
		{"one block for each cluster", `{"management":{"kind":"x"},"dev-cp":{"kind":"y"}}`, false},
	} {
		out, err := r.run("store_settings_legacy_warning", "POC_SECRET_STORE_PROVIDER="+c.value)
		if err != nil {
			t.Errorf("%s: the warning function failed, and a warning must not fail: %v\n%s", c.name, err, out)
		}
		if got := strings.Contains(out, "store_settings_legacy"); got != c.warn {
			t.Errorf("%s: warning printed %v, want %v:\n%s", c.name, got, c.warn, out)
		}
		if strings.Contains(out, `"kind"`) {
			t.Errorf("%s: the warning prints the value:\n%s", c.name, out)
		}
	}
}

func TestVerifyShShowsTheAdmissionChecks(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"check_admission_bound", "check_admission_warn_only", "check_default_deny_everywhere", "check_privileged_listed",
		"check_exposure_listed", "check_controller_role_narrow", "check_encryption_active", "store_settings_legacy_warning", "check_harness_objects admission"} {
		if !strings.Contains(string(src), fn) {
			t.Errorf("scripts/verify.sh does not run %s", fn)
		}
	}
}

func TestAdmissionNamespacesCoverEveryOwnedNamespace(t *testing.T) {
	t.Parallel()
	r := newVerifyRig(t)
	r.write("build/management/bundles/admission/manifests.yaml", `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: default
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: local-path-storage
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: local-path-provisioner
  namespace: local-path-storage
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: alpha
`)
	out, err := r.run("admission_namespaces")
	if err != nil {
		t.Fatalf("admission_namespaces failed: %v\n%s", err, out)
	}
	if got, want := strings.Fields(out), []string{"default", "kube-system", "local-path-storage"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("namespaces %v, want %v", got, want)
	}
}
