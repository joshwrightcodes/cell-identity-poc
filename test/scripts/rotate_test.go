package scripts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

var (
	pkigenOnce sync.Once
	pkigenPath string
	pkigenErr  error
)

// pkigen builds cmd/pkigen once for the package.
func pkigen(t *testing.T) string {
	t.Helper()
	pkigenOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pkigen")
		if err != nil {
			pkigenErr = err
			return
		}
		pkigenPath = filepath.Join(dir, "pkigen")
		out, err := exec.Command("go", "build", "-o", pkigenPath, "../../cmd/pkigen").CombinedOutput()
		if err != nil {
			pkigenErr = err
			t.Logf("go build: %s", out)
		}
	})
	if pkigenErr != nil {
		t.Fatal(pkigenErr)
	}
	return pkigenPath
}

// rotateMise answers "mise run pki -- <args>" with the real pkigen, and "mise run mgmt -- keysets get" with the file keysets-view of
// the rig directory, or with a view that holds no key set.
const rotateMise = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "run mgmt -- keysets get" ]]; then
  echo "mgmt keysets get" >>"$STUB_DIR/mise.log"
  [[ -f "$STUB_DIR/keysets-view" ]] && cat "$STUB_DIR/keysets-view" || echo '{"classes":{}}'
  exit 0
fi
[[ "$1 $2 $3" == "run pki --" ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
shift 3
exec "$STUB_PKIGEN" "$@"
`

// rotateKubectl plays the cluster for secrets:connect, cell:restart and the authority check of each server pod spire-server-<n>. A
// restart of a server pod makes its active authority name the subject key ID of the intermediate certificate that the write command
// stored for its ordinal, unless STUB_OLD_AUTHORITY is set. A pod that did not restart keeps the authority "old". Key
// intermediate-cert-<n> of Secret spire-upstream holds the stored certificate of ordinal n, unless STUB_SECRET_STALE keeps the root
// certificate there. STUB_RESTART_FAIL makes the restart of a server fail.
const rotateKubectl = `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$STUB_DIR/kubectl.log"
case " $* " in
  *" config get-contexts "*) echo kind-dev-cp ;;
  *" localauthority x509 show "*)
    pod="$(printf '%s\n' "$*" | sed -n 's/.* exec \(spire-server-[0-9]\) .*/\1/p')"
    echo "ski-check $pod" >>"$STUB_DIR/order.log"
    ski="$(cat "$STUB_DIR/active-$pod" 2>/dev/null || echo old)"
    echo "{\"active\":{\"authority_id\":\"x\",\"upstream_authority_subject_key_id\":\"$ski\"}}" ;;
  *" get secret spire-upstream -o jsonpath={.data.intermediate-cert-"*)
    n="$(printf '%s\n' "$*" | sed -n 's/.*{\.data\.intermediate-cert-\([0-9]\)}.*/\1/p')"
    if [[ -n "${STUB_SECRET_STALE:-}" ]]; then sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$STUB_DIR/root-bundle" | base64
    else base64 <"$STUB_DIR/written-dev-cp_spire-server-${n}_intermediate-cert"; fi ;;
  *" apply "*) cat >/dev/null; echo applied ;;
  *" wait "*) echo "condition met" ;;
  *" -n external-secrets get deployment external-secrets -o json "*)
    echo '{"metadata":{"generation":1},"spec":{"replicas":1,"template":{"spec":{"containers":[{"args":["--namespace=spire-system"]}]}}},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1}}' ;;
  *" get externalsecrets.external-secrets.io -o json "*)
    echo '{"items":[{"metadata":{"name":"spire-upstream"},"spec":{"secretStoreRef":{"kind":"SecretStore","name":"poc-secrets"},"target":{"name":"spire-upstream"}}}]}' ;;
  *" annotate "*) echo annotated ;;
  *" get externalsecret spire-upstream -o json "*)
    echo "{\"status\":{\"refreshTime\":\"$(date -u -v+5S +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+5 seconds' +%Y-%m-%dT%H:%M:%SZ)\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\"}]}}" ;;
  *" get pod spire-server-"*" -o jsonpath={.metadata.uid} "*) echo old-uid ;;
  *" get pod spire-server-"*" -o json "*)
    echo '{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}' ;;
  *" delete pod spire-server-"*)
    [[ -z "${STUB_RESTART_FAIL:-}" ]] || exit 1
    pod="$(printf '%s\n' "$*" | sed -n 's/.* delete pod \(spire-server-[0-9]\) .*/\1/p')"
    echo "server-restart $pod" >>"$STUB_DIR/order.log"
    if [[ -z "${STUB_OLD_AUTHORITY:-}" && -f "$STUB_DIR/written-dev-cp_${pod}_intermediate-cert" ]]; then
      "$STUB_PKIGEN" info <"$STUB_DIR/written-dev-cp_${pod}_intermediate-cert" | jq -r .subject_key_id >"$STUB_DIR/active-$pod"
    fi
    echo deleted ;;
  *" delete pods "*)
    [[ -z "${STUB_RESTART_FAIL:-}" ]] || exit 1
    echo "harness-restart marker=$([[ -e "$STUB_DIR/build/pki/intermediate-rotating" ]] && echo yes || echo no)" >>"$STUB_DIR/order.log"
    echo deleted ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness=cell-controller -o name "*) echo deployment.apps/cell-controller ;;
  *" get deployment.apps/cell-controller -o json "*) echo '{"spec":{"selector":{"matchLabels":{"app.kubernetes.io/name":"cell-controller"}}}}' ;;
  *" get pods -l app.kubernetes.io/name=cell-controller -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name=cell-controller -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness=envd -o name "*) echo deployment.apps/envd ;;
  *" get deployment.apps/envd -o json "*) echo '{"spec":{"selector":{"matchLabels":{"app.kubernetes.io/name":"envd"}}}}' ;;
  *" get pods -l app.kubernetes.io/name=envd -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name=envd -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness=cell-gateway -o name "*) echo statefulset.apps/cell-gateway ;;
  *" get statefulset.apps/cell-gateway -o json "*) echo '{"spec":{"selector":{"matchLabels":{"app.kubernetes.io/name":"cell-gateway"}}}}' ;;
  *" get pods -l app.kubernetes.io/name=cell-gateway -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name=cell-gateway -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness=otel-uplink -o name "*) echo deployment.apps/otel-uplink ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness=admission -o name "*) ;;
  *" get deployment.apps/otel-uplink -o json "*) echo '{"spec":{"selector":{"matchLabels":{"app.kubernetes.io/name":"otel-uplink"}}}}' ;;
  *" get pods -l app.kubernetes.io/name=otel-uplink -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name=otel-uplink -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" rollout status "*) echo "rolled out" ;;
  *" get "*) echo found ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

type rotateResult struct {
	out     string
	err     error
	dir     string
	rootPEM string
}

func runRotate(t *testing.T, env ...string) rotateResult {
	t.Helper()
	return runRotateWith(t, nil, env...)
}

// runRotateWith runs the script in a rig. setup, when set, gets the rig directory before the run. The read command serves fields by
// name and logs each name in reads.log: STUB_SERVE/key and STUB_SERVE/cert hold the root CA (default vault/root-ca), and
// dev-cp/spire-server/root-cert holds the file STUB_TRUSTED (default trusted). Any other name fails. The write command logs each name
// and whether the marker existed in writes.log.
func runRotateWith(t *testing.T, setup func(dir string), env ...string) rotateResult {
	t.Helper()
	return runRotateArgs(t, setup, nil, env...)
}

// runRotateArgs runs the script with the arguments args in a rig, as runRotateWith does.
func runRotateArgs(t *testing.T, setup func(dir string), args []string, env ...string) rotateResult {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash", "go")
	dir := t.TempDir()
	for name, content := range map[string]string{"mise": rotateMise, "kubectl": rotateKubectl} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root, err := exec.Command(pkigen(t), "root").Output()
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(dir, "root-bundle")
	if err := os.WriteFile(rootFile, root, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{"root-key": {"key"}, "root-cert": {"cert"}} {
		part := exec.Command(pkigen(t), args...)
		part.Stdin = bytes.NewReader(root)
		out, err := part.Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other, err := exec.Command(pkigen(t), "root").Output()
	if err != nil {
		t.Fatal(err)
	}
	otherCert := exec.Command(pkigen(t), "cert")
	otherCert.Stdin = bytes.NewReader(other)
	otherPEM, err := otherCert.Output()
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root-cert"))
	if err != nil {
		t.Fatal(err)
	}
	// The trust list holds the root, and a second list holds another root only.
	for name, content := range map[string][]byte{"trusted": append(append([]byte{}, otherPEM...), rootPEM...), "trusted-other": otherPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if setup != nil {
		setup(dir)
	}
	script, err := filepath.Abs("../../scripts/pki-rotate-intermediate.sh")
	if err != nil {
		t.Fatal(err)
	}
	// dev-cp runs the harness components otel-uplink, cell-controller, envd, cell-gateway and admission, and cell:restart restarts their workloads too.
	// A rig with the file no-bundles stands for a worktree that never rendered the harness.
	noBundles := false
	if _, err := os.Stat(filepath.Join(dir, "no-bundles")); err == nil {
		noBundles = true
	}
	for name, ns := range map[string]string{"otel-uplink": "observability-system", "cell-controller": "cell-controller-system", "envd": "envd-system", "cell-gateway": "gateway-system"} {
		kind := "Deployment"
		if name == "cell-gateway" {
			kind = "StatefulSet"
		}
		bundle := filepath.Join(dir, "build", "dev-cp", "bundles", name)
		if noBundles {
			continue
		}
		if err := os.MkdirAll(bundle, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundle, "manifests.yaml"), []byte("apiVersion: apps/v1\nkind: "+kind+"\nmetadata:\n  name: "+name+"\n  namespace: "+ns+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !noBundles {
		admission := filepath.Join(dir, "build", "dev-cp", "bundles", "admission")
		if err := os.MkdirAll(admission, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(admission, "manifests.yaml"), []byte("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny\n  namespace: kube-system\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(script, args...)
	cmd.Env = append([]string{
		"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"SPIRE_POLL=0.05",
		"HOME=" + os.Getenv("HOME"),
		"STUB_DIR=" + dir,
		"STUB_PKIGEN=" + pkigen(t),
		"CELL=dev-cp",
		"POC_BUILD_ROOT=" + filepath.Join(dir, "build"),
		"POC_ENVRC_LOCAL=" + filepath.Join(dir, "no-envrc-local"),
		`POC_SECRET_READ_CMD=echo "$1" >>"$STUB_DIR/reads.log"
case "$1" in
  "${STUB_SERVE:-vault/root-ca}/key") cat "$STUB_DIR/root-key" ;;
  "${STUB_SERVE:-vault/root-ca}/cert") cat "$STUB_DIR/root-cert" ;;
  dev-cp/spire-server/root-cert) cat "$STUB_DIR/${STUB_TRUSTED:-trusted}" ;;
  *) exit 1 ;;
esac`,
		`POC_SECRET_WRITE_CMD=echo "$1 marker=$([[ -e "$STUB_DIR/build/pki/intermediate-rotating" ]] && echo yes || echo no)" >>"$STUB_DIR/writes.log"
cat >"$STUB_DIR/written-$(printf %s "$1" | tr / _)"`,
		"POC_ROOT_CA=vault/root-ca",
		"POC_SECRET_TOKEN_CMD=printf %s " + token,
		"POC_SECRET_STORE_PROVIDER=" + provider,
		"PKI_ROTATE_CHECK_WAIT=1",
	}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return rotateResult{out: out.String(), err: err, dir: dir, rootPEM: string(root)}
}

func readPEM(t *testing.T, path, blockType string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, rest := pem.Decode(data)
	if b == nil || b.Type != blockType || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("%s holds no single %s block", path, blockType)
	}
	return b.Bytes
}

func TestRotateIntermediate(t *testing.T) {
	t.Parallel()
	r := runRotate(t)
	if r.err != nil {
		t.Fatalf("rotation failed: %v\n%s", r.err, r.out)
	}
	if strings.Contains(r.out, "PRIVATE KEY") {
		t.Fatalf("the output holds key material:\n%s", r.out)
	}
	if !strings.Contains(r.out, "chains to the new intermediate") {
		t.Fatalf("the output does not report the check:\n%s", r.out)
	}
	rootBlock, _ := pem.Decode([]byte(r.rootPEM[strings.Index(r.rootPEM, "-----BEGIN CERTIFICATE-----"):]))
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// dev-cp runs two servers, and the default --all gives each its own pair under <cluster>/spire-server-<n>.
	var serials []string
	for _, pod := range []string{"spire-server-0", "spire-server-1"} {
		key, err := x509.ParseECPrivateKey(readPEM(t, filepath.Join(r.dir, "written-dev-cp_"+pod+"_intermediate-key"), "EC PRIVATE KEY"))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(readPEM(t, filepath.Join(r.dir, "written-dev-cp_"+pod+"_intermediate-cert"), "CERTIFICATE"))
		if err != nil {
			t.Fatal(err)
		}
		if !key.PublicKey.Equal(cert.PublicKey.(*ecdsa.PublicKey)) {
			t.Fatalf("the written key of %s does not match its written certificate", pod)
		}
		if err := cert.CheckSignatureFrom(root); err != nil {
			t.Fatalf("the new intermediate of %s is not signed by the root from the read command: %v", pod, err)
		}
		serials = append(serials, string(cert.SubjectKeyId))
	}
	if serials[0] == serials[1] {
		t.Fatal("both servers got the same intermediate key")
	}
	writes, err := os.ReadFile(filepath.Join(r.dir, "writes.log"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "dev-cp/spire-server-0/intermediate-key marker=yes\ndev-cp/spire-server-0/intermediate-cert marker=yes\n" +
		"dev-cp/spire-server-1/intermediate-key marker=yes\ndev-cp/spire-server-1/intermediate-cert marker=yes\n"; string(writes) != want {
		t.Fatalf("writes %q, want %q", writes, want)
	}
	reads, err := os.ReadFile(filepath.Join(r.dir, "reads.log"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "dev-cp/spire-server/root-cert\nvault/root-ca/cert\nvault/root-ca/key\nvault/root-ca/cert\nvault/root-ca/key\nvault/root-ca/cert\n"; string(reads) != want {
		t.Fatalf("reads %q, want %q", reads, want)
	}
	log, err := os.ReadFile(filepath.Join(r.dir, "kubectl.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"annotate externalsecret spire-upstream force-sync=", "delete pod spire-server-0", "delete pod spire-server-1", "localauthority x509 show"} {
		if !strings.Contains(string(log), want) {
			t.Fatalf("kubectl calls lack %q:\n%s", want, log)
		}
	}
	if strings.Contains(string(log), "delete pods -l app.kubernetes.io/name=spire-server") {
		t.Fatal("the rotation deleted every server pod at once")
	}
	if i, j := strings.Index(string(log), "force-sync="), strings.Index(string(log), "delete pod spire-server"); i > j {
		t.Fatal("a server restarted before secrets:connect synced the Secret")
	}
}

func TestRotateIntermediateFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		env   []string
		setup func(dir string)
		want  string // an output that a failure must hold, or one that a success must hold
		ok    bool
		early bool // the failure comes before the marker and the first write
	}{
		{name: "server still on the old intermediate", env: []string{"STUB_OLD_AUTHORITY=1"}, want: "has the upstream authority 'old'"},
		{name: "Secret not refreshed", env: []string{"STUB_SECRET_STALE=1"}, want: "Secret spire-system/spire-upstream does not hold the new intermediate"},
		{name: "no write command", env: []string{"POC_SECRET_WRITE_CMD="}, want: "POC_SECRET_WRITE_CMD is not set"},
		{name: "no SPIRE server in the cluster", env: []string{"CELL=dev-cell-1"}, want: "CELL=dev-cp mise run pki:rotate-intermediate"},
		{name: "root read fails", early: true, env: []string{"POC_ROOT_CA=other/root"}, want: "POC_SECRET_READ_CMD failed for the root CA certificate other/root/cert"},
		{name: "root not in root-cert", early: true, env: []string{"STUB_TRUSTED=trusted-other"}, want: "is not one of the certificates in dev-cp/spire-server/root-cert"},
		{name: "POC_ROOT_CA with three parts", early: true, env: []string{"POC_ROOT_CA=vault/root-ca/key"}, want: "does not have two parts"},
		{name: "root.env with POC_ROOT_CA unset", env: []string{"POC_ROOT_CA=", "STUB_SERVE=vault/active"}, ok: true, want: "the active root CA is vault/active",
			setup: func(dir string) {
				if err := os.MkdirAll(filepath.Join(dir, "build", "pki"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "build", "pki", "root.env"), []byte("ROOT_CA=vault/active\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "root.env wins", env: []string{"STUB_SERVE=vault/active"}, ok: true, want: "the active root CA is vault/active",
			setup: func(dir string) {
				if err := os.MkdirAll(filepath.Join(dir, "build", "pki"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "build", "pki", "root.env"), []byte("ROOT_SHA256=abc\nROOT_CA=vault/active\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := runRotateWith(t, tc.setup, tc.env...)
			if tc.ok != (r.err == nil) {
				t.Fatalf("rotation error %v, want success %v:\n%s", r.err, tc.ok, r.out)
			}
			if !strings.Contains(r.out, tc.want) {
				t.Fatalf("output does not contain %q:\n%s", tc.want, r.out)
			}
			if strings.Contains(r.out, "PRIVATE KEY") {
				t.Fatalf("the output holds key material:\n%s", r.out)
			}
			if tc.early {
				if _, err := os.Stat(filepath.Join(r.dir, "writes.log")); err == nil {
					t.Fatal("a failed root check still wrote a remote key")
				}
				if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err == nil {
					t.Fatal("a failed root check left the marker")
				}
			}
		})
	}
}

// TestRotateIntermediateKeepsRootInPipes: the script reads the root key only through pki_root_bundle, in one pipe into pki intermediate. No
// line assigns a read of the root, writes a here-string of a root value, makes a file, or turns on xtrace, and no line reads the secret manager outside the
// two reads of public certificates.
func TestRotateIntermediateKeepsRootInPipes(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../scripts/pki-rotate-intermediate.sh")
	if err != nil {
		t.Fatal(err)
	}
	pipeLine := regexp.MustCompile(`^inter="\$\(pki_root_bundle "\$root" \| pki intermediate --days "\$days"\)" \|\| die `)
	certRead := regexp.MustCompile(`^(trusted|have)="\$\(bash -c "\$POC_SECRET_READ_CMD" _ "\$(trusted_name|root_cert_name)" \| pem_bodies\)" \|\| die `)
	hereString := regexp.MustCompile(`<<<\s*"?\$\{?(\w+)`)
	for i, line := range strings.Split(string(b), "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") {
			continue
		}
		if strings.Contains(code, "pki_root_bundle") && !pipeLine.MatchString(code) {
			t.Errorf("line %d uses pki_root_bundle outside the one pipe into pki intermediate: %s", i+1, line)
		}
		if strings.Contains(code, "POC_SECRET_READ_CMD") && !certRead.MatchString(code) && !strings.Contains(code, "load_local_settings") &&
			!strings.HasPrefix(code, "for name in") && !strings.Contains(code, "${!name") && !strings.Contains(code, "is not set") {
			t.Errorf("line %d reads the secret manager outside the two certificate reads: %s", i+1, line)
		}
		for _, m := range hereString.FindAllStringSubmatch(code, -1) {
			if m[1] != "trusted" && m[1] != "info" && m[1] != "held" {
				t.Errorf("line %d has a here-string of $%s: %s", i+1, m[1], line)
			}
		}
		for _, bad := range []*regexp.Regexp{regexp.MustCompile(`\bmktemp\b`), regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`xtrace`),
			regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_READ_CMD`)} {
			if bad.MatchString(code) {
				t.Errorf("line %d has %q: %s", i+1, bad, line)
			}
		}
	}
	if !strings.Contains(string(b), "pki_root_bundle") {
		t.Error("the script does not read the root through pki_root_bundle")
	}
}

// TestPkiRootBundleKeepsRootInPipes: the function that reads the root key in scripts/lib.sh sends each read to standard output.
// No line of its body assigns a read, writes a here-string or a file, or turns on xtrace.
func TestPkiRootBundleKeepsRootInPipes(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(b), "\npki_root_bundle() {")
	if start < 0 {
		t.Fatal("scripts/lib.sh has no pki_root_bundle")
	}
	end := strings.Index(string(b)[start+1:], "\n}\n")
	body := string(b)[start+1 : start+1+end]
	read := regexp.MustCompile(`^bash -c "\$POC_SECRET_READ_CMD" _ "\$(key_name|cert_name)" \|\| return 1$`)
	for i, line := range strings.Split(body, "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") {
			continue
		}
		if strings.Contains(code, "POC_SECRET_READ_CMD") && !read.MatchString(code) {
			t.Errorf("pki_root_bundle line %d reads the secret manager outside a plain call that writes to standard output: %s", i+1, line)
		}
		for _, bad := range []*regexp.Regexp{regexp.MustCompile(`<<<`), regexp.MustCompile(`>\s*["$/]`), regexp.MustCompile(`\bmktemp\b`), regexp.MustCompile(`xtrace`),
			regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`\btee\b`), regexp.MustCompile(`=\s*"?\$\(.*(key_name|cert_name|POC_SECRET)`)} {
			if bad.MatchString(code) {
				t.Errorf("pki_root_bundle line %d has %q: %s", i+1, bad, line)
			}
		}
	}
}

// TestRotateIntermediateMarker: the marker build/pki/intermediate-rotating exists at the first write, and a rotation that ends removes it and the
// marker build/gate/m15-intermediate-rotated of older gate runs. A failure that follows the first write keeps both markers.
func TestRotateIntermediateMarker(t *testing.T) {
	t.Parallel()
	seedLegacy := func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, "build", "gate"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "build", "gate", "m15-intermediate-rotated"), []byte("2026-12-01T10:00:00Z\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		env    []string
		setup  func(dir string)
		ok     bool
		marker bool // both markers exist after the run
	}{
		{"written_before_first_write", nil, nil, true, false},
		{"removed_after_check", nil, nil, true, false},
		{"kept_after_failed_restart", []string{"STUB_RESTART_FAIL=1"}, nil, false, true},
		{"legacy_removed_after_check", nil, seedLegacy, true, false},
		{"legacy_kept_after_failed_restart", []string{"STUB_RESTART_FAIL=1"}, seedLegacy, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := runRotateWith(t, tc.setup, tc.env...)
			if tc.ok != (r.err == nil) {
				t.Fatalf("rotation error %v, want success %v:\n%s", r.err, tc.ok, r.out)
			}
			markers := []string{filepath.Join("build", "pki", "intermediate-rotating")}
			if tc.setup != nil {
				markers = append(markers, filepath.Join("build", "gate", "m15-intermediate-rotated"))
			}
			for _, m := range markers {
				_, err := os.Stat(filepath.Join(r.dir, m))
				if (err == nil) != tc.marker {
					t.Fatalf("marker %s exists %v, want %v:\n%s", m, err == nil, tc.marker, r.out)
				}
			}
			writes, err := os.ReadFile(filepath.Join(r.dir, "writes.log"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(writes), "marker=no") {
				t.Fatalf("a write ran before the marker existed:\n%s", writes)
			}
		})
	}
}

// rootCertOf returns the standard base64 DER of the first certificate in the PEM text.
func rootCertOf(t *testing.T, pemText string) string {
	t.Helper()
	i := strings.Index(pemText, "-----BEGIN CERTIFICATE-----")
	if i < 0 {
		t.Fatal("no certificate in the PEM text")
	}
	b, _ := pem.Decode([]byte(pemText[i:]))
	return base64.StdEncoding.EncodeToString(b.Bytes)
}

// viewHolding returns a key set view whose env-roots set holds the given roots (standard base64 DER).
func viewHolding(t *testing.T, roots ...string) string {
	t.Helper()
	var keys []map[string]string
	for _, r := range roots {
		keys = append(keys, map[string]string{"id": "x", "kind": "x509", "data": r})
	}
	payload, err := json.Marshal(map[string]any{"class": "env-roots", "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	view, err := json.Marshal(map[string]any{"classes": map[string]any{"env-roots": map[string]any{"envelope": map[string]any{"payload": base64.StdEncoding.EncodeToString(payload)}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(view)
}

// TestRotateIntermediateRefusesRetiredRoot: the script refuses a root that build/pki/retired-roots.env names, and a root that the held
// env-roots set lacks, before it reads a root key or writes a remote key. A root in the held set goes through.
func TestRotateIntermediateRefusesRetiredRoot(t *testing.T) {
	t.Parallel()
	otherRoot, err := exec.Command(pkigen(t), "root").Output()
	if err != nil {
		t.Fatal(err)
	}
	other := exec.Command(pkigen(t), "cert")
	other.Stdin = bytes.NewReader(otherRoot)
	otherPEM, err := other.Output()
	if err != nil {
		t.Fatal(err)
	}
	put := func(dir, name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(dir string)
		ok    bool
		want  string
	}{
		{"root in another set", func(dir string) { put(dir, "keysets-view", viewHolding(t, rootCertOf(t, string(otherPEM)))) }, false, "is not in the env-roots set that mgmtd holds"},
		{"retired root", func(dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "root-cert"))
			der, _ := base64.StdEncoding.DecodeString(rootCertOf(t, string(b)))
			sum := sha256.Sum256(der)
			put(dir, "build/pki/retired-roots.env", "ROOT_SHA256="+hex.EncodeToString(sum[:])+" NOT_AFTER=2027-01-01T00:00:00Z RETIRED_AT=2026-12-01T00:00:00Z\n")
		}, false, "is retired"},
		{"root in the held set", func(dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "root-cert"))
			put(dir, "keysets-view", viewHolding(t, rootCertOf(t, string(otherPEM)), rootCertOf(t, string(b))))
		}, true, "chains to the new intermediate"},
		{"no set held", func(string) {}, true, "chains to the new intermediate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := runRotateWith(t, tc.setup)
			if tc.ok != (r.err == nil) || !strings.Contains(r.out, tc.want) {
				t.Fatalf("rotation error %v, want success %v and %q:\n%s", r.err, tc.ok, tc.want, r.out)
			}
			reads, _ := os.ReadFile(filepath.Join(r.dir, "reads.log"))
			if tc.ok {
				return
			}
			if strings.Contains(string(reads), "/key") {
				t.Errorf("a refused root still read a key:\n%s", reads)
			}
			if _, err := os.Stat(filepath.Join(r.dir, "writes.log")); err == nil {
				t.Error("a refused root still wrote a remote key")
			}
			if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err == nil {
				t.Error("a refused root left the marker")
			}
		})
	}
}

// TestRotateIntermediateChecksBeforeHarnessRestart: the restart of the SPIRE server comes first, then the check of the active authority,
// then the removal of the marker, and only then the restart of the harness Deployments. A harness restart that fails exits 1 after the
// check, names the command, and says that it belongs in the worktree that rendered the harness. An old authority stops the run before
// any harness restart.
func TestRotateIntermediateChecksBeforeHarnessRestart(t *testing.T) {
	t.Parallel()
	order := func(t *testing.T, r rotateResult) []string {
		t.Helper()
		b, _ := os.ReadFile(filepath.Join(r.dir, "order.log"))
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	servers := []string{"server-restart spire-server-0", "ski-check spire-server-0", "server-restart spire-server-1", "ski-check spire-server-1"}
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := runRotate(t)
		if r.err != nil {
			t.Fatalf("rotation failed: %v\n%s", r.err, r.out)
		}
		got := order(t, r)
		if len(got) < len(servers)+1 || !slices.Equal(got[:len(servers)], servers) {
			t.Fatalf("order %v, want each server restart followed by its check, one server at a time", got)
		}
		for _, e := range got[len(servers):] {
			if e != "harness-restart marker=no" {
				t.Errorf("unexpected entry %q in %v, want only harness restarts after the marker went", e, got)
			}
		}
	})
	t.Run("harness restart fails", func(t *testing.T) {
		t.Parallel()
		r := runRotateWith(t, func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "no-bundles"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		})
		if r.err == nil {
			t.Fatalf("the rotation succeeded without the bundles:\n%s", r.out)
		}
		for _, want := range []string{"chains to the new intermediate", "CELL=dev-cp mise run cell:restart", "worktree that rendered the harness"} {
			if !strings.Contains(r.out, want) {
				t.Errorf("output lacks %q:\n%s", want, r.out)
			}
		}
		if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err == nil {
			t.Error("the marker stays although the check passed")
		}
		if got := order(t, r); !slices.Equal(got, servers) {
			t.Errorf("order %v, want the server restarts and the checks only", got)
		}
	})
	t.Run("old authority", func(t *testing.T) {
		t.Parallel()
		r := runRotateWith(t, nil, "STUB_OLD_AUTHORITY=1")
		if r.err == nil || !strings.Contains(r.out, "has the upstream authority 'old'") {
			t.Fatalf("error %v:\n%s", r.err, r.out)
		}
		for _, e := range order(t, r) {
			if strings.HasPrefix(e, "harness-restart") || e == "server-restart spire-server-1" {
				t.Errorf("a harness Deployment or the next server restarted after a failed check: %q", e)
			}
		}
		if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err != nil {
			t.Error("the marker went although the check failed")
		}
	})
}
