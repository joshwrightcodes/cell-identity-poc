// Package render tests the component render scripts with stub host commands.
package render

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

const stubBinary = "stub plugin binary"

// stubMgmtKey is the public key of mgmtd that the stub ConfigMap mgmt-signing-pub holds: the bytes 1 to 32.
const stubMgmtKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

// stubOperatorKey is the operator key that spec.pub of the stub ConfigMap operator-pub holds: the bytes 33 to 64.
// stubOperatorNext (the bytes 65 to 96) and stubOperatorOther (the bytes 97 to 128) are two more keys.
const (
	stubOperatorKey   = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A="
	stubOperatorNext  = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
	stubOperatorOther = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4A="
)

// stubMise answers "mise run hostsvc -- facts" for the cells below, "mise run mgmt -- records" with
// the records of dev-cell-1 and dev-cell-2, and runs the real pkigen for "mise run pki". The cell
// bad-facts fails the way hostsvc fails, and no-ip has no node address. STUB_RANDOM_SIG gives each
// record a new signature, STUB_FACTS_FAIL=<cells> makes the facts of those cells fail, STUB_FACTS_NOIP=<cells> gives them no node address, STUB_REVOKED=<cell> revokes one record, STUB_RECORD_NAME=<cell>=<name> signs the record of a cell with another name, and STUB_NO_MGMT makes mgmt fail.
const stubMise = `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$STUB_LOG"
case "$2" in
  hostsvc)
    # facts --registry answers the registry mirror: STUB_REGISTRY_IP sets its address, and STUB_REGISTRY_PORT sets its port, and STUB_REGISTRY_FAIL makes the call fail.
    if [[ "${4:-}" == facts && "${5:-}" == --registry ]]; then
      if [[ -n "${STUB_REGISTRY_FAIL:-}" ]]; then
        echo '{"level":"ERROR","msg":"hostsvc failed","error":"registry-mirror has no address on the kind network"}'; exit 1
      fi
      printf '{"name":"registry-mirror","address":"%s","port":%s,"host":"127.0.0.1:5001"}\n' "${STUB_REGISTRY_IP:-172.18.0.7}" "${STUB_REGISTRY_PORT:-5000}"
      exit 0
    fi
    cell="$6"
    # STUB_FACTS_FAIL and STUB_FACTS_NOIP name cells (space separated) whose facts fail, or have no node address.
    if [[ " ${STUB_FACTS_FAIL:-} " == *" $cell "* ]]; then
      echo '{"level":"ERROR","msg":"hostsvc failed","error":"cluster does not exist"}'; exit 1
    fi
    if [[ " ${STUB_FACTS_NOIP:-} " == *" $cell "* ]]; then
      printf '{"name":"%s","nodeIP":""}\n' "$cell"; exit 0
    fi
    case "$cell" in
      dev-cell-1) echo '{"name":"dev-cell-1","nodeIP":"10.9.0.1"}' ;;
      dev-cell-2) echo '{"name":"dev-cell-2","nodeIP":"10.9.0.2"}' ;;
      dev-cp) echo '{"name":"dev-cp","nodeIP":"10.9.0.9"}' ;;
      management) echo '{"name":"management","nodeIP":"10.9.0.10"}' ;;
      no-ip) echo '{"name":"no-ip","nodeIP":""}' ;;
      *) echo '{"level":"ERROR","msg":"hostsvc failed","error":"cluster does not exist"}'; exit 1 ;;
    esac ;;
  mgmt)
    # With STUB_NEXT_PUB set, mgmtd has staged a key: pubkey answers the live key, and status answers stagedKey, the SHA-256 of the
    # bytes of STUB_NEXT_PUB, or STUB_STAGED_KEY when that is set. STUB_STAGED_KEY alone makes status show a stagedKey while the
    # ConfigMap holds no next.pub.
    case "$4" in
      pubkey) printf '{"spec.pub":"%s"}\n' "${STUB_MGMT_KEY:-AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=}"; exit 0 ;;
      status)
        # STUB_CONNECTED=1 adds a fresh envd report that applied the signed revision, so the environment is connected.
        staged="${STUB_STAGED_KEY:-}"
        if [[ -z "$staged" && -n "${STUB_NEXT_PUB:-}" ]]; then staged="$(printf '%s' "$STUB_NEXT_PUB" | base64 -d | shasum -a 256 | cut -d' ' -f1)"; fi
        if [[ -n "${STUB_CONNECTED:-}" ]]; then
          printf '{"signed":{"epoch":1,"counter":1},"applied":{"epoch":1,"counter":1},"lastReportAt":"%s","stagedKey":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$staged"
        else
          printf '{"signed":{"epoch":1,"counter":1},"stagedKey":"%s"}\n' "$staged"
        fi
        exit 0 ;;
    esac
    [[ "$4" == records ]] || exit 2
    if [[ -n "${STUB_NO_MGMT:-}" ]]; then
      echo '{"level":"ERROR","msg":"mgmt failed","error":"pod mgmtd-0 is absent or not Ready"}'
      exit 1
    fi
    out='{}'
    for cell in dev-cell-1 dev-cell-2; do
      revoked=false
      [[ "${STUB_REVOKED:-}" != "$cell" ]] || revoked=true
      sig="sig-$cell"
      name="$cell"
      [[ "${STUB_RECORD_NAME:-}" != "$cell="* ]] || name="${STUB_RECORD_NAME#*=}"
      [[ -z "${STUB_RANDOM_SIG:-}" ]] || sig="$RANDOM$RANDOM"
      payload="$(printf '{"name":"%s","env":"%s","revoked":%s}' "$name" "${STUB_RECORD_ENV:-${POC_ENV:-dev}}" "$revoked" | base64 | tr -d '\n')"
      out="$(jq -c --arg c "$cell" --arg p "$payload" --arg s "$sig" '.[$c] = {payloadType: "application/vnd.poc.cell-record+json", payload: $p, signatures: [{keyid: "", sig: $s}]}' <<<"$out")"
    done
    echo "$out"
    ;;
  pki) shift 3; exec "$STUB_PKIGEN" "$@" ;;
  bundlectl) shift 3; cd "$STUB_REPO" && exec go run ./cmd/bundlectl "$@" ;;
  approverctl) shift 3; cd "$STUB_REPO" && exec go run ./cmd/approverctl "$@" ;;
  *) exit 2 ;;
esac
`

// stubOras serves one image manifest and its last layer. STUB_NO_REGISTRY makes every fetch fail.
// STUB_BAD_MANIFEST serves a manifest, and STUB_BAD_LAYER a layer, whose digest does not match.
const stubOras = `#!/usr/bin/env bash
set -euo pipefail
echo "oras $*" >>"$STUB_LOG"
[[ -z "${STUB_NO_REGISTRY:-}" ]] || exit 1
out=-
args=()
while (($#)); do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
case "${args[0]} ${args[1]}" in
  "manifest fetch") src="$STUB_MANIFEST_FILE"; [[ -z "${STUB_BAD_MANIFEST:-}" ]] || src="$STUB_MANIFEST_FILE.bad" ;;
  "blob fetch") src="$STUB_LAYER_FILE"; [[ -z "${STUB_BAD_LAYER:-}" ]] || src="$STUB_MANIFEST_FILE" ;;
  *) exit 2 ;;
esac
if [[ "$out" == - ]]; then cat "$src"; else cat "$src" >"$out"; fi
`

// stubKubectl answers "get configmap mgmt-signing-pub" with the key stubMgmtKey (STUB_MGMT_KEY
// replaces it, and STUB_NO_MGMT_KEY makes the ConfigMap absent), and "get pod mgmtd-0" with no
// status, so the key helper makes no call to mgmtd. It answers "get configmap mgmt-spec-key" with
// STUB_PINNED_KEY, which is empty by default, so the key is a first pin. It answers "spire-server bundle show" with the
// file STUB_BUNDLE_FILE, and in the context
// kind-management with STUB_MGMT_BUNDLE_FILE, the root of mgmt.poc.internal. It answers
// "api-resources" with a fixed table, or fails with STUB_NO_API. STUB_NO_SERVER
// makes it fail the way kubectl does when the pod is missing, and STUB_BAD_BUNDLE adds a line
// that is not PEM. It answers "get statefulset spire-server" with the name, or with nothing under
// STUB_NO_STS, whatever STUB_NO_SERVER says. STUB_NO_SERVER_IN=<cluster> makes it fail the way
// STUB_NO_SERVER does, but only in that cluster. STUB_SERVER0_DOWN_IN=<cluster> fails only the exec into spire-server-0 in that
// cluster, so another server pod answers.
//
// It answers "get configmap approvers" with directory.json set to STUB_APPROVERS, an empty ConfigMap under STUB_APPROVERS_EMPTY, an
// absent one by default, and a failure under STUB_APPROVERS_FAIL.
//
// It answers "get configmap operator-pub" with spec.pub stubOperatorKey (STUB_OPERATOR_KEY replaces it) and next.pub
// STUB_OPERATOR_NEXT when that is set. STUB_NO_OPERATOR_PUB makes the ConfigMap absent, and STUB_OPERATOR_PUB_FAIL makes the
// read fail. The live pins of the cluster are absent unless STUB_LIVE_PIN_ENVD, STUB_LIVE_PIN_GATEWAY, STUB_LIVE_PIN_MGMTD or
// STUB_LIVE_PIN_SERVER sets their keys, joined with commas: keys.pub of envd-system/operator-key, gateway-system/operator-key and
// mgmt-system/operator-key, and operator_public_keys in server.conf of spire-system/spire-server.
const stubKubectl = `#!/usr/bin/env bash
set -euo pipefail
echo "kubectl $*" >>"$STUB_LOG"
if [[ " $* " == *" get configmap operator-pub "* ]]; then
  [[ -z "${STUB_OPERATOR_PUB_FAIL:-}" ]] || { echo 'error: the server is currently unable to handle the request' >&2; exit 1; }
  [[ -z "${STUB_NO_OPERATOR_PUB:-}" ]] || exit 0
  jq -cn --arg spec "${STUB_OPERATOR_KEY:-ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=}" --arg next "${STUB_OPERATOR_NEXT:-}" \
    '{data: ({"spec.pub": $spec, "spec.name": "poc/operator/20261120T093000Z"} + (if $next == "" then {} else {"next.pub": $next} end))}'
  exit 0
fi
if [[ " $* " == *" get configmap operator-key "* ]]; then
  pin=""
  case " $* " in
    *" -n envd-system "*) pin="${STUB_LIVE_PIN_ENVD:-}" ;;
    *" -n gateway-system "*) pin="${STUB_LIVE_PIN_GATEWAY:-}" ;;
    *" -n mgmt-system "*) pin="${STUB_LIVE_PIN_MGMTD:-}" ;;
  esac
  [[ -z "$pin" ]] || jq -cn --arg p "$pin" '{data: {"keys.pub": (($p | gsub(","; "\n")) + "\n")}}'
  exit 0
fi
if [[ " $* " == *" get configmap spire-server "* ]]; then
  [[ -z "${STUB_LIVE_PIN_SERVER:-}" ]] || jq -cn --arg p "$STUB_LIVE_PIN_SERVER" \
    '{data: {"server.conf": ("plugins {\n  operator_public_keys = [" + ($p | split(",") | map("\"" + . + "\"") | join(", ")) + "]\n}\n")}}'
  exit 0
fi
if [[ " $* " == *" get configmap approvers "* ]]; then
  # STUB_APPROVERS is the exact value of key directory.json. Without it the ConfigMap is absent, and --ignore-not-found prints nothing.
  [[ -z "${STUB_APPROVERS_FAIL:-}" ]] || { echo 'error: the server is currently unable to handle the request' >&2; exit 1; }
  [[ -z "${STUB_APPROVERS:-}" ]] || jq -cn --arg d "$STUB_APPROVERS" '{data: {"directory.json": $d}}'
  [[ -z "${STUB_APPROVERS_EMPTY:-}" ]] || echo '{"data":{}}'
  exit 0
fi
if [[ " $* " == *" get configmap keysets "* ]]; then
  # STUB_KEYSETS is the data object of ConfigMap mgmt-system/keysets as JSON. Without it the ConfigMap is absent.
  [[ -z "${STUB_KEYSETS_FAIL:-}" ]] || { echo 'error: the server is currently unable to handle the request' >&2; exit 1; }
  [[ -z "${STUB_KEYSETS:-}" ]] || jq -cn --argjson d "$STUB_KEYSETS" '{data: $d}'
  exit 0
fi
if [[ " $* " == *" get configmap keyset-state "* ]]; then
  # STUB_KEYSET_STATE is the exact value of key keysets.json of ConfigMap cell-ops-system/keyset-state of the cell.
  [[ -z "${STUB_KEYSET_STATE_FAIL:-}" ]] || { echo 'error: the server is currently unable to handle the request' >&2; exit 1; }
  [[ -z "${STUB_KEYSET_STATE:-}" ]] || jq -cn --arg d "$STUB_KEYSET_STATE" '{data: {"keysets.json": $d}}'
  exit 0
fi
if [[ " $* " == *" get configmap mgmt-signing-pub "* ]]; then
  if [[ -n "${STUB_NO_MGMT_KEY:-}" ]]; then
    echo 'Error from server (NotFound): configmaps "mgmt-signing-pub" not found' >&2
    exit 1
  fi
  if [[ -n "${STUB_NEXT_PUB:-}" ]]; then
    printf '{"data":{"spec.pub":"%s","next.pub":"%s"}}\n' "${STUB_MGMT_KEY:-AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=}" "$STUB_NEXT_PUB"
  else
    printf '{"data":{"spec.pub":"%s"}}\n' "${STUB_MGMT_KEY:-AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=}"
  fi
  exit 0
fi
if [[ " $* " == *" get configmap mgmt-spec-key "* ]]; then
  printf '%s' "${STUB_PINNED_KEY:-}"
  exit 0
fi
if [[ " $* " == *" get pod mgmtd-0 "* ]]; then
  # mgmtd-0 is Ready only when the test stages a key, so the key helper checks the staged key against mgmtd.
  # STUB_MGMTD_DOWN keeps it not Ready while a key is staged.
  if [[ -n "${STUB_NEXT_PUB:-}${STUB_STAGED_KEY:-}" && -z "${STUB_MGMTD_DOWN:-}" ]]; then printf 'True'; fi
  exit 0
fi
if [[ " $* " == *" get node "* ]]; then
  echo 10.9.0.7
  exit 0
fi
if [[ " $* " == *" api-resources "* ]]; then
  [[ -z "${STUB_NO_API:-}" ]] || exit 1
  cat <<'TABLE'
configmaps                          cm           v1                                true         ConfigMap
events                              ev           v1                                true         Event
namespaces                          ns           v1                                false        Namespace
pods                                po           v1                                true         Pod
secrets                                          v1                                true         Secret
serviceaccounts                     sa           v1                                true         ServiceAccount
services                            svc          v1                                true         Service
validatingwebhookconfigurations                  admissionregistration.k8s.io/v1   false        ValidatingWebhookConfiguration
customresourcedefinitions           crd,crds     apiextensions.k8s.io/v1           false        CustomResourceDefinition
deployments                         deploy       apps/v1                           true         Deployment
statefulsets                        sts          apps/v1                           true         StatefulSet
events                              ev           events.k8s.io/v1                  true         Event
clusterroles                                     rbac.authorization.k8s.io/v1      false        ClusterRole
authorizationpolicies               ap           security.istio.io/v1              true         AuthorizationPolicy
TABLE
  exit 0
fi
if [[ " $* " == *" get statefulset spire-server "* ]]; then
  [[ -n "${STUB_NO_STS:-}" ]] || echo statefulset.apps/spire-server
  exit 0
fi
if [[ -n "${STUB_SERVER0_DOWN_IN:-}" && " $* " == *" --context kind-$STUB_SERVER0_DOWN_IN "* && " $* " == *" exec spire-server-0 "* ]]; then
  echo 'error: unable to upgrade connection: container not found ("spire-server")' >&2
  exit 1
fi
if [[ -n "${STUB_NO_SERVER_IN:-}" && " $* " == *" --context kind-$STUB_NO_SERVER_IN "* ]]; then
  echo "Error from server (NotFound): pods \"spire-server-0\" not found" >&2
  exit 1
fi
if [[ -n "${STUB_NO_SERVER:-}" ]]; then
  echo 'Error from server (NotFound): pods "spire-server-0" not found' >&2
  exit 1
fi
if [[ " $* " == *" --context kind-management "* ]]; then
  cat "$STUB_MGMT_BUNDLE_FILE"
  exit 0
fi
cat "$STUB_BUNDLE_FILE"
[[ -z "${STUB_BAD_BUNDLE:-}" ]] || echo "not a certificate"
`

// stubDocker answers the node checks of scripts/gate-traces.sh. Every node has the address 10.9.0.7
// unless STUB_DOCKER_IP sets another one. STUB_KEYTEST_TRACE names a cell whose node holds a trace of
// the key rotation test, and STUB_NO_NODE_IP names cells with no node address. It also answers getent for host.docker.internal in a node container.
const stubDocker = `#!/usr/bin/env bash
set -euo pipefail
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  inspect)
    # STUB_NO_NODE_IP names the cells (space separated) whose node container has no address on the network kind.
    name="${*: -1}"
    if [[ " ${STUB_NO_NODE_IP:-} " == *" ${name%-control-plane} "* ]]; then echo " "; else echo "${STUB_DOCKER_IP:-10.9.0.7} "; fi ;;
  exec)
    if [[ " $* " == *" getent ahostsv4 host.docker.internal "* ]]; then
      # STUB_GETENT replaces the answer. The default is one address in three socket types.
      printf '%b' "${STUB_GETENT:-192.168.5.2 STREAM host.docker.internal\\n192.168.5.2 DGRAM\\n192.168.5.2 RAW\\n}"
      exit 0
    fi
    # The clock of a node, which the operator key helper compares with the time of the newest envd report.
    if [[ " $* " == *" date +%s "* ]]; then
      date +%s
      exit 0
    fi
    if [[ "$2" == "${STUB_KEYTEST_TRACE:-none}-control-plane" ]]; then
      echo "/etc/kubernetes/manifests/kube-apiserver.yaml names the test key"
    fi ;;
  *) exit 1 ;;
esac
`

// stubKind answers "kind get clusters" with the five clusters of the harness, or with the names in
// STUB_KIND_CLUSTERS (one for each word). STUB_KIND_CLUSTERS=none prints kind's message for no cluster.
const stubKind = `#!/usr/bin/env bash
set -euo pipefail
echo "kind $*" >>"$STUB_LOG"
[[ "$*" == "get clusters" ]] || exit 2
[[ -z "${STUB_KIND_FAIL:-}" ]] || exit 1
case "${STUB_KIND_CLUSTERS:-management dev-cp dev-cell-1 dev-cell-2 rogue}" in
  none) echo "No kind clusters found." >&2 ;;
  *) printf '%s\n' ${STUB_KIND_CLUSTERS:-management dev-cp dev-cell-1 dev-cell-2 rogue} ;;
esac
`

// stubHostsvcServe stands for scripts/hostsvc-serve.sh. It runs no process: start does nothing,
// status prints a fixed certificate SHA-256 (STUB_HOSTSVC_SHA overrides it), and pin prints the
// certificate in STUB_PIN_FILE. STUB_HOSTSVC_FAIL makes start fail.
const stubHostsvcServe = `#!/usr/bin/env bash
set -euo pipefail
echo "hostsvc-serve $*" >>"$STUB_LOG"
case "$1" in
  start) [[ -z "${STUB_HOSTSVC_FAIL:-}" ]] || { echo "the host service does not start" >&2; exit 1; } ;;
  status) printf '{"running":true,"pid":4242,"cert_sha256":"%s","root_sha256":"","expires_soon":false,"last_error":""}\n' \
    "${STUB_HOSTSVC_SHA:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
  pin) cat "$STUB_PIN_FILE" ;;
  *) exit 2 ;;
esac
`

type result struct {
	stdout, stderr string
	err            error
	log            string
	// digest is the manifest digest of the stub image that the render must pin.
	digest string
	// bundle is the PEM trust bundle that the stub server prints.
	bundle string
}

var (
	pkigenOnce sync.Once
	pkigenPath string
	pkigenErr  error
)

// pkigen builds cmd/pkigen once for every test in the package.
func pkigen(t *testing.T) string {
	t.Helper()
	pkigenOnce.Do(func() {
		dir, err := os.MkdirTemp("", "render-pkigen")
		if err != nil {
			pkigenErr = err
			return
		}
		pkigenPath = filepath.Join(dir, "pkigen")
		out, err := exec.Command("go", "build", "-o", pkigenPath, "../../cmd/pkigen").CombinedOutput()
		if err != nil {
			pkigenErr = fmt.Errorf("build pkigen: %v: %s", err, out)
		}
	})
	if pkigenErr != nil {
		t.Fatal(pkigenErr)
	}
	return pkigenPath
}

var caCache sync.Map

// caPEM returns a self-signed CA certificate with the URI SAN spiffe://<td>. Every render in the
// package gets the same certificate for one trust domain, so renders differ only by their inputs.
func caPEM(t *testing.T, td string) string {
	t.Helper()
	if v, ok := caCache.Load(td); ok {
		return v.(string)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://" + td)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := caCache.LoadOrStore(td, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return v.(string)
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// serverFacts are the cluster facts of build/<cluster>/facts.env that the server render reads.
var serverFacts = []string{"API_SERVER_IPS=172.18.0.4", "API_SERVER_PORT=6443", "API_SERVICE_IP=10.111.0.1", "DNS_SERVICE_IP=10.111.0.10"}

// render renders the server with the settings of an environment server like dev-cp, with no local
// workload. The env values override them.
func render(t *testing.T, env ...string) result {
	t.Helper()
	defaults := []string{"CELL_NAME=management", "SPIRE_SVID_TTL=1m", "SPIRE_TRUST_DOMAIN=dev.env.poc.internal", "SPIRE_UPSTREAM=disk",
		"SPIRE_CELL_SUBJECTS=cell-identity-system/celld=celld", "SECRET_STORE_NAMESPACES=spire-system"}
	return renderScript(t, "spire-server", "/ko-app/cluster-jwt-server", append(append(defaults, serverFacts...), env...)...)
}

// renderCell renders the server with cells/common.env and cells/<cluster>.env, as hydrate does.
func renderCell(t *testing.T, cluster string, env ...string) result {
	t.Helper()
	return renderScript(t, "spire-server", "/ko-app/cluster-jwt-server", append(append([]string{"STUB_CELL=" + cluster}, serverFacts...), env...)...)
}

// hydrated replaces @CELL_NAME@ as scripts/hydrate.sh does.
func hydrated(out, cluster string) string {
	return strings.ReplaceAll(out, "@CELL_NAME@", cluster)
}

// cellEnvKeys returns every setting name of cells/*.env. mise loads the file of one cluster into
// the environment of go test, so the stub runner drops these names, and a render reads only the
// settings that a test passes.
func cellEnvKeys(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("../../cells/*.env")
	if err != nil || len(files) == 0 {
		t.Fatalf("no cells/*.env files: %v", err)
	}
	keys := map[string]bool{"CELL": true}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if k, _, ok := strings.Cut(line, "="); ok && regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`).MatchString(k) {
				keys[k] = true
			}
		}
	}
	return keys
}

// renderScript runs the render script of a component with stub host commands.
func renderScript(t *testing.T, component, binary string, env ...string) result {
	t.Helper()
	script, err := filepath.Abs("../../components/" + component + "/render.sh")
	if err != nil {
		t.Fatal(err)
	}
	return runStubbed(t, binary, "", []string{script}, env...)
}

// runStubbed runs argv with stub host commands and stdin. The stub image holds one file at binary,
// and every image in images.env pins that stub image. STUB_IMAGES=missing and STUB_IMAGES=stale
// make images.env missing or older than the Go sources. STUB_TRUST_DOMAIN sets the trust domain of
// the bundle that the stub server prints. STUB_CELL=<cluster> loads cells/common.env and
// cells/<cluster>.env first, as hydrate does. The other values of env then override them.
// STUB_SLOW_YQ=<text> slows each yq call whose arguments contain the text (testtool.SlowWrapper).
func runStubbed(t *testing.T, binary, stdin string, argv []string, env ...string) result {
	t.Helper()
	testtool.Need(t, "yq", "jq", "tar", "bash", "go")
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	opts := map[string]string{}
	for _, e := range env {
		if k, v, ok := strings.Cut(e, "="); ok && strings.HasPrefix(k, "STUB_") {
			opts[k] = v
		}
	}
	write("mise", stubMise, 0o755)
	write("oras", stubOras, 0o755)
	write("kubectl", stubKubectl, 0o755)
	write("docker", stubDocker, 0o755)
	write("kind", stubKind, 0o755)
	if match := opts["STUB_SLOW_YQ"]; match != "" {
		write("yq", testtool.SlowWrapper("yq", match), 0o755)
	}
	hostsvcServe := write("hostsvc-serve", stubHostsvcServe, 0o755)
	layerBytes := layerTarGz(t, binary)
	layer := write("layer.tar.gz", string(layerBytes), 0o644)
	manifestBytes := []byte(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"digest":"sha256:0000"},{"digest":"` + digestOf(layerBytes) + `"}]}`)
	manifest := write("manifest.json", string(manifestBytes), 0o644)
	write("manifest.json.bad", string(manifestBytes)+" ", 0o644)
	digest := digestOf(manifestBytes)
	var images strings.Builder
	for _, repo := range []string{"netprobe", "cluster-jwt-server", "cluster-jwt-agent", "celld", "cell-proxy", "viewkeys", "relay", "mgmtd", "envd", "cell-controller", "cellgw"} {
		fmt.Fprintf(&images, "IMAGE_%s=localhost:5001/%s@%s\n", strings.ToUpper(strings.ReplaceAll(repo, "-", "_")), repo, digest)
	}
	imagesFile := write("images.env", images.String(), 0o644)
	stampFile := write("images.stamp", "", 0o644)
	switch opts["STUB_IMAGES"] {
	case "missing":
		imagesFile = filepath.Join(dir, "no-images.env")
	case "stale":
		old := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := os.Chtimes(stampFile, old, old); err != nil {
			t.Fatal(err)
		}
	}
	td := "dev.env.poc.internal"
	if v := opts["STUB_TRUST_DOMAIN"]; v != "" {
		td = v
	}
	bundle := caPEM(t, td)
	bundleFile := write("bundle.pem", bundle, 0o644)
	mgmtBundleFile := write("mgmt-bundle.pem", caPEM(t, "mgmt.poc.internal"), 0o644)
	logFile := filepath.Join(dir, "mise.log")

	if cell := opts["STUB_CELL"]; cell != "" {
		common, _ := filepath.Abs("../../cells/common.env")
		file, _ := filepath.Abs("../../cells/" + cell + ".env")
		var overrides []string
		for _, e := range env {
			if !strings.HasPrefix(e, "STUB_") {
				overrides = append(overrides, e)
			}
		}
		argv = append([]string{"bash", "-c", `set -a; source "$1"; source "$2"; set +a; shift 2
for kv in "${@:2}"; do export "$kv"; done
exec "$1"`, "_", common, file, argv[0]}, overrides...)
	}
	cellKeys := cellEnvKeys(t)
	var base []string
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !cellKeys[k] && k != "BUILD_ROOT" && k != "POC_BUILD_ROOT" {
			base = append(base, e)
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	agentBundles, _ := filepath.Abs("testdata/agent-bundles")
	cmd.Env = append(base,
		"AGENT_BUNDLES="+agentBundles,
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+logFile, "STUB_LAYER_FILE="+layer, "STUB_MANIFEST_FILE="+manifest,
		"STUB_BUNDLE_FILE="+bundleFile, "STUB_MGMT_BUNDLE_FILE="+mgmtBundleFile, "STUB_PKIGEN="+pkigen(t), "IMAGES_ENV="+imagesFile,
		"HOSTSVC_SERVE="+hostsvcServe, "STUB_PIN_FILE="+write("hostsvc.crt", caPEM(t, "host.docker.internal"), 0o644),
		"STUB_REPO="+repoRoot(t), "POC_ENV="+commonEnv(t, "POC_ENV"),
		// An empty build root keeps the operator key lookup away from build/operator/key.env of the checkout.
		"POC_BUILD_ROOT="+t.TempDir())
	cmd.Env = append(cmd.Env, env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	logData, _ := os.ReadFile(logFile)
	return result{stdout.String(), stderr.String(), err, string(logData), digest, bundle}
}

// repoRoot returns the absolute path of the repository root.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func layerTarGz(t *testing.T, binary string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "ko-app", Typeflag: tar.TypeDir, Mode: 0o555}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: binary, Mode: 0o555, Size: int64(len(stubBinary))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(stubBinary)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type object map[string]any

func docs(t *testing.T, out string) map[string]object {
	t.Helper()
	return docsIn(t, out, "spire-system")
}

// clusterScoped lists the cluster-scoped kinds that a render can print.
var clusterScoped = []string{"Namespace", "CustomResourceDefinition", "ClusterRole", "ClusterRoleBinding",
	"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}

// docsIn parses the render output by kind and name. Every namespaced object must be in ns, and no
// Namespace other than ns may appear. The cell-identity render also holds the objects of the namespaces
// cell-ops-system (TestCellOpsNamespace), argocd and cell-system (TestCelldRBACExact, TestCellStorePlanePolicy),
// and docsIn skips them for ns cell-identity-system.
func docsIn(t *testing.T, out, ns string) map[string]object {
	t.Helper()
	byKey := map[string]object{}
	for _, d := range regexp.MustCompile(`(?m)^---$`).Split(out, -1) {
		if strings.TrimSpace(d) == "" {
			continue
		}
		var o object
		if err := yaml.Unmarshal([]byte(d), &o); err != nil {
			t.Fatalf("output document does not parse: %v\n%s", err, d)
		}
		if o == nil {
			continue
		}
		key := get[string](t, o, "kind") + "/" + get[string](t, o, "metadata", "name")
		if ns == "cell-identity-system" {
			// The render also holds the objects that the celld account needs in cell-ops-system, argocd and cell-system.
			if other, _ := lookup(o, "metadata", "namespace"); other == "cell-ops-system" || other == "argocd" || other == "cell-system" || key == "Namespace/cell-ops-system" {
				continue
			}
		}
		if _, dup := byKey[key]; dup {
			t.Fatalf("%s appears twice", key)
		}
		got, _ := lookup(o, "metadata", "namespace")
		switch kind := get[string](t, o, "kind"); {
		case kind == "Namespace" && key != "Namespace/"+ns:
			t.Fatalf("render prints %s, want only Namespace/%s", key, ns)
		case slices.Contains(clusterScoped, kind):
			if got != nil {
				t.Fatalf("cluster-scoped %s has namespace %v", key, got)
			}
		case got != ns:
			t.Fatalf("%s has namespace %v, want %s", key, got, ns)
		}
		byKey[key] = o
	}
	return byKey
}

func lookup(v any, path ...any) (any, bool) {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				if o, isObj := v.(object); isObj {
					m, ok = map[string]any(o), true
				}
			}
			if !ok {
				return nil, false
			}
			if v, ok = m[k]; !ok {
				return nil, false
			}
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil, false
			}
			v = l[k]
		}
	}
	return v, true
}

func get[T any](t *testing.T, v any, path ...any) T {
	t.Helper()
	x, ok := lookup(v, path...)
	if !ok {
		t.Fatalf("no value at %v", path)
	}
	typed, ok := x.(T)
	if !ok {
		t.Fatalf("value at %v is %T", path, x)
	}
	return typed
}

func named(t *testing.T, list []any, name string) map[string]any {
	t.Helper()
	for _, x := range list {
		if m, ok := x.(map[string]any); ok && m["name"] == name {
			return m
		}
	}
	t.Fatalf("no item named %q", name)
	return nil
}

// TestRenderSpireServer renders the environment server with cells/dev-cp.env. It keeps the M2
// checks, and checks the k8s_psat path for the dev-cp plane workload cp/otel.
func TestRenderSpireServer(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docs(t, hydrated(r.stdout, "dev-cp"))

	t.Run("k8s_psat admits the plane workloads cp/otel, envd, cp/gateway and cp/cell-controller", func(t *testing.T) {
		checkPSAT(t, objs, "dev-cp", "dev.env.poc.internal", map[string]string{"cp/otel": "observability-system/otel-uplink", "envd": "envd-system/envd", "cp/gateway": "gateway-system/cell-gateway", "cp/cell-controller": "cell-controller-system/cell-controller"},
			"envd-system/envd", "observability-system/otel-uplink", "gateway-system/cell-gateway", "cell-controller-system/cell-controller")
	})

	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(r.stdout, -1); slices.ContainsFunc(left, func(s string) bool { return s != "@CELL_NAME@" }) {
		t.Fatalf("render left tokens %v", left)
	}
	if strings.Contains(r.log, "hostsvc -- facts --cluster dev-cell") {
		t.Fatalf("render read the node address of a cell, which only the envd render needs; it ran:\n%s", r.log)
	}

	// The external-secrets bundle holds Namespace spire-system, because the Role of the operator
	// lives there and comes in an earlier sync wave. Two bundles must not hold one object.
	t.Run("the bundle holds no Namespace", func(t *testing.T) {
		for key := range objs {
			if strings.HasPrefix(key, "Namespace/") {
				t.Fatalf("render contains %s", key)
			}
		}
	})

	t.Run("the namespace denies by default and the bundle has no rule for the agent nodes", func(t *testing.T) {
		deny := objs["NetworkPolicy/default-deny"]
		if types := get[[]any](t, deny, "spec", "policyTypes"); len(types) != 2 || len(get[map[string]any](t, deny, "spec", "podSelector")) != 0 {
			t.Fatalf("default-deny spec is %v", deny["spec"])
		}
		if _, ok := lookup(deny, "spec", "ingress"); ok {
			t.Fatal("default-deny has ingress rules")
		}
		if _, ok := objs["NetworkPolicy/spire-server-agents"]; ok {
			t.Fatal("the render has NetworkPolicy spire-server-agents, and the harness plane policy spire-system/plane-cells admits the agent nodes")
		}
	})

	t.Run("service exposes only the server API with the client address kept", func(t *testing.T) {
		svc := objs["Service/spire-server"]
		ports := get[[]any](t, svc, "spec", "ports")
		if get[string](t, svc, "spec", "type") != "NodePort" || get[string](t, svc, "spec", "externalTrafficPolicy") != "Local" ||
			len(ports) != 1 || get[float64](t, ports[0], "nodePort") != 30081 || get[float64](t, ports[0], "port") != 8081 {
			t.Fatalf("service spec is %v", svc["spec"])
		}
	})

	t.Run("statefulset", func(t *testing.T) {
		pod := get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
		if pod["automountServiceAccountToken"] != false {
			t.Fatal("the pod mounts a ServiceAccount token")
		}
		sc := get[map[string]any](t, pod, "securityContext")
		if sc["runAsNonRoot"] != true || sc["runAsUser"] != float64(1000) || get[string](t, sc, "seccompProfile", "type") != "RuntimeDefault" {
			t.Fatalf("pod securityContext is %v", sc)
		}
		containers := append(get[[]any](t, pod, "initContainers"), get[[]any](t, pod, "containers")...)
		if len(containers) != 6 {
			t.Fatalf("got %d containers, want install-plugin, stage, spire-server, spire-controller-manager, agent-ban and attest-gate", len(containers))
		}
		for _, c := range containers {
			name := get[string](t, c, "name")
			if image := get[string](t, c, "image"); !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(image) {
				t.Fatalf("%s image %q is not pinned by digest", name, image)
			}
			csc := get[map[string]any](t, c, "securityContext")
			if csc["allowPrivilegeEscalation"] != false || csc["readOnlyRootFilesystem"] != true ||
				!slices.Equal(get[[]any](t, csc, "capabilities", "drop"), []any{"ALL"}) {
				t.Fatalf("%s securityContext is %v", name, csc)
			}
			if _, ok := c.(map[string]any)["ports"]; ok && name != "spire-server" && name != "attest-gate" {
				t.Fatalf("%s declares ports", name)
			}
		}
		if got := get[string](t, containers[0], "image"); got != "localhost:5001/cluster-jwt-server@"+r.digest {
			t.Fatalf("plugin image is %q", got)
		}
		if ann := get[string](t, objs["StatefulSet/spire-server"], "spec", "template", "metadata", "annotations", "cell.poc.internal/config-checksum"); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(ann) {
			t.Fatalf("config checksum annotation is %q", ann)
		}

		volumes := get[[]any](t, pod, "volumes")
		// envd writes ConfigMap cell-records, so the records volume is an optional ConfigMap volume, and
		// the render prints no ConfigMap cell-record-*.
		records := named(t, volumes, "records")
		if get[string](t, records, "configMap", "name") != "cell-records" || get[bool](t, records, "configMap", "optional") != true {
			t.Fatalf("the records volume is %v, want the optional ConfigMap cell-records", records)
		}
		if _, ok := records["projected"]; ok {
			t.Fatalf("the records volume is projected: %v", records)
		}
		for key := range objs {
			if strings.HasPrefix(key, "ConfigMap/cell-record") {
				t.Fatalf("the render prints %s", key)
			}
		}
		upstream := named(t, volumes, "upstream-all")
		if get[string](t, upstream, "secret", "secretName") != "spire-upstream" {
			t.Fatal("upstream-all volume does not use Secret spire-upstream")
		}
		if staged := named(t, volumes, "staged"); get[string](t, staged, "emptyDir", "medium") != "Memory" || get[string](t, staged, "emptyDir", "sizeLimit") != "1Mi" {
			t.Fatalf("staged volume is %v, want an emptyDir in memory of 1Mi", staged)
		}
	})

	t.Run("server config", func(t *testing.T) {
		text := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
		var top map[string]any
		if err := hcl.Decode(&top, text); err != nil {
			t.Fatalf("server.conf does not parse: %v", err)
		}
		if len(top) != 3 || top["server"] == nil || top["plugins"] == nil || top["telemetry"] == nil {
			t.Fatalf("server.conf top-level blocks: %v; want only server, plugins and telemetry, so no health listener", keysOf(top))
		}
		checkPrometheus(t, text)
		var conf struct {
			Server struct {
				TrustDomain     string `hcl:"trust_domain"`
				BindPort        int    `hcl:"bind_port"`
				SocketPath      string `hcl:"socket_path"`
				LogFormat       string `hcl:"log_format"`
				PruneTOFU       bool   `hcl:"prune_tofu_nodes"`
				CATTL           string `hcl:"ca_ttl"`
				AgentTTL        string `hcl:"agent_ttl"`
				X509TTL         string `hcl:"default_x509_svid_ttl"`
				PruneExpiredFor string `hcl:"prune_attested_nodes_expired_for"`
				RateLimit       struct {
					Attestation *bool `hcl:"attestation"`
				} `hcl:"ratelimit"`
			} `hcl:"server"`
		}
		if err := hcl.Decode(&conf, text); err != nil {
			t.Fatal(err)
		}
		s := conf.Server
		if s.TrustDomain != "dev.env.poc.internal" || s.BindPort != 8081 || s.LogFormat != "json" || !s.PruneTOFU ||
			s.PruneExpiredFor == "" || s.RateLimit.Attestation == nil || *s.RateLimit.Attestation ||
			s.SocketPath != "/run/spire/sockets/api.sock" {
			t.Fatalf("server block is %+v", s)
		}
		if s.CATTL != "24h" || s.AgentTTL != "1m" || s.X509TTL != "1m" {
			t.Fatalf("lifetimes: ca_ttl %q, agent_ttl %q, default_x509_svid_ttl %q; want 24h, and SPIRE_SVID_TTL 1m for both SVIDs", s.CATTL, s.AgentTTL, s.X509TTL)
		}

		sum := sha256.Sum256([]byte(stubBinary))
		for _, want := range []string{
			`plugin_checksum = "` + hex.EncodeToString(sum[:]) + `"`,
			// Only the key of mgmtd signs records, and the plugin reloads and keeps its marks on the data volume.
			`record_public_keys = ["` + stubMgmtKey + `"]`,
			`reload_interval = "10s"`,
			`marks_file = "/run/spire/data/cluster_jwt-marks.json"`,
			`UpstreamAuthority "disk"`,
			`bundle_file_path = "/run/spire/staged/root.crt"`,
			`records_dir = "/run/spire/records"`,
			// Three times the slowest challenge reply of the gate:m2 runs, with a floor of 10s.
			`challenge_timeout = "10s"`,
			// The upstream authority signs a new CA after each restart, so the keys stay in memory.
			`KeyManager "memory"`,
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("server.conf lacks %q", want)
			}
		}
		if strings.Contains(text, `KeyManager "disk"`) {
			t.Fatal("the dev-cp server keeps its CA key on disk")
		}
	})

	t.Run("controller manager config", func(t *testing.T) {
		var cm map[string]any
		if err := yaml.Unmarshal([]byte(get[string](t, objs["ConfigMap/spire-controller-manager"], "data", "config.yaml")), &cm); err != nil {
			t.Fatal(err)
		}
		if cm["kind"] != "ControllerManagerConfig" || cm["entryIDPrefix"] != "poc" || cm["clusterDomain"] == "" ||
			cm["staticManifestPath"] != "/run/spire/entries" || cm["spireServerSocketPath"] != "/run/spire/sockets/api.sock" ||
			cm["trustDomain"] != "dev.env.poc.internal" || cm["logEncoding"] != "json" {
			t.Fatalf("config is %v", cm)
		}
		if _, ok := cm["entryIDPrefixCleanup"]; ok {
			t.Fatal("entryIDPrefixCleanup is set")
		}
		rec := get[map[string]any](t, cm, "reconcile")
		if rec["clusterStaticEntries"] != true || rec["clusterFederatedTrustDomains"] != false || rec["clusterSPIFFEIDs"] != false {
			t.Fatalf("reconcile is %v", rec)
		}
		if get[string](t, cm, "metrics", "bindAddress") != "0" || get[string](t, cm, "health", "healthProbeBindAddress") != "0" {
			t.Fatal("the controller manager opens a metrics or health listener")
		}
	})

	t.Run("external secret fills the upstream Secret from the cluster store", func(t *testing.T) {
		es, ok := objs["ExternalSecret/spire-upstream"]
		if !ok {
			t.Fatal("render prints no ExternalSecret spire-upstream")
		}
		if get[string](t, es, "apiVersion") != "external-secrets.io/v1" {
			t.Fatalf("apiVersion is %v", es["apiVersion"])
		}
		if opts := get[string](t, es, "metadata", "annotations", "argocd.argoproj.io/sync-options"); !strings.Contains(opts, "SkipDryRunOnMissingResource=true") {
			t.Fatalf("sync options are %q", opts)
		}
		spec := get[map[string]any](t, es, "spec")
		if get[string](t, spec, "secretStoreRef", "kind") != "SecretStore" || get[string](t, spec, "secretStoreRef", "name") != "poc-secrets" {
			t.Fatalf("secretStoreRef is %v", spec["secretStoreRef"])
		}
		if get[string](t, spec, "target", "name") != "spire-upstream" || get[string](t, spec, "target", "creationPolicy") != "Owner" {
			t.Fatalf("target is %v", spec["target"])
		}
		// A template stops ESO from copying the Argo CD annotations of the ExternalSecret to the Secret.
		tpl := get[map[string]any](t, spec, "target", "template")
		if _, ok := tpl["metadata"]; !ok {
			t.Fatal("target template has no metadata")
		}
		if _, ok := tpl["data"]; ok {
			t.Fatal("target template rewrites the data")
		}
		var pairs []string
		for _, d := range get[[]any](t, spec, "data") {
			pairs = append(pairs, get[string](t, d, "secretKey")+"<-"+get[string](t, d, "remoteRef", "key"))
		}
		if !slices.Equal(pairs, []string{
			"intermediate-key-0<-dev-cp/spire-server-0/intermediate-key",
			"intermediate-cert-0<-dev-cp/spire-server-0/intermediate-cert",
			"intermediate-key-1<-dev-cp/spire-server-1/intermediate-key",
			"intermediate-cert-1<-dev-cp/spire-server-1/intermediate-cert",
			"root-cert<-dev-cp/spire-server/root-cert",
		}) {
			t.Fatalf("data is %v", pairs)
		}
	})

	t.Run("entries declare a node alias and the role ID for each subject of each cell", func(t *testing.T) {
		data := get[map[string]any](t, objs["ConfigMap/spire-entries"], "data")
		subjects := map[string]string{"celld": "cell-identity-system:celld", "argocd-agent": "argocd:argocd-agent",
			"otel": "observability-system:otel-uplink", "mesh-view": "mesh-view-system:mesh-view"}
		wantKeys := []string{"agents-observability-system-otel-uplink.yaml", "workload-cp-otel.yaml", "agents-envd-system-envd.yaml", "workload-envd.yaml",
			"agents-gateway-system-cell-gateway.yaml", "workload-cp-gateway.yaml",
			"agents-cell-controller-system-cell-controller.yaml", "workload-cp-cell-controller.yaml"}
		for _, cell := range []string{"dev-cell-1", "dev-cell-2"} {
			for role := range subjects {
				wantKeys = append(wantKeys, cell+"-agents-"+role+".yaml", cell+"-"+role+".yaml")
			}
		}
		slices.Sort(wantKeys)
		if got := keysOf(data); !slices.Equal(got, wantKeys) {
			t.Fatalf("spire-entries keys are %v, want %v", got, wantKeys)
		}
		type entry struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec entrySpec `json:"spec"`
		}
		for _, cell := range []string{"dev-cell-1", "dev-cell-2"} {
			for role, sa := range subjects {
				alias := "spiffe://dev.env.poc.internal/cell/" + cell + "/agents/" + role
				for file, want := range map[string]entry{
					cell + "-agents-" + role + ".yaml": {Spec: entrySpec{alias, "spiffe://dev.env.poc.internal/spire/server", []string{"cluster_jwt:cell:" + cell, "cluster_jwt:sa:" + sa}}},
					cell + "-" + role + ".yaml":        {Spec: entrySpec{"spiffe://dev.env.poc.internal/cell/" + cell + "/" + role, alias, []string{"unix:uid:65532"}}},
				} {
					var got entry
					if err := yaml.UnmarshalStrict([]byte(get[string](t, data, file)), &got); err != nil {
						t.Fatalf("%s: %v", file, err)
					}
					if got.APIVersion != "spire.spiffe.io/v1alpha1" || got.Kind != "ClusterStaticEntry" || got.Metadata.Name+".yaml" != file {
						t.Fatalf("%s header is %+v", file, got)
					}
					if got.Spec.SPIFFEID != want.Spec.SPIFFEID || got.Spec.ParentID != want.Spec.ParentID || !slices.Equal(got.Spec.Selectors, want.Spec.Selectors) {
						t.Fatalf("%s spec is %+v, want %+v", file, got.Spec, want.Spec)
					}
				}
			}
		}
	})

	t.Run("pod mounts only rendered config maps", func(t *testing.T) {
		pod := get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
		for _, v := range get[[]any](t, pod, "volumes") {
			if name, ok := lookup(v, "configMap", "name"); ok {
				// cell-records is the one ConfigMap that envd makes at run time, so the volume must be optional.
				if name == "cell-records" {
					if opt, _ := lookup(v, "configMap", "optional"); opt != true {
						t.Fatalf("volume uses ConfigMap cell-records without optional: true: %v", v)
					}
					continue
				}
				if _, found := objs["ConfigMap/"+name.(string)]; !found {
					t.Fatalf("volume uses ConfigMap %v, which the render does not print", name)
				}
			}
		}
	})
}

type entrySpec struct {
	SPIFFEID  string   `json:"spiffeID"`
	ParentID  string   `json:"parentID"`
	Selectors []string `json:"selectors"`
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestRenderSVIDLifetime renders the lifetime that a long-lived environment sets.
func TestRenderSVIDLifetime(t *testing.T) {
	t.Parallel()
	r := render(t, "SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SVID_TTL=1h")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	text := get[string](t, docs(t, r.stdout)["ConfigMap/spire-server"], "data", "server.conf")
	for _, want := range []string{`agent_ttl = "1h"`, `default_x509_svid_ttl = "1h"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("server.conf lacks %q", want)
		}
	}
}

func TestRenderFailsClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		env  []string
		want string
	}{
		{"blank cells with subjects", []string{"SPIRE_AGENT_CELLS= "}, "SPIRE_AGENT_CELLS and SPIRE_CELL_SUBJECTS must both be set or both be unset"},
		{"cells without subjects", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS="}, "SPIRE_AGENT_CELLS and SPIRE_CELL_SUBJECTS must both be set or both be unset"},
		{"no cell and no local workload", []string{"SPIRE_AGENT_CELLS=", "SPIRE_CELL_SUBJECTS="}, "names no agent cell and no local workload"},
		{"no images file", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_IMAGES=missing"}, "Run mise run images first"},
		{"stale images file", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_IMAGES=stale"}, "Run mise run images again"},
		{"image not in the registry", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_NO_REGISTRY=1"}, "the registry has no localhost:5001/cluster-jwt-server@sha256:"},
		{"layer with another digest", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_BAD_LAYER=1"}, "could not fetch layer"},
		{"manifest with another digest", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_BAD_MANIFEST=1"}, "could not fetch the manifest of localhost:5001/cluster-jwt-server@sha256:"},
		{"subject without a namespace", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=celld=celld"}, "is not <namespace>/<service account>=<role>"},
		{"subject without a role", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=cell-identity-system/celld"}, "is not <namespace>/<service account>=<role>"},
		{"one role twice", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=cell-identity-system/celld=celld argocd/argocd-agent=celld"}, "names the role celld twice"},
		{"one ServiceAccount twice", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=cell-identity-system/celld=celld cell-identity-system/celld=other"}, "names the ServiceAccount cell-identity-system/celld twice"},
		{"the alias path as a role", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=cell-identity-system/celld=agents"}, "the path of the node aliases"},
		{"a role that names an alias entry", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CELL_SUBJECTS=cell-identity-system/celld=agents-celld"}, "the path of the node aliases, or names an alias entry"},
		{"no management signing key", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_NO_MGMT_KEY=1"}, "ConfigMap mgmt-system/mgmt-signing-pub is absent. Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"},
		{"management signing key of the wrong size", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_MGMT_KEY=c2hvcnQ="}, "is not the base64 of 32 bytes"},
		{"key test trace on an agent cell", []string{"SPIRE_AGENT_CELLS=dev-cell-1 dev-cell-2", "STUB_KEYTEST_TRACE=dev-cell-2"}, "Run: mise run gate:m2:repair"},
		{"docker reaches another daemon", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "STUB_DOCKER_IP=10.0.0.99"}, "reports '10.9.0.7'"},
		{"unset SVID lifetime", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SVID_TTL="}, "SPIRE_SVID_TTL"},
		{"SVID lifetime in days", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SVID_TTL=1d"}, "SPIRE_SVID_TTL '1d' is not"},
		{"SVID lifetime below the tested floor", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SVID_TTL=30s"}, "SPIRE_SVID_TTL '30s' is not"},
		{"SVID lifetime above ca_ttl / 6", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SVID_TTL=5h"}, "above ca_ttl / 6"},
		{"CA lifetime in days", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CA_TTL=90d"}, "SPIRE_CA_TTL '90d' is not"},
		{"CA lifetime below the JWT floor", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_CA_TTL=20m"}, "below 30m"},
		{"unset trust domain", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_TRUST_DOMAIN="}, "SPIRE_TRUST_DOMAIN"},
		{"trust domain with a path", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_TRUST_DOMAIN=dev.env.poc.internal/x"}, "is not a trust domain name"},
		{"unknown upstream", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_UPSTREAM=vault"}, "SPIRE_UPSTREAM 'vault' is not disk"},
		{"local workload without a path", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=observability-system/otel-uplink"}, "is not <spiffe path>=<namespace>/<service account>"},
		{"local workload with an agent path", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=spire/agent/x=observability-system/otel-uplink"}, "reserved"},
		{"local workload with a cell path", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=cell/dev-cell-1/celld=observability-system/otel-uplink"}, "reserved"},
		{"local workload with an alias path", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=agents/x=observability-system/otel-uplink"}, "reserved"},
		{"local workload path twice", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=cp/otel=observability-system/otel-uplink cp/otel=observability-system/other"}, "names cp/otel twice"},
		{"local workloads without API facts", []string{"SPIRE_CELL_SUBJECTS=", "SPIRE_LOCAL_WORKLOADS=cp/otel=observability-system/otel-uplink", "API_SERVER_IPS="}, "API_SERVER_IPS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := render(t, tc.env...)
			if r.err == nil {
				t.Fatal("render succeeded")
			}
			if r.stdout != "" {
				t.Fatalf("render printed manifests on failure:\n%s", r.stdout)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("stderr %q does not contain %q", r.stderr, tc.want)
			}
		})
	}
}

// goldenSpireDevCP holds the dev-cp render of M2 at commit 2d8cb64 and the changes that M4 made on purpose:
// the records volume, record_public_keys, reload_interval and marks_file in server.conf, and two ConfigMaps
// less. M13 changed it on purpose by hand: two replicas, the init container stage, container attest-gate, the volumes
// upstream-all, datastore and staged, the faster readiness, the liveness that waits out a datastore outage, the per-ordinal keys of ExternalSecret spire-upstream, the
// Service target gate, and in server.conf the loopback bind, the PROXY trust, the postgres datastore, the staged paths
// and the plugin budgets. Review the diff of the file by hand before each commit. The stub image digest is replaced by
// stubDigest. The tests compare the parts that matter.
const goldenSpireDevCP = "testdata/spire-server-dev-cp.golden.yaml"

// psatOnly matches the lines that the k8s_psat path and the telemetry block add to server.conf.
var psatOnly = regexp.MustCompile(`(?ms)^  NodeAttestor "k8s_psat" \{$.*?^  \}$\n|^telemetry \{$.*?^\}$\n?`)

// configLines returns the lines of a SPIRE config without comments and blank lines.
func configLines(text string) []string {
	var out []string
	for line := range strings.SplitSeq(text, "\n") {
		if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, line)
		}
	}
	return out
}

// TestSpireServerDevCPKeepsM2Objects renders the server with cells/dev-cp.env and compares each
// object with the M2 render, after it removes the k8s_psat additions: the plugin and telemetry
// blocks, the cp/otel entries, the token volume and the objects that only k8s_psat needs.
func TestSpireServerDevCPKeepsM2Objects(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	want, err := os.ReadFile(goldenSpireDevCP)
	if err != nil {
		t.Fatal(err)
	}
	got := docs(t, strings.ReplaceAll(r.stdout, r.digest, stubDigest))
	m2 := docs(t, string(want))
	for _, key := range []string{"ClusterRole/spire-server-psat", "ClusterRoleBinding/spire-server-psat", "NetworkPolicy/spire-server-api", "NetworkPolicy/spire-server-metrics",
		"Role/spire-server-hints", "RoleBinding/spire-server-hints", "NetworkPolicy/spire-server-otlp"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("render has no %s", key)
		}
		delete(got, key)
	}
	// M13 adds the datastore objects. The TestDatastore tests check them.
	for _, key := range datastoreObjects {
		if _, ok := got[key]; !ok {
			t.Fatalf("render has no %s", key)
		}
		delete(got, key)
	}
	// The per-subject aliases cell/<cell>/agents/<role> replace the M2 alias cell/<cell>/nodes, so the
	// entries differ from M2. TestRenderSpireServer checks every entry.
	delete(m2, "NetworkPolicy/spire-server-agents")
	got["ConfigMap/spire-entries"]["data"] = map[string]any{}
	m2["ConfigMap/spire-entries"]["data"] = map[string]any{}

	conf := get[string](t, got["ConfigMap/spire-server"], "data", "server.conf")
	if n := len(psatOnly.FindAllString(conf, -1)); n != 2 {
		t.Fatalf("server.conf has %d k8s_psat or telemetry blocks, want 2:\n%s", n, conf)
	}
	// M9 adds the operator keys to the cluster_jwt plugin_data. TestSpireServerOperatorKeys checks the line.
	gotLines := slices.DeleteFunc(configLines(psatOnly.ReplaceAllString(conf, "")), func(l string) bool {
		return strings.HasPrefix(strings.TrimSpace(l), "operator_public_keys = ")
	})
	wantLines := configLines(get[string](t, m2["ConfigMap/spire-server"], "data", "server.conf"))
	if !slices.Equal(gotLines, wantLines) {
		t.Errorf("server.conf without the k8s_psat and telemetry blocks differs from M2.\ngot:\n%s\nwant:\n%s", strings.Join(gotLines, "\n"), strings.Join(wantLines, "\n"))
	}
	delete(got, "ConfigMap/spire-server")
	delete(m2, "ConfigMap/spire-server")

	pod := get[map[string]any](t, got["StatefulSet/spire-server"], "spec", "template", "spec")
	pod["volumes"] = slices.DeleteFunc(get[[]any](t, pod, "volumes"), func(v any) bool { return get[string](t, v, "name") == "api-token" })
	// M9 adds the ban container. TestAgentBanContainer checks it.
	pod["containers"] = slices.DeleteFunc(get[[]any](t, pod, "containers"), func(c any) bool { return get[string](t, c, "name") == "agent-ban" })
	server := named(t, get[[]any](t, pod, "containers"), "spire-server")
	// M15 adds the telemetry environment. TestSpireServerPluginTelemetry checks it.
	delete(server, "env")
	server["volumeMounts"] = slices.DeleteFunc(get[[]any](t, server, "volumeMounts"), func(v any) bool { return get[string](t, v, "name") == "api-token" })
	for _, o := range []object{got["StatefulSet/spire-server"], m2["StatefulSet/spire-server"]} {
		delete(get[map[string]any](t, o, "spec", "template", "metadata", "annotations"), "cell.poc.internal/config-checksum")
	}
	sameObjects(t, got, m2)
}

// hclAt walks a config that hcl.Decode read into a map. HCL gives each block as a list of maps, so
// at a list the walk takes the first map that holds the next key.
func hclAt(t *testing.T, v any, keys ...string) any {
	t.Helper()
	for _, k := range keys {
		var next any
		var found bool
		switch x := v.(type) {
		case map[string]any:
			next, found = x[k]
		case []map[string]any:
			for _, m := range x {
				if next, found = m[k]; found {
					break
				}
			}
		}
		if !found {
			t.Fatalf("config has no %q on the path %v", k, keys)
		}
		v = next
	}
	return v
}

// checkPrometheus checks that the telemetry block serves Prometheus on all addresses at 9988, so
// the collector in the same cluster can scrape it.
func checkPrometheus(t *testing.T, text string) {
	t.Helper()
	var top map[string]any
	if err := hcl.Decode(&top, text); err != nil {
		t.Fatalf("server.conf does not parse: %v", err)
	}
	prom := hclAt(t, top, "telemetry", "Prometheus").([]map[string]any)
	if len(prom) != 1 || prom[0]["host"] != "0.0.0.0" || prom[0]["port"] != 9988 {
		t.Fatalf("telemetry Prometheus is %v, want host 0.0.0.0 and port 9988", prom)
	}
}

// checkPSAT checks the k8s_psat path of a server render: the plugin config, the API access of the
// server, the ingress rule for each local workload, and the alias and entry of each workload.
// workloads maps each SPIFFE path to <namespace>/<service account>. The accounts in planePeers have an entry and an alias, and
// their ingress rule lives in a harness plane policy, so the workload policy has no peer for them.
func checkPSAT(t *testing.T, objs map[string]object, cluster, td string, workloads map[string]string, planePeers ...string) {
	t.Helper()
	text := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
	// k8s_psat ignores unknown keys, so only this exact key gives each sidecar its own agent ID.
	if !regexp.MustCompile(`(?m)^ +use_pod_uid_for_agent_id = true$`).MatchString(text) {
		t.Fatalf("server.conf lacks the literal key use_pod_uid_for_agent_id = true:\n%s", text)
	}
	var top map[string]any
	if err := hcl.Decode(&top, text); err != nil {
		t.Fatalf("server.conf does not parse: %v", err)
	}
	clusters := hclAt(t, top, "plugins", "NodeAttestor", "k8s_psat", "plugin_data", "clusters").([]map[string]any)
	if len(clusters) != 1 || len(clusters[0]) != 1 {
		t.Fatalf("k8s_psat clusters are %v, want only %s", clusters, cluster)
	}
	c := hclAt(t, clusters, cluster).([]map[string]any)
	var accounts, wantAccounts []string
	for _, a := range c[0]["service_account_allow_list"].([]any) {
		accounts = append(accounts, a.(string))
	}
	for _, sub := range workloads {
		wantAccounts = append(wantAccounts, strings.Replace(sub, "/", ":", 1))
	}
	slices.Sort(accounts)
	slices.Sort(wantAccounts)
	wantAccounts = slices.Compact(wantAccounts)
	if !slices.Equal(accounts, wantAccounts) || c[0]["use_pod_uid_for_agent_id"] != true || len(c[0]) != 2 {
		t.Fatalf("k8s_psat cluster %s is %v, want the accounts %v and use_pod_uid_for_agent_id", cluster, c[0], wantAccounts)
	}

	role := objs["ClusterRole/spire-server-psat"]
	var rules []string
	for _, r := range get[[]any](t, role, "rules") {
		if len(r.(map[string]any)) != 3 {
			t.Fatalf("rule %v has more than apiGroups, resources and verbs", r)
		}
		rules = append(rules, fmt.Sprintf("%v %v %v", get[[]any](t, r, "apiGroups"), get[[]any](t, r, "resources"), get[[]any](t, r, "verbs")))
	}
	if want := []string{"[authentication.k8s.io] [tokenreviews] [create]", "[] [pods] [get]", "[] [nodes] [get]"}; !slices.Equal(rules, want) {
		t.Fatalf("ClusterRole spire-server-psat rules are %v, want %v", rules, want)
	}
	binding := objs["ClusterRoleBinding/spire-server-psat"]
	if get[string](t, binding, "roleRef", "kind") != "ClusterRole" || get[string](t, binding, "roleRef", "name") != "spire-server-psat" ||
		len(get[[]any](t, binding, "subjects")) != 1 || get[string](t, binding, "subjects", 0, "name") != "spire-server" ||
		get[string](t, binding, "subjects", 0, "namespace") != "spire-system" {
		t.Fatalf("ClusterRoleBinding is %v", binding)
	}

	// The account mounts no token. Only the server container gets one, for TokenReview and the pod
	// and node reads.
	if objs["ServiceAccount/spire-server"]["automountServiceAccountToken"] != false {
		t.Fatal("the ServiceAccount mounts a token")
	}
	pod := get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
	if pod["automountServiceAccountToken"] != false {
		t.Fatal("the pod mounts the automatic token")
	}
	token := named(t, get[[]any](t, pod, "volumes"), "api-token")
	if e, ok := lookup(token, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds"); !ok || e != float64(600) {
		t.Fatalf("api-token volume is %v", token)
	}
	if _, ok := lookup(token, "projected", "sources", 0, "serviceAccountToken", "audience"); ok {
		t.Fatal("the server token has an audience, so the API server would refuse it")
	}
	for _, c := range append(get[[]any](t, pod, "containers"), func() []any { l, _ := lookup(pod, "initContainers"); s, _ := l.([]any); return s }()...) {
		var paths []string
		mounts, _ := lookup(c, "volumeMounts")
		list, _ := mounts.([]any)
		for _, m := range list {
			if get[string](t, m, "name") == "api-token" {
				paths = append(paths, get[string](t, m, "mountPath"))
			}
		}
		want := []string(nil)
		if get[string](t, c, "name") == "spire-server" {
			want = []string{"/var/run/secrets/kubernetes.io/serviceaccount"}
		}
		if !slices.Equal(paths, want) {
			t.Fatalf("%s mounts api-token at %v, want %v", get[string](t, c, "name"), paths, want)
		}
	}

	// Flow N8: each local workload pod reaches the server API. Flow N9: the server reaches the API server.
	np := objs["NetworkPolicy/spire-server-workloads"]
	if len(planePeers) == len(workloads) {
		if np != nil {
			t.Fatalf("every workload has a harness plane policy, and the render prints NetworkPolicy spire-server-workloads: %v", np["spec"])
		}
	} else {
		checkWorkloadPolicy(t, np, workloads, planePeers)
	}
	api := objs["NetworkPolicy/spire-server-api"]
	if !slices.Equal(get[[]any](t, api, "spec", "policyTypes"), []any{"Egress"}) ||
		get[string](t, api, "spec", "podSelector", "matchLabels", "app.kubernetes.io/name") != "spire-server" {
		t.Fatalf("API policy spec is %v", api["spec"])
	}
	var egress []string
	for _, rule := range get[[]any](t, api, "spec", "egress") {
		var to []string
		for _, p := range get[[]any](t, rule, "to") {
			to = append(to, get[string](t, p, "ipBlock", "cidr"))
		}
		var ports []string
		for _, p := range get[[]any](t, rule, "ports") {
			ports = append(ports, fmt.Sprintf("%s/%v", get[string](t, p, "protocol"), get[float64](t, p, "port")))
		}
		egress = append(egress, strings.Join(to, ",")+" "+strings.Join(ports, ","))
	}
	if want := []string{"172.18.0.4/32 TCP/6443", "10.111.0.1/32 TCP/443"}; !slices.Equal(egress, want) {
		t.Fatalf("API egress is %v, want %v", egress, want)
	}

	data := get[map[string]any](t, objs["ConfigMap/spire-entries"], "data")
	for path, sub := range workloads {
		ns, sa, _ := strings.Cut(sub, "/")
		alias := "spiffe://" + td + "/agents/" + ns + "/" + sa
		for file, want := range map[string]entrySpec{
			"agents-" + ns + "-" + sa + ".yaml": {alias, "spiffe://" + td + "/spire/server",
				[]string{"k8s_psat:cluster:" + cluster, "k8s_psat:agent_ns:" + ns, "k8s_psat:agent_sa:" + sa}},
			"workload-" + strings.ReplaceAll(path, "/", "-") + ".yaml": {"spiffe://" + td + "/" + path, alias, []string{"unix:uid:65532"}},
		} {
			var got struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Metadata   struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec entrySpec `json:"spec"`
			}
			text, ok := data[file].(string)
			if !ok {
				t.Fatalf("spire-entries has no %s; keys %v", file, keysOf(data))
			}
			if err := yaml.UnmarshalStrict([]byte(text), &got); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if got.Kind != "ClusterStaticEntry" || got.Metadata.Name+".yaml" != file || got.Spec.SPIFFEID != want.SPIFFEID ||
				got.Spec.ParentID != want.ParentID || !slices.Equal(got.Spec.Selectors, want.Selectors) {
				t.Fatalf("%s is %+v, want spec %+v", file, got, want)
			}
		}
	}
}

// managementWorkloads are the plane workloads of cells/management.env.
var managementWorkloads = map[string]string{
	"argocd/principal": "central-view-system/argocd-agent-principal",
	"telemetry":        "observability-system/telemetry-gateway",
	"kiali":            "mesh-view-system/mesh-view-hub",
	"api":              "mgmt-system/mgmtd",
}

// TestSpireServerRenderManagement renders the management plane server with cells/management.env.
// It has its own CA with no upstream authority, admits only its local workloads, and needs nothing
// from a cell, the host service or the secret manager.
func TestSpireServerRenderManagement(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "management")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(r.stdout, -1); slices.ContainsFunc(left, func(s string) bool { return s != "@CELL_NAME@" }) {
		t.Fatalf("render left tokens %v", left)
	}
	if strings.TrimSpace(r.log) != "" {
		t.Fatalf("the render ran host commands; want no image fetch, record or host service call:\n%s", r.log)
	}
	objs := docs(t, hydrated(r.stdout, "management"))
	checkPSAT(t, objs, "management", "mgmt.poc.internal", managementWorkloads)

	var kinds []string
	for k := range objs {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	want := []string{"ClusterRole/spire-server-psat", "ClusterRoleBinding/spire-server-psat", "ConfigMap/spire-controller-manager",
		"ConfigMap/spire-entries", "ConfigMap/spire-server", "Namespace/spire-system", "NetworkPolicy/default-deny",
		"NetworkPolicy/spire-server-api", "NetworkPolicy/spire-server-metrics", "NetworkPolicy/spire-server-workloads", "Service/spire-server",
		"ServiceAccount/spire-server", "StatefulSet/spire-server"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("objects are %v, want %v: no ExternalSecret, no record and no agent node policy", kinds, want)
	}

	t.Run("the bundle holds Namespace spire-system, never pruned", func(t *testing.T) {
		ns := objs["Namespace/spire-system"]
		labels := get[map[string]any](t, ns, "metadata", "labels")
		if labels["pod-security.kubernetes.io/enforce"] != "restricted" || labels["istio-injection"] != "disabled" {
			t.Fatalf("namespace labels are %v", labels)
		}
		if got := get[string](t, ns, "metadata", "annotations", "argocd.argoproj.io/sync-options"); got != "Prune=false,Delete=false" {
			t.Fatalf("sync options are %q", got)
		}
	})

	t.Run("server config", func(t *testing.T) {
		text := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
		var conf struct {
			Server struct {
				TrustDomain string `hcl:"trust_domain"`
				CATTL       string `hcl:"ca_ttl"`
				AgentTTL    string `hcl:"agent_ttl"`
				X509TTL     string `hcl:"default_x509_svid_ttl"`
				LogFormat   string `hcl:"log_format"`
			} `hcl:"server"`
		}
		if err := hcl.Decode(&conf, text); err != nil {
			t.Fatalf("server.conf does not parse: %v", err)
		}
		if s := conf.Server; s.TrustDomain != "mgmt.poc.internal" || s.CATTL != "2160h" || s.AgentTTL != "1h" || s.X509TTL != "1h" || s.LogFormat != "json" {
			t.Fatalf("server block is %+v", s)
		}
		checkPrometheus(t, text)
		for _, unwanted := range []string{"UpstreamAuthority", `NodeAttestor "cluster_jwt"`, `KeyManager "memory"`, "record_public_keys"} {
			if strings.Contains(text, unwanted) {
				t.Fatalf("server.conf holds %q:\n%s", unwanted, text)
			}
		}
		// A restart keeps the CA key, so every peer copy of the root stays valid.
		if !regexp.MustCompile(`(?s)KeyManager "disk" \{\s*plugin_data \{\s*keys_path = "/run/spire/data/keys\.json"\s*\}`).MatchString(text) {
			t.Fatalf("server.conf has no disk KeyManager on the data volume:\n%s", text)
		}
	})

	t.Run("controller manager config", func(t *testing.T) {
		var cm map[string]any
		if err := yaml.Unmarshal([]byte(get[string](t, objs["ConfigMap/spire-controller-manager"], "data", "config.yaml")), &cm); err != nil {
			t.Fatal(err)
		}
		if cm["trustDomain"] != "mgmt.poc.internal" || cm["clusterName"] != "management" {
			t.Fatalf("config is %v", cm)
		}
	})

	t.Run("statefulset runs only the server and the controller manager", func(t *testing.T) {
		pod := get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
		if _, ok := pod["initContainers"]; ok {
			t.Fatal("the pod has an init container")
		}
		var volumes []string
		for _, v := range get[[]any](t, pod, "volumes") {
			volumes = append(volumes, get[string](t, v, "name"))
			if name, ok := lookup(v, "configMap", "name"); ok {
				if _, found := objs["ConfigMap/"+name.(string)]; !found {
					t.Fatalf("volume uses ConfigMap %v, which the render does not print", name)
				}
			}
		}
		for _, unwanted := range []string{"upstream", "records", "plugins"} {
			if slices.Contains(volumes, unwanted) {
				t.Fatalf("volumes %v hold %s", volumes, unwanted)
			}
		}
		for _, claim := range get[[]any](t, objs["StatefulSet/spire-server"], "spec", "volumeClaimTemplates") {
			volumes = append(volumes, get[string](t, claim, "metadata", "name"))
		}
		for _, c := range get[[]any](t, pod, "containers") {
			for _, m := range get[[]any](t, c, "volumeMounts") {
				if !slices.Contains(volumes, get[string](t, m, "name")) {
					t.Fatalf("%s mounts %s, which the pod does not have", get[string](t, c, "name"), get[string](t, m, "name"))
				}
			}
		}
		if claims := get[[]any](t, objs["StatefulSet/spire-server"], "spec", "volumeClaimTemplates"); len(claims) != 1 || get[string](t, claims[0], "metadata", "name") != "data" {
			t.Fatalf("volume claims are %v", claims)
		}
	})

	t.Run("agents reach the server only through its ClusterIP service", func(t *testing.T) {
		svc := objs["Service/spire-server"]
		spec := get[map[string]any](t, svc, "spec")
		ports := get[[]any](t, spec, "ports")
		if typ, _ := spec["type"].(string); (typ != "" && typ != "ClusterIP") || len(ports) != 1 || get[float64](t, ports[0], "port") != 8081 {
			t.Fatalf("service spec is %v", spec)
		}
		if _, ok := lookup(ports[0], "nodePort"); ok {
			t.Fatal("the service has a node port")
		}
		if _, ok := spec["externalTrafficPolicy"]; ok {
			t.Fatal("a ClusterIP service sets externalTrafficPolicy")
		}
	})
}

// TestSpireServerHintConfig: the server of dev-cp, which has agent cells and local workloads, sets hint_configmap to
// spire-system/attest-hints in the cluster_jwt plugin, and a Role that reads and patches that one ConfigMap and nothing
// else, with its RoleBinding for the server account. A server that has agent cells but no local workload has no API token,
// so it gets no hint line and no Role. A server with no agent cell has no cluster_jwt plugin.
func TestSpireServerHintConfig(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docs(t, hydrated(r.stdout, "dev-cp"))
	var top map[string]any
	if err := hcl.Decode(&top, get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")); err != nil {
		t.Fatalf("server.conf does not parse: %v", err)
	}
	if got := hclAt(t, top, "plugins", "NodeAttestor", "cluster_jwt", "plugin_data", "hint_configmap"); got != "spire-system/attest-hints" {
		t.Errorf("hint_configmap is %v, want spire-system/attest-hints", got)
	}
	role := objs["Role/spire-server-hints"]
	if role == nil {
		t.Fatal("the render has no Role spire-server-hints")
	}
	if get[string](t, role, "metadata", "namespace") != "spire-system" {
		t.Errorf("Role namespace is %v, want spire-system", get[string](t, role, "metadata", "namespace"))
	}
	rules := get[[]any](t, role, "rules")
	if len(rules) != 1 {
		t.Fatalf("Role spire-server-hints has %d rules, want 1: %v", len(rules), rules)
	}
	rule := rules[0]
	if !slices.Equal(get[[]any](t, rule, "apiGroups"), []any{""}) || !slices.Equal(get[[]any](t, rule, "resources"), []any{"configmaps"}) ||
		!slices.Equal(get[[]any](t, rule, "resourceNames"), []any{"attest-hints"}) || !slices.Equal(get[[]any](t, rule, "verbs"), []any{"get", "patch"}) {
		t.Errorf("the rule is %v, want configmaps named attest-hints with only get and patch", rule)
	}
	binding := objs["RoleBinding/spire-server-hints"]
	if binding == nil || get[string](t, binding, "roleRef", "kind") != "Role" || get[string](t, binding, "roleRef", "name") != "spire-server-hints" ||
		get[string](t, binding, "subjects", 0, "kind") != "ServiceAccount" || get[string](t, binding, "subjects", 0, "name") != "spire-server" ||
		get[string](t, binding, "subjects", 0, "namespace") != "spire-system" {
		t.Errorf("RoleBinding is %v, want Role spire-server-hints for ServiceAccount spire-system/spire-server", binding)
	}

	t.Run("agent cells without a local workload", func(t *testing.T) {
		r := render(t, "SPIRE_AGENT_CELLS=dev-cell-1")
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		if strings.Contains(r.stdout, "hint_configmap") || strings.Contains(r.stdout, "spire-server-hints") {
			t.Errorf("a server with no API token has a hint line or a hint Role:\n%s", r.stdout)
		}
	})
}

// liveEnv sets the clusters that kind lists. STUB_NO_NODE_IP and the rest of the stubs then decide which of the
// topology cells are live.
func liveEnv(clusters string) string { return "STUB_KIND_CLUSTERS=" + clusters }

// TestSpireServerRenderNoLiveCells: dev-cp with a catalog of two cells and no cluster for either of them. The render
// succeeds with no cell fact, drops the cluster_jwt section, and keeps the ClusterStaticEntry pairs of both cells.
func TestSpireServerRenderNoLiveCells(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp", liveEnv("management dev-cp rogue"))
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docs(t, hydrated(r.stdout, "dev-cp"))
	conf := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
	if strings.Contains(conf, `NodeAttestor "cluster_jwt"`) || strings.Contains(conf, "record_public_keys") {
		t.Errorf("server.conf holds the cluster_jwt section with no live cell:\n%s", conf)
	}
	entries := get[map[string]any](t, objs["ConfigMap/spire-entries"], "data")
	for _, cell := range []string{"dev-cell-1", "dev-cell-2"} {
		for _, role := range []string{"celld", "argocd-agent", "otel", "mesh-view"} {
			for _, name := range []string{cell + "-agents-" + role + ".yaml", cell + "-" + role + ".yaml"} {
				if _, ok := entries[name]; !ok {
					t.Errorf("spire-entries has no %s", name)
				}
			}
		}
	}
	for _, bad := range []string{"hostsvc -- facts --cluster dev-cell", "spire-server bundle show", "get configmap mgmt-signing-pub", "get configmap operator-pub"} {
		if strings.Contains(r.log, bad) {
			t.Errorf("the render ran %q with no live cell:\n%s", bad, r.log)
		}
	}
}

// TestSpireServerRenderOneLiveCell: dev-cell-1 is live and dev-cell-2 is not. The cluster_jwt section stays, and the
// entries of both cells stay. The render reads no cell address.
func TestSpireServerRenderOneLiveCell(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp", liveEnv("management dev-cp rogue dev-cell-1"))
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docs(t, hydrated(r.stdout, "dev-cp"))
	conf := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
	if !strings.Contains(conf, `NodeAttestor "cluster_jwt"`) {
		t.Error("server.conf lacks the cluster_jwt section with one live cell")
	}
	if strings.Contains(r.log, "facts --cluster dev-cell") {
		t.Errorf("the render read the facts of a cell:\n%s", r.log)
	}
	entries := get[map[string]any](t, objs["ConfigMap/spire-entries"], "data")
	for _, name := range []string{"dev-cell-1-celld.yaml", "dev-cell-2-celld.yaml", "dev-cell-1-agents-celld.yaml", "dev-cell-2-agents-celld.yaml"} {
		if _, ok := entries[name]; !ok {
			t.Errorf("spire-entries has no %s", name)
		}
	}
}

// TestSpireServerRenderNoNodeAddressIsNotLive: a cluster whose node container has no address on the network kind is
// not live. With no other live cell, the cluster_jwt section is absent.
func TestSpireServerRenderNoNodeAddressIsNotLive(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp", "STUB_NO_NODE_IP=dev-cell-1 dev-cell-2")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	conf := get[string](t, docs(t, hydrated(r.stdout, "dev-cp"))["ConfigMap/spire-server"], "data", "server.conf")
	if strings.Contains(conf, `NodeAttestor "cluster_jwt"`) {
		t.Error("server.conf holds the cluster_jwt section while no cell has a node address")
	}
}

// checkWorkloadPolicy checks the ingress policy of the local workloads: one rule, one peer for each workload that has no
// harness plane policy, and port 8081.
func checkWorkloadPolicy(t *testing.T, np object, workloads map[string]string, planePeers []string) {
	t.Helper()
	if get[string](t, np, "spec", "podSelector", "matchLabels", "app.kubernetes.io/name") != "spire-server" {
		t.Fatalf("workload policy selects %v", get[map[string]any](t, np, "spec", "podSelector"))
	}
	ingress := get[[]any](t, np, "spec", "ingress")
	if len(ingress) != 1 || !slices.Equal(get[[]any](t, np, "spec", "policyTypes"), []any{"Ingress"}) {
		t.Fatalf("workload policy spec is %v", np["spec"])
	}
	var peers, wantPeers []string
	for _, p := range get[[]any](t, ingress[0], "from") {
		if len(p.(map[string]any)) != 2 {
			t.Fatalf("peer %v needs exactly a namespace and a pod selector", p)
		}
		peers = append(peers, get[string](t, p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")+"/"+
			get[string](t, p, "podSelector", "matchLabels", "app.kubernetes.io/name"))
	}
	for _, sub := range workloads {
		if !slices.Contains(planePeers, sub) {
			wantPeers = append(wantPeers, sub)
		}
	}
	slices.Sort(peers)
	slices.Sort(wantPeers)
	if !slices.Equal(peers, slices.Compact(wantPeers)) {
		t.Fatalf("workload peers are %v, want %v", peers, wantPeers)
	}
	if ports := get[[]any](t, ingress[0], "ports"); len(ports) != 1 || get[float64](t, ports[0], "port") != 8081 {
		t.Fatalf("workload ports are %v", ports)
	}
}

// TestSpireServerOperatorKeys: with a live cell, the cluster_jwt plugin_data of server.conf holds operator_public_keys on one
// line, in the shape of record_public_keys, so that operator_pin of components/lib/operator-key.sh reads it. During a
// rotation the line holds next.pub too. A change of the keys changes the config checksum, so the server restarts.
func TestSpireServerOperatorKeys(t *testing.T) {
	t.Parallel()
	sums := map[string]string{}
	for _, tc := range []struct {
		name string
		env  []string
		want []string
	}{
		{"one key", nil, []string{stubOperatorKey}},
		{"a rotation", []string{"STUB_OPERATOR_NEXT=" + stubOperatorNext}, []string{stubOperatorKey, stubOperatorNext}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := renderCell(t, "dev-cp", tc.env...)
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			objs := docs(t, hydrated(r.stdout, "dev-cp"))
			text := get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
			line := `operator_public_keys = ["` + strings.Join(tc.want, `", "`) + `"]`
			var lines []string
			for l := range strings.SplitSeq(text, "\n") {
				if strings.Contains(l, "operator_public_keys") && !strings.HasPrefix(strings.TrimSpace(l), "#") {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
			if !slices.Equal(lines, []string{line}) {
				t.Errorf("server.conf has the operator key lines %q, want the one line %q", lines, line)
			}
			var conf map[string]any
			if err := hcl.Decode(&conf, text); err != nil {
				t.Fatalf("server.conf does not parse: %v", err)
			}
			data := hclAt(t, conf, "plugins", "NodeAttestor", "cluster_jwt", "plugin_data")
			if got := fmt.Sprint(hclAt(t, data, "operator_public_keys")); got != fmt.Sprint(tc.want) {
				t.Errorf("the cluster_jwt plugin_data holds operator_public_keys %s, want %v", got, tc.want)
			}
			sums[tc.name] = get[string](t, objs["StatefulSet/spire-server"], "spec", "template", "metadata", "annotations", "cell.poc.internal/config-checksum")
		})
	}
	if sums["one key"] == sums["a rotation"] {
		t.Error("a change of the operator keys leaves the config checksum as it was, so the server would keep the old keys")
	}
}

// TestAgentBanContainer: with a live cell, the server pod holds container agent-ban from the plugin image, with the arguments
// of the Ban row. It mounts the config, the data directory (for marks_file), the records and the sockets, each read-only and at
// the path of the server container, and nothing else: no API token. It sets no user of its own, so it runs as the pod user
// that owns the admin socket, and it sets requests and a memory limit. With no live cell, the pod has no ban container.
func TestAgentBanContainer(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	pod := get[map[string]any](t, docs(t, hydrated(r.stdout, "dev-cp"))["StatefulSet/spire-server"], "spec", "template", "spec")
	ban := named(t, get[[]any](t, pod, "containers"), "agent-ban")
	if got, want := get[string](t, ban, "image"), get[string](t, named(t, get[[]any](t, pod, "initContainers"), "install-plugin"), "image"); got != want || got != "localhost:5001/cluster-jwt-server@"+r.digest {
		t.Errorf("agent-ban image is %q, want the plugin image %q by digest", got, want)
	}
	wantArgs := []string{"ban-agents", "--server-config", "/run/spire/config/server.conf", "--socket", "/run/spire/sockets/api.sock", "--every", "10s", "--health", "127.0.0.1:8086"}
	if got := fmt.Sprint(get[[]any](t, ban, "args")); got != fmt.Sprint(wantArgs) {
		t.Errorf("agent-ban args are %s, want %v", got, wantArgs)
	}
	if _, ok := ban["command"]; ok {
		t.Errorf("agent-ban sets a command %v, want the entry point of the image", ban["command"])
	}
	wantMounts := []string{"config=/run/spire/config,true", "data=/run/spire/data,true", "records=/run/spire/records,true", "sockets=/run/spire/sockets,true"}
	if got := mountList(t, ban); !slices.Equal(got, wantMounts) {
		t.Errorf("agent-ban mounts %v, want %v", got, wantMounts)
	}
	server := named(t, get[[]any](t, pod, "containers"), "spire-server")
	for _, m := range mountList(t, ban) {
		name, rest, _ := strings.Cut(m, "=")
		path, _, _ := strings.Cut(rest, ",")
		if !slices.ContainsFunc(mountList(t, server), func(s string) bool { return strings.HasPrefix(s, name+"="+path+",") }) {
			t.Errorf("agent-ban mounts %s at %s, and the server container mounts it elsewhere", name, path)
		}
	}
	res := fmt.Sprint(lookupOr(ban, "resources"))
	if res != "map[limits:map[memory:64Mi] requests:map[cpu:5m memory:16Mi]]" {
		t.Errorf("agent-ban resources are %s, want requests 5m and 16Mi and a memory limit of 64Mi", res)
	}
	sc := get[map[string]any](t, ban, "securityContext")
	for _, key := range []string{"runAsUser", "runAsGroup", "runAsNonRoot"} {
		if _, ok := sc[key]; ok {
			t.Errorf("agent-ban sets %s %v, want the user of the pod", key, sc[key])
		}
	}
	if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || !slices.Equal(get[[]any](t, sc, "capabilities", "drop"), []any{"ALL"}) {
		t.Errorf("agent-ban securityContext is %v", sc)
	}
	if _, ok := ban["ports"]; ok {
		t.Errorf("agent-ban declares ports %v; its health listener stays on the loopback", ban["ports"])
	}
	if pod["automountServiceAccountToken"] != false {
		t.Error("the pod mounts a ServiceAccount token")
	}

	t.Run("no live cell", func(t *testing.T) {
		r := renderCell(t, "dev-cp", liveEnv("management dev-cp rogue"))
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		pod := get[map[string]any](t, docs(t, hydrated(r.stdout, "dev-cp"))["StatefulSet/spire-server"], "spec", "template", "spec")
		for _, c := range get[[]any](t, pod, "containers") {
			if get[string](t, c, "name") == "agent-ban" {
				t.Fatal("the pod holds agent-ban with no live cell, and server.conf has no cluster_jwt plugin for it to read")
			}
		}
	})
}

// TestSpireServerOTLPFlow: container agent-ban sends OTLP to the collector of its cluster, the one network flow that M9 adds. With a
// live cell, NetworkPolicy spire-server-otlp lets the server pod reach the collector pod on TCP 4317, and the cluster DNS on 53,
// because the endpoint is a Service name and spire-system has no other DNS rule. The collector of dev-cp admits spire-system as an
// OTLP sender (COLLECTOR_SENDERS). With no live cell, the pod has no ban container and the render prints no such policy.
func TestSpireServerOTLPFlow(t *testing.T) {
	t.Parallel()
	r := renderCell(t, "dev-cp")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := docs(t, hydrated(r.stdout, "dev-cp"))
	np := objs["NetworkPolicy/spire-server-otlp"]
	if np == nil {
		t.Fatalf("no NetworkPolicy spire-server-otlp in %v", keysOfObjects(objs))
	}
	if got := fmt.Sprint(lookupOr(np, "spec", "podSelector"), lookupOr(np, "spec", "policyTypes")); got != "map[matchLabels:map[app.kubernetes.io/name:spire-server]] [Egress]" {
		t.Errorf("spire-server-otlp selects %s, want the server pod and egress only", got)
	}
	want := "[map[ports:[map[port:4317 protocol:TCP]] to:[map[namespaceSelector:map[matchLabels:map[kubernetes.io/metadata.name:observability-system]] podSelector:map[matchLabels:map[app.kubernetes.io/name:otel-collector]]]]] " +
		"map[ports:[map[port:53 protocol:UDP] map[port:53 protocol:TCP]] to:[map[namespaceSelector:map[matchLabels:map[kubernetes.io/metadata.name:kube-system]] podSelector:map[matchLabels:map[k8s-app:kube-dns]]] map[ipBlock:map[cidr:10.111.0.10/32]]]]]"
	if got := fmt.Sprint(lookupOr(np, "spec", "egress")); got != want {
		t.Errorf("spire-server-otlp egress is\n%s\nwant\n%s", got, want)
	}
	pod := get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
	ban := named(t, get[[]any](t, pod, "containers"), "agent-ban")
	if got := envOf(t, ban)["OTEL_EXPORTER_OTLP_ENDPOINT"]; got != "http://otel-collector.observability-system.svc.cluster.local:4317" {
		t.Errorf("agent-ban sends OTLP to %q, want the collector Service on 4317", got)
	}
	if !slices.Contains(strings.Fields(cellEnv(t, "dev-cp", "COLLECTOR_SENDERS")), "spire-system") {
		t.Errorf("COLLECTOR_SENDERS of dev-cp is %q, want spire-system, so the collector admits agent-ban", cellEnv(t, "dev-cp", "COLLECTOR_SENDERS"))
	}

	t.Run("no live cell", func(t *testing.T) {
		r := renderCell(t, "dev-cp", liveEnv("management dev-cp rogue"))
		if r.err != nil {
			t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
		}
		if _, ok := docs(t, hydrated(r.stdout, "dev-cp"))["NetworkPolicy/spire-server-otlp"]; ok {
			t.Error("the render prints spire-server-otlp with no ban container")
		}
	})
}

// serverObjects renders the server of a cluster with its cells/<cluster>.env, and fails the test when the render fails.
func serverObjects(t *testing.T, cluster string, env ...string) (result, map[string]object) {
	t.Helper()
	r := renderCell(t, cluster, env...)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	return r, docs(t, hydrated(r.stdout, cluster))
}

// serverPod returns the pod spec of StatefulSet spire-server.
func serverPod(t *testing.T, objs map[string]object) map[string]any {
	t.Helper()
	return get[map[string]any](t, objs["StatefulSet/spire-server"], "spec", "template", "spec")
}

// podContainers returns the init containers and the containers of a pod spec.
func podContainers(pod map[string]any) []any {
	init, _ := pod["initContainers"].([]any)
	main, _ := pod["containers"].([]any)
	return append(slices.Clone(init), main...)
}

// containerNamed returns the init container or the container with the name, or nil.
func containerNamed(pod map[string]any, name string) map[string]any {
	for _, c := range podContainers(pod) {
		if m, ok := c.(map[string]any); ok && m["name"] == name {
			return m
		}
	}
	return nil
}

// containerNames returns the names of the init containers and the containers of a pod spec.
func containerNames(pod map[string]any) []string {
	var out []string
	for _, c := range podContainers(pod) {
		out = append(out, fmt.Sprint(lookupOr(c, "name")))
	}
	return out
}

// serverBlock decodes the server block of a SPIRE config.
type serverBlock struct {
	BindAddress  string   `hcl:"bind_address"`
	BindPort     int      `hcl:"bind_port"`
	TrustedCIDRs []string `hcl:"proxy_protocol_trusted_cidrs"`
}

func decodeServerBlock(t *testing.T, text string) serverBlock {
	t.Helper()
	var conf struct {
		Server serverBlock `hcl:"server"`
	}
	if err := hcl.Decode(&conf, text); err != nil {
		t.Fatalf("server.conf does not parse: %v", err)
	}
	return conf.Server
}

func serverConfText(t *testing.T, objs map[string]object) string {
	t.Helper()
	return get[string](t, objs["ConfigMap/spire-server"], "data", "server.conf")
}

// argValue returns the value after flag in an argument list, or "".
func argValue(args []any, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return fmt.Sprint(args[i+1])
		}
	}
	return ""
}

const noLiveCell = "STUB_KIND_CLUSTERS=management dev-cp rogue"

// TestSpireServerReplicas: dev-cp runs two servers on the PostgreSQL datastore, from SPIRE_SERVER_REPLICAS and SPIRE_DATASTORE of
// cells/dev-cp.env. podManagementPolicy keeps its default OrderedReady, because the field cannot change. management runs one. A
// count above 1 without postgres, a count out of range, and postgres without the disk upstream stop the render.
func TestSpireServerReplicas(t *testing.T) {
	t.Parallel()
	if got := cellEnv(t, "dev-cp", "SPIRE_SERVER_REPLICAS") + " " + cellEnv(t, "dev-cp", "SPIRE_DATASTORE"); got != "2 postgres" {
		t.Errorf("cells/dev-cp.env sets SPIRE_SERVER_REPLICAS and SPIRE_DATASTORE to %q, want 2 postgres", got)
	}
	for cluster, want := range map[string]float64{"dev-cp": 2, "management": 1} {
		_, objs := serverObjects(t, cluster)
		sts := objs["StatefulSet/spire-server"]
		if got := get[float64](t, sts, "spec", "replicas"); got != want {
			t.Errorf("%s runs %v servers, want %v", cluster, got, want)
		}
		if p, ok := lookup(sts, "spec", "podManagementPolicy"); ok && p != "OrderedReady" {
			t.Errorf("%s podManagementPolicy is %v, want OrderedReady", cluster, p)
		}
	}
	for _, tc := range []struct {
		name, want string
		env        []string
	}{
		{"two servers on SQLite", "SPIRE_SERVER_REPLICAS 2 needs SPIRE_DATASTORE=postgres", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SERVER_REPLICAS=2"}},
		{"no server", "SPIRE_SERVER_REPLICAS '0' is not a server count", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SERVER_REPLICAS=0"}},
		{"ten servers", "SPIRE_SERVER_REPLICAS '10' is not a server count", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_DATASTORE=postgres", "SPIRE_SERVER_REPLICAS=10"}},
		{"a word", "SPIRE_SERVER_REPLICAS 'two' is not a server count", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_SERVER_REPLICAS=two"}},
		{"postgres without the disk upstream", "SPIRE_DATASTORE=postgres needs SPIRE_UPSTREAM=disk", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_DATASTORE=postgres", "SPIRE_UPSTREAM="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := render(t, tc.env...)
			if r.err == nil || r.stdout != "" || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("err %v, stdout %d bytes, stderr %q; want a stop that says %q", r.err, len(r.stdout), r.stderr, tc.want)
			}
		})
	}
}

// TestSpireBindsLoopback: with a live cell the server API binds 127.0.0.1:8081, the address that the gate dials, so no path from
// the network skips the gate. With no live cell there is no gate, and the server binds 0.0.0.0.
func TestSpireBindsLoopback(t *testing.T) {
	t.Parallel()
	_, objs := serverObjects(t, "dev-cp")
	text := serverConfText(t, objs)
	s := decodeServerBlock(t, text)
	if s.BindAddress != "127.0.0.1" || s.BindPort != 8081 {
		t.Errorf("the server binds %s:%d, want 127.0.0.1:8081", s.BindAddress, s.BindPort)
	}
	if n := len(regexp.MustCompile(`(?m)^\s*bind_address\s*=`).FindAllString(text, -1)); n != 1 {
		t.Errorf("server.conf has %d bind_address lines, want 1", n)
	}
	gate := containerNamed(serverPod(t, objs), "attest-gate")
	if gate == nil {
		t.Fatal("the pod has no attest-gate container")
	}
	if got := argValue(get[[]any](t, gate, "args"), "--upstream"); got != fmt.Sprintf("%s:%d", s.BindAddress, s.BindPort) {
		t.Errorf("the gate dials %s, and the server binds %s:%d", got, s.BindAddress, s.BindPort)
	}

	t.Run("no live cell", func(t *testing.T) {
		_, objs := serverObjects(t, "dev-cp", noLiveCell)
		if s := decodeServerBlock(t, serverConfText(t, objs)); s.BindAddress != "0.0.0.0" || s.BindPort != 8081 {
			t.Errorf("the server binds %s:%d with no gate, want 0.0.0.0:8081", s.BindAddress, s.BindPort)
		}
	})
}

// TestProxyTrustLoopbackOnly: SPIRE takes the source address of a PROXY header only from 127.0.0.1/32, the gate in the pod. A
// server with no gate trusts no PROXY header.
func TestProxyTrustLoopbackOnly(t *testing.T) {
	t.Parallel()
	_, objs := serverObjects(t, "dev-cp")
	text := serverConfText(t, objs)
	if got := decodeServerBlock(t, text).TrustedCIDRs; !slices.Equal(got, []string{"127.0.0.1/32"}) {
		t.Errorf("proxy_protocol_trusted_cidrs is %v, want only 127.0.0.1/32", got)
	}
	if !regexp.MustCompile(`(?m)^  proxy_protocol_trusted_cidrs = \["127\.0\.0\.1/32"\]$`).MatchString(text) {
		t.Errorf("server.conf lacks the literal line proxy_protocol_trusted_cidrs = [\"127.0.0.1/32\"] in the server block:\n%s", text)
	}
	for _, env := range [][]string{{noLiveCell}, nil} {
		cluster := "dev-cp"
		if env == nil {
			cluster = "management"
		}
		_, objs := serverObjects(t, cluster, env...)
		if strings.Contains(serverConfText(t, objs), "proxy_protocol") {
			t.Errorf("the %s server %v trusts PROXY headers with no gate", cluster, env)
		}
	}
}

// TestServiceTargetsGate: Service spire-server keeps one port, 8081 with node port 30081, and targets the gate port 8082. With no
// live cell it targets the server port 8081, and has the type ClusterIP.
func TestServiceTargetsGate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, env, target string
		container         string
		port              float64
	}{
		{"live cell", "", "gate", "attest-gate", 8082},
		{"no live cell", noLiveCell, "grpc", "spire-server", 8081},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var env []string
			if tc.env != "" {
				env = append(env, tc.env)
			}
			_, objs := serverObjects(t, "dev-cp", env...)
			spec := get[map[string]any](t, objs["Service/spire-server"], "spec")
			ports := get[[]any](t, spec, "ports")
			if len(ports) != 1 || get[float64](t, ports[0], "port") != 8081 || lookupOr(ports[0], "targetPort") != tc.target {
				t.Fatalf("Service ports are %v, want one port 8081 with targetPort %s", ports, tc.target)
			}
			if node, ok := lookup(ports[0], "nodePort"); (tc.env == "") != ok || (ok && node != float64(30081)) {
				t.Errorf("Service node port is %v, want 30081 with a live cell and none without", node)
			}
			var owners []string
			for _, c := range podContainers(serverPod(t, objs)) {
				list, _ := lookupOr(c, "ports").([]any)
				for _, p := range list {
					if lookupOr(p, "name") == tc.target {
						owners = append(owners, fmt.Sprintf("%v:%v", lookupOr(c, "name"), lookupOr(p, "containerPort")))
					}
				}
			}
			if want := []string{fmt.Sprintf("%s:%v", tc.container, tc.port)}; !slices.Equal(owners, want) {
				t.Errorf("the port %s is %v, want %v", tc.target, owners, want)
			}
			if gate := containerNamed(serverPod(t, objs), "attest-gate"); (gate != nil) != (tc.env == "") {
				t.Errorf("the pod holds attest-gate: %v, want it only with a live cell", gate != nil)
			} else if gate != nil && argValue(get[[]any](t, gate, "args"), "--listen") != "0.0.0.0:8082" {
				t.Errorf("the gate listens on %s, want 0.0.0.0:8082", argValue(get[[]any](t, gate, "args"), "--listen"))
			}
		})
	}
}

// TestAttestGateContainer: container attest-gate runs the plugin image by digest with the limits of the Gate row, requests 10m and
// 16Mi with a memory limit of 64Mi, a read-only root, no API token and no volume.
func TestAttestGateContainer(t *testing.T) {
	t.Parallel()
	r, objs := serverObjects(t, "dev-cp")
	pod := serverPod(t, objs)
	gate := containerNamed(pod, "attest-gate")
	if gate == nil {
		t.Fatal("the pod has no attest-gate container")
	}
	if got := get[string](t, gate, "image"); got != "localhost:5001/cluster-jwt-server@"+r.digest {
		t.Errorf("attest-gate image is %q, want the plugin image by digest", got)
	}
	want := []string{"attest-gate", "--listen", "0.0.0.0:8082", "--upstream", "127.0.0.1:8081", "--max-conns", "256", "--source-conns", "16",
		"--source-rate", "5", "--source-burst", "20", "--first-record", "5s", "--health", "127.0.0.1:8088"}
	if got := fmt.Sprint(get[[]any](t, gate, "args")); got != fmt.Sprint(want) {
		t.Errorf("attest-gate args are %s, want %v", got, want)
	}
	if _, ok := gate["command"]; ok {
		t.Errorf("attest-gate sets a command %v, want the entry point of the image", gate["command"])
	}
	if res := fmt.Sprint(lookupOr(gate, "resources")); res != "map[limits:map[memory:64Mi] requests:map[cpu:10m memory:16Mi]]" {
		t.Errorf("attest-gate resources are %s", res)
	}
	if _, ok := gate["volumeMounts"]; ok {
		t.Errorf("attest-gate mounts %v, want no volume and no API token", gate["volumeMounts"])
	}
	sc := get[map[string]any](t, gate, "securityContext")
	if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || !slices.Equal(get[[]any](t, sc, "capabilities", "drop"), []any{"ALL"}) {
		t.Errorf("attest-gate securityContext is %v", sc)
	}
	if _, ok := sc["capabilities"].(map[string]any)["add"]; ok {
		t.Error("attest-gate adds a capability")
	}
	if pod["automountServiceAccountToken"] != false {
		t.Error("the pod mounts a ServiceAccount token")
	}
}

// effectiveUser returns the user that a container runs as: its own runAsUser, or the one of the pod.
func effectiveUser(pod, c map[string]any) any {
	if u, ok := lookup(c, "securityContext", "runAsUser"); ok {
		return u
	}
	return lookupOr(pod, "securityContext", "runAsUser")
}

// TestServerMountsOnlyStaged: only the init container stage mounts the Secret volumes upstream-all and datastore. It stages the
// intermediate of its own ordinal and the pgpass file into the memory volume staged, which spire-server mounts read-only, and from
// which the disk UpstreamAuthority and the datastore connection read. stage writes the key 0400 and pgpass 0600, so it runs as
// the user of spire-server. The pgpass fields of stage match the connection string.
func TestServerMountsOnlyStaged(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		postgres bool
		render   func(t *testing.T) map[string]object
	}{
		{"dev-cp on postgres", true, func(t *testing.T) map[string]object { _, objs := serverObjects(t, "dev-cp"); return objs }},
		{"one server on SQLite", false, func(t *testing.T) map[string]object {
			r := render(t, "SPIRE_AGENT_CELLS=dev-cell-1")
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			return docs(t, r.stdout)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := tc.render(t)
			pod := serverPod(t, objs)
			for _, c := range podContainers(pod) {
				name := fmt.Sprint(lookupOr(c, "name"))
				for _, m := range mountList(t, c) {
					vol, rest, _ := strings.Cut(m, "=")
					switch {
					case (vol == "upstream-all" || vol == "datastore") && name != "stage":
						t.Errorf("%s mounts %s", name, m)
					case vol == "staged" && name != "stage" && !strings.HasSuffix(rest, ",true"):
						t.Errorf("%s mounts staged writable: %s", name, m)
					}
				}
			}
			stage := containerNamed(pod, "stage")
			server := containerNamed(pod, "spire-server")
			if stage == nil || server == nil {
				t.Fatalf("the pod holds %v, want stage and spire-server", containerNames(pod))
			}
			wantStage := []string{"upstream-all=/run/spire/upstream-all,true", "staged=/run/spire/staged,<nil>"}
			if tc.postgres {
				wantStage = []string{"upstream-all=/run/spire/upstream-all,true", "datastore=/run/spire/datastore,true", "staged=/run/spire/staged,<nil>"}
			}
			if got := mountList(t, stage); !slices.Equal(got, wantStage) {
				t.Errorf("stage mounts %v, want %v", got, wantStage)
			}
			if !slices.Contains(mountList(t, server), "staged=/run/spire/staged,true") {
				t.Errorf("spire-server mounts %v, want staged read-only at /run/spire/staged", mountList(t, server))
			}
			volumes := get[[]any](t, pod, "volumes")
			if v := named(t, volumes, "upstream-all"); get[string](t, v, "secret", "secretName") != "spire-upstream" {
				t.Errorf("upstream-all is %v", v)
			}
			hasDatastore := slices.ContainsFunc(volumes, func(v any) bool { return lookupOr(v, "name") == "datastore" })
			if hasDatastore != tc.postgres {
				t.Errorf("the pod has the datastore volume: %v, want %v", hasDatastore, tc.postgres)
			}
			if u, w := effectiveUser(pod, stage), effectiveUser(pod, server); u == nil || u != w {
				t.Errorf("stage runs as %v and spire-server as %v; the staged key (0400) and pgpass (0600) need one user", u, w)
			}

			args := get[[]any](t, stage, "args")
			want := []any{"stage", "--pod", "$(POD_NAME)", "--pod-prefix", "spire-server", "--upstream", "/run/spire/upstream-all", "--to", "/run/spire/staged"}
			if tc.postgres {
				want = append(want, "--datastore", "/run/spire/datastore", "--db-host", "spire-datastore.spire-system.svc.cluster.local",
					"--db-port", "5432", "--db-name", "spire", "--db-user", "spire")
			}
			if !slices.Equal(args, want) {
				t.Errorf("stage args are %v, want %v", args, want)
			}
			if env := fmt.Sprint(lookupOr(stage, "env")); env != "[map[name:POD_NAME valueFrom:map[fieldRef:map[fieldPath:metadata.name]]]]" {
				t.Errorf("stage env is %s, want POD_NAME from metadata.name", env)
			}

			text := serverConfText(t, objs)
			for _, want := range []string{`key_file_path = "/run/spire/staged/intermediate.key"`, `cert_file_path = "/run/spire/staged/intermediate.crt"`,
				`bundle_file_path = "/run/spire/staged/root.crt"`} {
				if !strings.Contains(text, want) {
					t.Errorf("server.conf lacks %s", want)
				}
			}
			if strings.Contains(text, "/run/spire/upstream") {
				t.Error("server.conf reads the Secret volume")
			}
			var top map[string]any
			if err := hcl.Decode(&top, text); err != nil {
				t.Fatal(err)
			}
			data := hclAt(t, top, "plugins", "DataStore", "sql", "plugin_data").([]map[string]any)[0]
			if !tc.postgres {
				if data["database_type"] != "sqlite3" {
					t.Errorf("the datastore is %v, want sqlite3", data)
				}
				return
			}
			conn := fmt.Sprint(data["connection_string"])
			wantConn := "host=" + argValue(args, "--db-host") + " port=" + argValue(args, "--db-port") + " dbname=" + argValue(args, "--db-name") +
				" user=" + argValue(args, "--db-user") + " sslmode=disable passfile=/run/spire/staged/pgpass connect_timeout=5"
			if data["database_type"] != "postgres" || conn != wantConn || data["max_open_conns"] != 10 || data["max_idle_conns"] != 10 {
				t.Errorf("the datastore is %v, want postgres with %q and 10 connections", data, wantConn)
			}
		})
	}
}

// TestUpstreamPerOrdinal: ExternalSecret spire-upstream holds the intermediate pair of each ordinal, as intermediate-key-<n> and
// intermediate-cert-<n> from <cluster>/spire-server-<n>/intermediate-key and -cert, and the root. Each remote key has the three
// parts of secret_name in scripts/lib.sh: no part is empty or holds a slash or white space.
func TestUpstreamPerOrdinal(t *testing.T) {
	t.Parallel()
	pairs := func(t *testing.T, objs map[string]object) []string {
		t.Helper()
		var out []string
		for _, d := range get[[]any](t, objs["ExternalSecret/spire-upstream"], "spec", "data") {
			key := get[string](t, d, "remoteRef", "key")
			if !regexp.MustCompile(`^[^/\s]+/[^/\s]+/[^/\s]+$`).MatchString(key) {
				t.Errorf("remote key %q does not have the three parts of secret_name", key)
			}
			out = append(out, get[string](t, d, "secretKey")+"<-"+key)
		}
		return out
	}
	_, objs := serverObjects(t, "dev-cp")
	want := []string{"intermediate-key-0<-dev-cp/spire-server-0/intermediate-key", "intermediate-cert-0<-dev-cp/spire-server-0/intermediate-cert",
		"intermediate-key-1<-dev-cp/spire-server-1/intermediate-key", "intermediate-cert-1<-dev-cp/spire-server-1/intermediate-cert",
		"root-cert<-dev-cp/spire-server/root-cert"}
	if got := pairs(t, objs); !slices.Equal(got, want) {
		t.Errorf("two servers: data is %v, want %v", got, want)
	}
	r := render(t, "SPIRE_AGENT_CELLS=dev-cell-1")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	want = []string{"intermediate-key-0<-dev-cp/spire-server-0/intermediate-key", "intermediate-cert-0<-dev-cp/spire-server-0/intermediate-cert",
		"root-cert<-dev-cp/spire-server/root-cert"}
	if got := pairs(t, docs(t, hydrated(r.stdout, "dev-cp"))); !slices.Equal(got, want) {
		t.Errorf("one server: data is %v, want %v", got, want)
	}
}

// TestPluginBudgetsSplit: each server takes its share of the per-cell budgets of the Attestation row (8 in flight, 2 each
// second, a burst of 10): ceil(8 / n), 2 / n and ceil(10 / n) for n servers. The per-source keys and the limits file on the data
// volume are set explicitly.
func TestPluginBudgetsSplit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		env             []string
		inflight, burst int
		rate            float64
	}{
		{"one server", []string{"SPIRE_AGENT_CELLS=dev-cell-1"}, 8, 10, 2},
		{"two servers", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_DATASTORE=postgres", "SPIRE_SERVER_REPLICAS=2"}, 4, 5, 1},
		{"three servers", []string{"SPIRE_AGENT_CELLS=dev-cell-1", "SPIRE_DATASTORE=postgres", "SPIRE_SERVER_REPLICAS=3"}, 3, 4, 0.666667},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := render(t, tc.env...)
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			var conf struct {
				Plugins struct {
					NodeAttestor struct {
						ClusterJWT struct {
							Data struct {
								Inflight       int     `hcl:"per_cell_inflight"`
								Rate           float64 `hcl:"per_cell_rate"`
								Burst          int     `hcl:"per_cell_burst"`
								SourceInflight int     `hcl:"per_source_inflight"`
								SourceFailures int     `hcl:"per_source_failures"`
								SourceRefill   string  `hcl:"per_source_refill"`
								RequireSource  *bool   `hcl:"require_source"`
								LimitsFile     string  `hcl:"limits_file"`
								MaxSources     int     `hcl:"max_sources"`
							} `hcl:"plugin_data"`
						} `hcl:"cluster_jwt"`
					} `hcl:"NodeAttestor"`
				} `hcl:"plugins"`
			}
			if err := hcl.Decode(&conf, serverConfText(t, docs(t, r.stdout))); err != nil {
				t.Fatal(err)
			}
			d := conf.Plugins.NodeAttestor.ClusterJWT.Data
			if d.Inflight != tc.inflight || d.Rate != tc.rate || d.Burst != tc.burst {
				t.Errorf("per-cell budgets are %d in flight, %v each second, burst %d; want %d, %v, %d", d.Inflight, d.Rate, d.Burst, tc.inflight, tc.rate, tc.burst)
			}
			if d.SourceInflight != 2 || d.SourceFailures != 10 || d.SourceRefill != "6s" || d.RequireSource == nil || !*d.RequireSource ||
				d.LimitsFile != "/run/spire/data/cluster_jwt-limits.json" || d.MaxSources != 4096 {
				t.Errorf("per-source settings are %+v", d)
			}
		})
	}
}

// TestServerInstanceID: spire-server (whose environment the plugin inherits), agent-ban and attest-gate each set
// OTEL_RESOURCE_ATTRIBUTES=service.instance.id=$(POD_NAME), with POD_NAME from the pod name before it, so two servers write two
// series.
func TestServerInstanceID(t *testing.T) {
	t.Parallel()
	_, objs := serverObjects(t, "dev-cp")
	pod := serverPod(t, objs)
	for _, name := range []string{"spire-server", "agent-ban", "attest-gate"} {
		c := containerNamed(pod, name)
		if c == nil {
			t.Fatalf("the pod has no %s container", name)
		}
		pos := map[string]int{}
		for i, e := range get[[]any](t, c, "env") {
			pos[get[string](t, e, "name")] = i
			switch lookupOr(e, "name") {
			case "POD_NAME":
				if lookupOr(e, "valueFrom", "fieldRef", "fieldPath") != "metadata.name" {
					t.Errorf("%s POD_NAME is %v, want metadata.name", name, e)
				}
			case "OTEL_RESOURCE_ATTRIBUTES":
				if lookupOr(e, "value") != "service.instance.id=$(POD_NAME)" {
					t.Errorf("%s OTEL_RESOURCE_ATTRIBUTES is %v", name, lookupOr(e, "value"))
				}
			}
		}
		p, okP := pos["POD_NAME"]
		o, okO := pos["OTEL_RESOURCE_ATTRIBUTES"]
		if !okP || !okO || p > o {
			t.Errorf("%s env order is %v, want POD_NAME before OTEL_RESOURCE_ATTRIBUTES", name, pos)
		}
	}
}

// TestServerReadiness: spire-server is ready through healthcheck every 5 s and leaves the endpoints after 2 failures. attest-gate is
// ready while its health endpoint can dial the server. That endpoint binds the loopback, so the probe runs attest-gate-probe in
// the container, with a kubelet timeout above the wait of the probe.
func TestServerReadiness(t *testing.T) {
	t.Parallel()
	_, objs := serverObjects(t, "dev-cp")
	pod := serverPod(t, objs)
	probe := get[map[string]any](t, containerNamed(pod, "spire-server"), "readinessProbe")
	if fmt.Sprint(lookupOr(probe, "exec", "command")) != "[/opt/spire/bin/spire-server healthcheck -socketPath /run/spire/sockets/api.sock]" ||
		probe["periodSeconds"] != float64(5) || probe["failureThreshold"] != float64(2) {
		t.Errorf("spire-server readiness is %v, want healthcheck every 5 s with 2 failures", probe)
	}
	gate := containerNamed(pod, "attest-gate")
	if gate == nil {
		t.Fatal("the pod has no attest-gate container")
	}
	gp := get[map[string]any](t, gate, "readinessProbe")
	cmd := get[[]any](t, gp, "exec", "command")
	if len(cmd) < 2 || cmd[0] != "/ko-app/cluster-jwt-server" || cmd[1] != "attest-gate-probe" {
		t.Fatalf("attest-gate readiness runs %v, want /ko-app/cluster-jwt-server attest-gate-probe", cmd)
	}
	if got, want := argValue(cmd, "--health"), argValue(get[[]any](t, gate, "args"), "--health"); got != want || want == "" {
		t.Errorf("the probe asks %q, and the gate serves health on %q", got, want)
	}
	wait, err := time.ParseDuration(argValue(cmd, "--timeout"))
	if err != nil {
		t.Fatalf("the probe sets no --timeout: %v", cmd)
	}
	if limit, _ := gp["timeoutSeconds"].(float64); limit < 2 || time.Duration(limit)*time.Second <= wait {
		t.Errorf("the probe timeoutSeconds is %v, want at least 2 and above the probe wait of %s", gp["timeoutSeconds"], wait)
	}
	if _, ok := gate["livenessProbe"]; ok {
		t.Error("attest-gate has a liveness probe, which would restart it while the server starts")
	}
}

// TestServerLivenessToleratesDatastoreOutage: SPIRE v1.15.5 ignores healthcheck -shallow, so the liveness probe of spire-server reads the
// datastore too. A PostgreSQL outage must then not restart the servers for at least 5 minutes, or both servers go into CrashLoopBackOff
// while the datastore restarts. The readiness probe keeps its datastore check, so the Service drops a server that cannot reach it.
func TestServerLivenessToleratesDatastoreOutage(t *testing.T) {
	t.Parallel()
	for _, cluster := range []string{"dev-cp", "management"} {
		_, objs := serverObjects(t, cluster)
		probe := get[map[string]any](t, containerNamed(serverPod(t, objs), "spire-server"), "livenessProbe")
		period, _ := probe["periodSeconds"].(float64)
		if period == 0 {
			period = 10
		}
		failures, _ := probe["failureThreshold"].(float64)
		if failures == 0 {
			failures = 3
		}
		// The first failed probe can come right after the outage starts, so the shortest tolerated outage is one period less.
		if tolerated := time.Duration(period*(failures-1)) * time.Second; tolerated < 5*time.Minute {
			t.Errorf("%s: the liveness probe can restart spire-server after %s of outage (%v s x (%v - 1)), want at least 5m", cluster, tolerated, period, failures)
		}
	}
	_, objs := serverObjects(t, "dev-cp")
	ready := get[map[string]any](t, containerNamed(serverPod(t, objs), "spire-server"), "readinessProbe")
	if cmd := fmt.Sprint(lookupOr(ready, "exec", "command")); strings.Contains(cmd, "-shallow") || !strings.Contains(cmd, "healthcheck") {
		t.Errorf("the readiness probe runs %s, want the full healthcheck that reads the datastore", cmd)
	}
}

// TestManagementServerUnchanged: the management server keeps one server on SQLite with the disk key manager, binds 0.0.0.0 with no
// gate and no PROXY trust, has no init container and no stage, and the render fetches no image.
func TestManagementServerUnchanged(t *testing.T) {
	t.Parallel()
	r, objs := serverObjects(t, "management")
	if strings.TrimSpace(r.log) != "" {
		t.Errorf("the render ran host commands:\n%s", r.log)
	}
	sts := objs["StatefulSet/spire-server"]
	if get[float64](t, sts, "spec", "replicas") != 1 {
		t.Errorf("management runs %v servers", lookupOr(sts, "spec", "replicas"))
	}
	pod := serverPod(t, objs)
	if names := containerNames(pod); !slices.Equal(names, []string{"spire-server", "spire-controller-manager"}) {
		t.Errorf("the pod holds %v, want spire-server and spire-controller-manager only", names)
	}
	for _, v := range get[[]any](t, pod, "volumes") {
		if n := lookupOr(v, "name"); n == "staged" || n == "upstream-all" || n == "datastore" {
			t.Errorf("the pod has the volume %v", n)
		}
	}
	text := serverConfText(t, objs)
	if s := decodeServerBlock(t, text); s.BindAddress != "0.0.0.0" || s.BindPort != 8081 || len(s.TrustedCIDRs) != 0 {
		t.Errorf("the server block is %+v, want 0.0.0.0:8081 with no PROXY trust", s)
	}
	var top map[string]any
	if err := hcl.Decode(&top, text); err != nil {
		t.Fatal(err)
	}
	data := hclAt(t, top, "plugins", "DataStore", "sql", "plugin_data").([]map[string]any)[0]
	if data["database_type"] != "sqlite3" || data["connection_string"] != "/run/spire/data/datastore.sqlite3" {
		t.Errorf("the datastore is %v, want SQLite on the data volume", data)
	}
	ports := get[[]any](t, objs["Service/spire-server"], "spec", "ports")
	if len(ports) != 1 || lookupOr(ports[0], "targetPort") != "grpc" {
		t.Errorf("Service ports are %v, want one port to grpc", ports)
	}
	for _, key := range datastoreObjects {
		if objs[key] != nil {
			t.Errorf("the management render holds %s", key)
		}
	}
}
