package scripts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// The test binary plays mgmtd for the key set, epoch and resume scripts. The stub mise runs it with KEYSETS_FAKE_MGMT=1 and the
// arguments of mgmt. It keeps its state in $STUB_DIR/mgmt: key (the 32-byte seed of the key of mgmtd), held-<class>.env,
// pending-<class>.env, epoch (a number), epoch-statement.env, epoch-pending.env, reported-epoch, behind (the count of status calls
// that still answer behind:true), no-reports (the count of epoch proposals that wait for the first reports), floor-mark (the epoch of a
// bundle version that status shows), hidden-floor (an epoch floor that no status mark shows) and floor-at-sign (a hidden floor that
// appears at the first epoch signature).
func init() {
	if os.Getenv("KEYSETS_FAKE_MGMT") == "1" {
		os.Exit(fakeKS(os.Args[1:], os.Stdin, os.Stdout))
	}
}

var ksClasses = []string{keyset.ClassRecovery, keyset.ClassMgmtKeys, keyset.ClassEnvRoots}

func ksNumber(dir, name string) int {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func ksSetNumber(dir, name string, n int) {
	_ = os.WriteFile(filepath.Join(dir, name), []byte(strconv.Itoa(n)), 0o644)
}

func fakeKS(args []string, in io.Reader, out io.Writer) int {
	stub := os.Getenv("STUB_DIR")
	dir := filepath.Join(stub, "mgmt")
	if f, err := os.OpenFile(filepath.Join(stub, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "mgmt %s\n", strings.Join(args, " "))
		f.Close()
	}
	seed, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		return fakeKeysetsFail(out, "no key")
	}
	mgmtKey := ed25519.NewKeyFromSeed(seed)
	held := func(class string) (keyset.Held, bool) {
		b, err := os.ReadFile(filepath.Join(dir, "held-"+class+".env"))
		if err != nil {
			return keyset.Held{}, false
		}
		h, _, err := keyset.Parse(b)
		return h, err == nil
	}
	trust := func() keyset.Trust {
		var t keyset.Trust
		if h, ok := held(keyset.ClassRecovery); ok {
			t.Recovery = &h
		}
		if b, err := os.ReadFile(filepath.Join(dir, "held-directory.env")); err == nil {
			if d, _, err := approve.ParseDirectory(b); err == nil {
				t.Directory = &d
			}
		}
		return t
	}
	planned := func(class string) bool {
		b, _ := os.ReadFile(filepath.Join(dir, "mode-"+class))
		return string(b) == "planned"
	}
	put := func(prefix, class string, env []byte) {
		_ = os.WriteFile(filepath.Join(dir, prefix+class+".env"), env, 0o644)
	}
	view := func() int {
		v := mgmtapi.KeysetsView{Classes: map[string]mgmtapi.KeysetView{}, Epoch: uint64(ksNumber(dir, "epoch"))}
		for _, class := range ksClasses {
			h, ok := held(class)
			if !ok {
				continue
			}
			ids := []string{}
			for _, k := range h.Set.Keys {
				ids = append(ids, k.ID)
			}
			v.Classes[class] = mgmtapi.KeysetView{Version: bundle.Version{Epoch: h.Set.Version.Epoch, Counter: h.Set.Version.Counter}, Envelope: h.Envelope, Keys: ids, Acked: []string{}, Unacked: unackedOf(dir, class)}
			if p, err := os.ReadFile(filepath.Join(dir, "pending-"+class+".env")); err == nil {
				if v.Pending == nil {
					v.Pending = map[string]json.RawMessage{}
				}
				v.Pending[class] = p
				if class == keyset.ClassEnvRoots || class == keyset.ClassMgmtKeys && !planned(class) {
					if v.QuorumOnly == nil {
						v.QuorumOnly = map[string]bool{}
					}
					v.QuorumOnly[class] = true
				}
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, "epoch-statement.env")); err == nil {
			v.Statement = b
		}
		b, _ := json.Marshal(v)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	// epochFloor models Plane.epochFloor: the record epoch (at least 1), the held epoch, the reported epoch, the version marks and
	// floors that no status mark shows.
	epochFloor := func() int {
		return max(1, ksNumber(dir, "epoch"), ksNumber(dir, "reported-epoch"), ksNumber(dir, "floor-mark"), ksNumber(dir, "hidden-floor"))
	}
	epochView := func() int {
		v := mgmtapi.EpochView{Epoch: uint64(ksNumber(dir, "epoch"))}
		if b, err := os.ReadFile(filepath.Join(dir, "epoch-statement.env")); err == nil {
			v.Statement = b
		}
		if b, err := os.ReadFile(filepath.Join(dir, "epoch-pending.env")); err == nil {
			v.Pending = b
			_, sigs, _ := record.Signatures(b, keyset.EpochPayloadType)
			for _, s := range sigs {
				if s.KeyID != "mgmtd" {
					v.Signed++
				}
			}
		}
		b, _ := json.Marshal(v)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	body, _ := io.ReadAll(in)
	switch strings.Join(args[:min(len(args), 2)], " ") {
	case "pubkey":
		fmt.Fprintf(out, "{\"spec.pub\":%q}\n", base64.StdEncoding.EncodeToString(mgmtKey.Public().(ed25519.PublicKey)))
		return 0
	case "status":
		behind := ksNumber(dir, "behind") > 0
		if behind {
			ksSetNumber(dir, "behind", ksNumber(dir, "behind")-1)
		}
		e := strconv.Itoa(ksNumber(dir, "epoch"))
		r := strconv.Itoa(ksNumber(dir, "reported-epoch"))
		marks := []mgmtapi.Mark{{Name: "first_report", Held: "1.0", Reported: "1.0"}, {Name: "envd_epoch", Held: e, Reported: r}, {Name: "epoch/dev-cell-1", Held: e, Reported: r}}
		if fm := ksNumber(dir, "floor-mark"); fm > 0 {
			v := strconv.Itoa(fm) + ".3"
			marks = append(marks, mgmtapi.Mark{Name: "bundle/dev-cell-1", Held: v, Reported: v})
		}
		b, _ := json.Marshal(mgmtapi.MarksView{Behind: behind, Marks: marks})
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["signed"] = map[string]any{"epoch": max(1, ksNumber(dir, "epoch")), "counter": 1}
		o, _ := json.Marshal(m)
		fmt.Fprintf(out, "%s\n", o)
		return 0
	case "approvers restore":
		fmt.Fprintf(out, "{\"restored\":true}\n")
		return 0
	case "keysets get":
		n := ksNumber(dir, "gets") + 1
		ksSetNumber(dir, "gets", n)
		if ms := ksNumber(dir, "get-sleep-ms"); ms > 0 {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		if left := ksNumber(dir, "ack-gets"); left > 0 {
			ksSetNumber(dir, "ack-gets", left-1)
			if left == 1 {
				for _, class := range ksClasses {
					_ = os.Remove(filepath.Join(dir, "unacked-"+class+".txt"))
				}
			}
		}
		if swap, err := os.ReadFile(filepath.Join(dir, "swap-pending.env")); err == nil && (ksNumber(dir, "swap-at") == 0 && n >= 2 || n == ksNumber(dir, "swap-at")) {
			put("pending-", keyset.ClassMgmtKeys, swap)
		}
		return view()
	case "keysets init":
		for _, class := range ksClasses {
			if _, ok := held(class); ok {
				return fakeKeysetsFail(out, "conflict keysets_exist")
			}
		}
		var req mgmtapi.KeysetsInit
		if err := json.Unmarshal(body, &req); err != nil {
			return fakeKeysetsFail(out, "body_invalid")
		}
		pop := make([][]byte, len(req.Pop))
		for i, p := range req.Pop {
			pop[i] = p
		}
		rh, err := keyset.Genesis(req.Genesis[keyset.ClassRecovery], recoveryEnv, pop)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid "+keyset.Detail(err))
		}
		sets := map[string][]byte{keyset.ClassRecovery: req.Genesis[keyset.ClassRecovery]}
		for class, env := range req.Genesis {
			if class == keyset.ClassRecovery {
				continue
			}
			if _, err := keyset.GenesisSigned(env, recoveryEnv, keyset.Trust{Recovery: &rh}); err != nil {
				return fakeKeysetsFail(out, "keyset_invalid "+keyset.Detail(err))
			}
			sets[class] = env
		}
		for class, env := range sets {
			put("held-", class, env)
		}
		return view()
	case "keysets restore":
		var envs []json.RawMessage
		if err := json.Unmarshal(body, &envs); err != nil || len(envs) == 0 {
			return fakeKeysetsFail(out, "body_invalid")
		}
		for _, env := range envs {
			n, _, err := keyset.Parse(env)
			if err != nil {
				return fakeKeysetsFail(out, "keyset_invalid "+keyset.Detail(err))
			}
			if f, err := os.OpenFile(filepath.Join(stub, "calls"), os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
				fmt.Fprintf(f, "restore %s %d.%d\n", n.Set.Class, n.Set.Version.Epoch, n.Set.Version.Counter)
				f.Close()
			}
			cur, ok := held(n.Set.Class)
			if !ok {
				put("held-", n.Set.Class, env)
				continue
			}
			next, changed, err := keyset.Adopt(&cur, env, recoveryEnv, trust(), keyset.Quorum)
			if err != nil {
				return fakeKeysetsFail(out, "keyset_invalid "+keyset.Detail(err))
			}
			if changed {
				put("held-", n.Set.Class, next.Envelope)
			}
		}
		return view()
	case "keysets serve":
		if len(args) != 5 || args[2] != "--class" || args[4] != "--force" {
			return fakeKeysetsFail(out, "unexpected mgmt call")
		}
		put("forced-", args[3], body)
		return view()
	case "keysets propose":
		if len(args) < 4 || args[2] != "--class" {
			return fakeKeysetsFail(out, "unexpected mgmt call")
		}
		var next keyset.Set
		if record.DecodeStrict(body, &next) != nil || next.Class != args[3] {
			return fakeKeysetsFail(out, "keyset_invalid decode")
		}
		cur, ok := held(next.Class)
		if !ok || next.Version.Counter != cur.Set.Version.Counter+1 || next.PreviousSHA256 != cur.PayloadSHA256 {
			return fakeKeysetsFail(out, "keyset_invalid version")
		}
		if names := unackedOf(dir, next.Class); len(names) > 0 && !slices.Contains(args[4:], "--emergency") {
			return fakeKeysetsFail(out, "not_acknowledged "+strings.Join(names, ","))
		}
		env, err := keyset.Sign(next, "mgmtd", mgmtKey)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid shape")
		}
		mode := "quorum"
		if slices.Contains(args[4:], "--planned") {
			mode = "planned"
		}
		_ = os.WriteFile(filepath.Join(dir, "mode-"+next.Class), []byte(mode), 0o644)
		put("pending-", next.Class, env)
		return view()
	case "keysets sign":
		if len(args) != 6 || args[2] != "--class" || args[4] != "--id" {
			return fakeKeysetsFail(out, "unexpected mgmt call")
		}
		class, id := args[3], args[5]
		pending, err := os.ReadFile(filepath.Join(dir, "pending-"+class+".env"))
		cur, ok := held(class)
		if err != nil || !ok {
			return fakeKeysetsFail(out, "conflict no_pending")
		}
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		pbody, psigs, _ := record.Signatures(pending, keyset.PayloadType)
		keys := keyset.RecoveryKeys(trustRecovery(trust()))
		mode := keyset.Quorum
		if planned(class) && class == keyset.ClassMgmtKeys {
			mode = keyset.Planned
			if d := trust().Directory; d != nil {
				for _, a := range d.Directory.Approvers {
					keys[a.ID] = a.PublicKey
				}
			}
		}
		if k, ok := keys[id]; derr != nil || !ok || !record.VerifySignature(keyset.PayloadType, pbody, record.Signature{KeyID: id, Sig: raw}, k) {
			return fakeKeysetsFail(out, "signature_invalid")
		}
		var kept []record.Signature
		for _, s := range psigs {
			if (s.KeyID != "mgmtd" || mode == keyset.Planned) && s.KeyID != id {
				kept = append(kept, s)
			}
		}
		merged, err := record.Assemble(keyset.PayloadType, pbody, append(kept, record.Signature{KeyID: id, Sig: raw}))
		if err != nil {
			return fakeKeysetsFail(out, "too_many_signatures")
		}
		if _, changed, err := keyset.Adopt(&cur, merged, recoveryEnv, trust(), mode); err == nil && changed {
			put("held-", class, merged)
			_ = os.Remove(filepath.Join(dir, "pending-"+class+".env"))
			fakeAdopted(dir, class, merged)
		} else {
			put("pending-", class, merged)
		}
		return view()
	case "rotate-key --stage", "rotate-key --commit", "rotate-key --emergency", "rotate-key":
		return fakeRotateKey(dir, out, args[1:], held, mgmtKey, put)
	case "configmap next", "configmap spec", "configmap":
		if len(args) == 2 && args[1] == "next" {
			if b, err := os.ReadFile(filepath.Join(dir, "next-key")); err == nil {
				fmt.Fprint(out, base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey)))
			}
			return 0
		}
		fmt.Fprint(out, base64.StdEncoding.EncodeToString(mgmtKey.Public().(ed25519.PublicKey)))
		return 0
	case "epoch get":
		return epochView()
	case "epoch propose":
		if len(args) != 4 || args[2] != "--epoch" {
			return fakeKeysetsFail(out, "unexpected mgmt call")
		}
		n, _ := strconv.ParseUint(args[3], 10, 64)
		if left := ksNumber(dir, "no-reports"); left > 0 {
			ksSetNumber(dir, "no-reports", left-1)
			return fakeKeysetsFail(out, "state_behind: no_report_since_start")
		}
		if _, ok := held(keyset.ClassRecovery); !ok {
			return fakeKeysetsFail(out, "keyset_invalid no_set")
		}
		if n <= uint64(epochFloor()) {
			return fakeKeysetsFail(out, "epoch_unproven: lower")
		}
		if os.Getenv("STUB_EPOCH_SWAP") != "" {
			// Another epoch than the one that was asked for.
			n += 5
		}
		at := time.Date(2026, 12, 2, 10, 11, 12, 0, time.UTC)
		stmt, _ := json.Marshal(keyset.Statement{Env: recoveryEnv, Epoch: n, IssuedAt: at})
		env, err := record.SignEnvelopeAs(keyset.EpochPayloadType, "mgmtd", stmt, mgmtKey)
		if err != nil {
			return fakeKeysetsFail(out, "internal")
		}
		_ = os.WriteFile(filepath.Join(dir, "epoch-pending.env"), env, 0o644)
		return epochView()
	case "epoch sign":
		if len(args) != 4 || args[2] != "--id" {
			return fakeKeysetsFail(out, "unexpected mgmt call")
		}
		id := args[3]
		if v := ksNumber(dir, "floor-at-sign"); v > 0 {
			ksSetNumber(dir, "hidden-floor", v)
		}
		pending, err := os.ReadFile(filepath.Join(dir, "epoch-pending.env"))
		if err != nil {
			return fakeKeysetsFail(out, "conflict no_pending")
		}
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		pbody, psigs, _ := record.Signatures(pending, keyset.EpochPayloadType)
		keys := keyset.RecoveryKeys(trustRecovery(trust()))
		if k, ok := keys[id]; derr != nil || !ok || !record.VerifySignature(keyset.EpochPayloadType, pbody, record.Signature{KeyID: id, Sig: raw}, k) {
			return fakeKeysetsFail(out, "signature_invalid")
		}
		var kept []record.Signature
		for _, s := range psigs {
			if s.KeyID != "mgmtd" && s.KeyID != id {
				kept = append(kept, s)
			}
		}
		merged, err := record.Assemble(keyset.EpochPayloadType, pbody, append(kept, record.Signature{KeyID: id, Sig: raw}))
		if err != nil {
			return fakeKeysetsFail(out, "too_many_signatures")
		}
		if len(kept)+1 < 3 {
			_ = os.WriteFile(filepath.Join(dir, "epoch-pending.env"), merged, 0o644)
			return fakeKeysetsFail(out, "quorum")
		}
		var st keyset.Statement
		_ = json.Unmarshal(pbody, &st)
		if st.Epoch <= uint64(epochFloor()) {
			_ = os.WriteFile(filepath.Join(dir, "epoch-pending.env"), merged, 0o644)
			return fakeKeysetsFail(out, "epoch_unproven: lower")
		}
		_ = os.WriteFile(filepath.Join(dir, "epoch-statement.env"), merged, 0o644)
		_ = os.Remove(filepath.Join(dir, "epoch-pending.env"))
		ksSetNumber(dir, "epoch", int(st.Epoch))
		return epochView()
	}
	return fakeKeysetsFail(out, "unexpected mgmt call")
}

// trustRecovery returns the recovery set of the trust, or the zero value.
func trustRecovery(t keyset.Trust) keyset.Held {
	if t.Recovery == nil {
		return keyset.Held{}
	}
	return *t.Recovery
}

// ksMise stands in for mise: keysetctl runs the real binary, mgmt runs the test binary as the fake mgmtd, keysets and epoch run the
// real scripts (epoch answers from a stub with STUB_EPOCH_STUB), and approvers only records the call.
const ksMise = `#!/usr/bin/env bash
set -euo pipefail
echo "mise $*" >>"$STUB_DIR/calls"
[[ "${1:-}" == run ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
task="$2"; shift 2
[[ "${1:-}" != -- ]] || shift
case "$task" in
  keysetctl) exec "$STUB_KEYSETCTL" "$@" ;;
  mgmt) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" "$@" ;;
  keysets) exec "$STUB_SCRIPTS/keysets.sh" "$@" ;;
  epoch)
    if [[ -n "${STUB_EPOCH_STUB:-}" ]]; then
      if [[ -n "${STUB_EPOCH_FAIL:-}" ]]; then printf '{"level":"ERROR","msg":"epoch failed","error":"stub"}\n'; exit 1; fi
      printf '{"bumped":true}\n'
      exit 0
    fi
    exec "$STUB_SCRIPTS/epoch.sh" "$@" ;;
  approvers) printf '{"restored":true}\n' ;;
  approverctl) exec "$STUB_APPROVERCTL" "$@" ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

// ksKubectl answers the one call of keysets.sh restore: the keysets.json of the keyset-state of a cell, from $STUB_DIR/cells/<cell>.json.
const ksKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
ctx=""
for ((i = 1; i <= $#; i++)); do [[ "${!i}" == --context ]] && { j=$((i + 1)); ctx="${!j}"; }; done
[[ " $* " == *" get configmap keyset-state "* ]] || exit 0
cat "$STUB_DIR/cells/${ctx#kind-}.json" 2>/dev/null || true
`

type ksRig struct {
	*rcRig
	scripts string
}

func newKsRig(t *testing.T) *ksRig {
	t.Helper()
	r := newRcRig(t)
	r.install(false)
	scripts, err := filepath.Abs("../../scripts")
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"mise": ksMise, "kubectl": ksKubectl} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(r.stub, "cells"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &ksRig{rcRig: r, scripts: scripts}
}

func (r *ksRig) run(script string, env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(r.scripts, script)}, args...)...)
	cmd.Env = r.env(append([]string{"STUB_SCRIPTS=" + r.scripts, "STUB_APPROVERCTL=" + approverctlBinary(r.t), "POC_RESUME_POLL=0"}, env...)...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	r.assertNoSeed(out.String(), errBuf.String())
	return out.String(), errBuf.String(), code
}

func (r *ksRig) keysEnvPath() string { return filepath.Join(r.build, "recovery", "keys.env") }

func (r *ksRig) mgmtPath(name string) string { return filepath.Join(r.stub, "mgmt", name) }

func (r *ksRig) putMgmt(name string, b []byte) {
	r.t.Helper()
	if err := os.WriteFile(r.mgmtPath(name), b, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *ksRig) heldClass(class string) keyset.Held {
	r.t.Helper()
	h, _, err := keyset.Parse(mustRead(r.t, r.mgmtPath("held-"+class+".env")))
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

func (r *ksRig) hasHeld(class string) bool {
	_, err := os.Stat(r.mgmtPath("held-" + class + ".env"))
	return err == nil
}

func (r *ksRig) mgmtPub() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(mustRead(r.t, r.mgmtPath("key"))).Public().(ed25519.PublicKey)
}

// seedReads returns the names that the secret read command got.
func (r *ksRig) seedReads() []string {
	var out []string
	for _, c := range callsWith(r.calls(), "secret-read ") {
		out = append(out, strings.TrimPrefix(c, "secret-read "))
	}
	return out
}

// quorumSign adds the signatures of the recovery keys with the given indices to the envelope, and returns the result.
func (r *ksRig) quorumSign(env []byte, idx ...int) []byte {
	r.t.Helper()
	for _, i := range idx {
		var err error
		if env, err = record.AddSignature(env, keyset.PayloadType, r.keys[i-1].id(), r.keys[i-1].key); err != nil {
			r.t.Fatal(err)
		}
	}
	return env
}

// genesisEnvelopes makes the three genesis envelopes as keysets.sh init does, and stores them as the held sets of mgmtd.
func (r *ksRig) holdGenesis(root []byte) map[string][]byte {
	r.t.Helper()
	rec := keyset.Set{Class: keyset.ClassRecovery, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1}}
	for _, k := range r.keys {
		rec.Keys = append(rec.Keys, keyset.Key{ID: k.id(), Kind: keyset.KindEd25519, Data: k.pub()})
	}
	out := map[string][]byte{}
	var err error
	if out[keyset.ClassRecovery], err = keyset.Sign(rec, "recovery-1", r.keys[0].key); err != nil {
		r.t.Fatal(err)
	}
	pub := r.mgmtPub()
	mk := keyset.Set{Class: keyset.ClassMgmtKeys, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1},
		Keys: []keyset.Key{{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}}}
	env, err := keyset.Sign(mk, "recovery-1", r.keys[0].key)
	if err != nil {
		r.t.Fatal(err)
	}
	out[keyset.ClassMgmtKeys] = r.quorumSign(env, 2, 3)
	er := keyset.Set{Class: keyset.ClassEnvRoots, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1},
		Keys: []keyset.Key{{ID: rootKeyID(root), Kind: keyset.KindX509, Data: base64.StdEncoding.EncodeToString(root)}}}
	if env, err = keyset.Sign(er, "recovery-1", r.keys[0].key); err != nil {
		r.t.Fatal(err)
	}
	out[keyset.ClassEnvRoots] = r.quorumSign(env, 2, 3)
	for class, env := range out {
		r.putMgmt("held-"+class+".env", env)
	}
	return out
}

func rootKeyID(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])[:16]
}

func ksRoot(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	u, _ := url.Parse("spiffe://" + recoveryEnv + ".env.poc.internal")
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (r *ksRig) putRootCert(der []byte) {
	r.t.Helper()
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", "dev-cp_spire-server_root-cert"), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// TestKeysetsInitReadsEachSeedOnce: init reads each of the five recovery seeds in one process, gives the proof of possession from all
// five, and gets the signatures over the genesis of mgmt-keys and env-roots from the three signers of the same reads. mgmtd takes
// the genesis, and the cache holds it. A second init refuses before any seed read.
func TestKeysetsInitReadsEachSeedOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		env     []string
		signers []string
	}{
		{"default signers", nil, []string{"recovery-1", "recovery-2", "recovery-3"}},
		{"signers of the setting", []string{"POC_RECOVERY_SIGNERS=2,4,5"}, []string{"recovery-2", "recovery-4", "recovery-5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newKsRig(t)
			root := ksRoot(t)
			r.putRootCert(root)
			out, errOut, code := r.run("keysets.sh", tc.env, "init")
			if code != 0 {
				t.Fatalf("init: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			if res := oneJSON(t, out); res["initialized"] != true {
				t.Fatalf("init printed %v", res)
			}
			reads := r.seedReads()
			seen := map[string]int{}
			for _, n := range reads {
				seen[n]++
			}
			for _, k := range r.keys {
				if seen[k.name] != 1 {
					t.Errorf("the seed %s was read %d times, want once", k.name, seen[k.name])
				}
			}
			if seen["dev-cp/spire-server/root-cert"] != 1 || len(reads) != 6 {
				t.Errorf("reads %v, want the five seeds and the root certificate once each", reads)
			}
			if got := callsWith(r.calls(), "mise run keysetctl -- genesis"); len(got) != 5 {
				t.Errorf("%d genesis calls, want one for each seed: %v", len(got), got)
			}
			for _, class := range ksClasses {
				h := r.heldClass(class)
				if h.Set.Version != (keyset.Version{Epoch: 1, Counter: 1}) {
					t.Errorf("%s: version %+v, want the genesis", class, h.Set.Version)
				}
				cached := mustRead(t, filepath.Join(r.build, "keysets", class+".json"))
				if compact(t, cached) != compact(t, h.Envelope) {
					t.Errorf("%s: the cache differs from the held envelope", class)
				}
			}
			mk := r.heldClass(keyset.ClassMgmtKeys)
			if mk.Set.Keys[0].Data != base64.StdEncoding.EncodeToString(r.mgmtPub()) {
				t.Error("the mgmt-keys set does not hold the key of mgmtd")
			}
			er := r.heldClass(keyset.ClassEnvRoots)
			if er.Set.Keys[0].Data != base64.StdEncoding.EncodeToString(root) {
				t.Error("the env-roots set does not hold the root certificate")
			}
			for _, class := range []string{keyset.ClassMgmtKeys, keyset.ClassEnvRoots} {
				_, sigs, _ := keyset.Parse(r.heldClass(class).Envelope)
				var ids []string
				for _, s := range sigs {
					ids = append(ids, s.KeyID)
				}
				if !slices.Equal(ids, tc.signers) {
					t.Errorf("%s is signed by %v, want %v", class, ids, tc.signers)
				}
			}
			before := len(r.seedReads())
			if o, _, code := r.run("keysets.sh", tc.env, "init"); code != 1 || !strings.Contains(o, "holds key sets already") {
				t.Errorf("a second init: exit %d, %s", code, o)
			}
			if len(r.seedReads()) != before {
				t.Error("a refused init read a seed")
			}
		})
	}
}

// ksLink returns the next version of a held mgmt-keys set that adds a key, signed by the recovery keys 1 to 3.
func (r *ksRig) ksLink(prev keyset.Held) []byte {
	r.t.Helper()
	pub := base64.StdEncoding.EncodeToString(apGenPub(r.t))
	raw, _ := base64.StdEncoding.DecodeString(pub)
	keys := slices.Clone(prev.Set.Keys)
	keys = append(keys, keyset.Key{ID: keyset.MgmtKeyID(raw), Kind: keyset.KindEd25519, Data: pub})
	slices.SortFunc(keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
	if len(keys) > 2 {
		keys = keys[len(keys)-2:]
	}
	next := keyset.Set{Class: prev.Set.Class, Env: prev.Set.Env, Version: keyset.Version{Epoch: prev.Set.Version.Epoch, Counter: prev.Set.Version.Counter + 1},
		PreviousSHA256: prev.PayloadSHA256, Keys: keys}
	env, err := keyset.Sign(next, "recovery-1", r.keys[0].key)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.quorumSign(env, 2, 3)
}

func apGenPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _ := apGen(t)
	return pub
}

func (r *ksRig) writeCache(class string, chain ...[]byte) {
	r.t.Helper()
	dir := filepath.Join(r.build, "keysets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	var list []json.RawMessage
	for _, c := range chain {
		list = append(list, c)
	}
	b, _ := json.Marshal(list)
	if err := os.WriteFile(filepath.Join(dir, class+".chain.json"), b, 0o644); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, class+".json"), append(chain[len(chain)-1], '\n'), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// TestKeysetsRestoreFromCache: restore puts the cached chain back into a mgmtd that holds an older version, one link at a time, oldest
// first, and skips each link that mgmtd holds. A cache of the newest envelope alone cannot jump the held version, and mgmtd refuses.
func TestKeysetsRestoreFromCache(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	gen := r.holdGenesis(ksRoot(t))
	h1 := r.heldClass(keyset.ClassMgmtKeys)
	v2 := r.ksLink(h1)
	h2, _, err := keyset.Parse(v2)
	if err != nil {
		t.Fatal(err)
	}
	v3 := r.ksLink(h2)
	r.writeCache(keyset.ClassMgmtKeys, gen[keyset.ClassMgmtKeys], v2, v3)
	r.writeCache(keyset.ClassRecovery, gen[keyset.ClassRecovery])
	r.writeCache(keyset.ClassEnvRoots, gen[keyset.ClassEnvRoots])
	out, errOut, code := r.run("keysets.sh", nil, "restore")
	if code != 0 {
		t.Fatalf("restore: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if got := r.heldClass(keyset.ClassMgmtKeys).Set.Version.Counter; got != 3 {
		t.Fatalf("mgmtd holds mgmt-keys version %d, want 3", got)
	}
	if got := callsWith(r.calls(), "restore "); !slices.Equal(got, []string{"restore mgmt-keys 1.2", "restore mgmt-keys 1.3"}) {
		t.Fatalf("links posted: %v, want 1.2 and 1.3 in that order and nothing else", got)
	}
	res := oneJSON(t, out)
	if from, _ := res["from"].(string); !strings.Contains(from, "build/keysets") {
		t.Errorf("restore printed %v", res)
	}
	if len(r.seedReads()) != 0 || len(callsWith(r.calls(), "kubectl")) != 0 {
		t.Errorf("restore from the cache read a seed or a cell:\n%s", strings.Join(r.calls(), "\n"))
	}

	t.Run("a cache of the newest envelope cannot jump", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		h1 := r.heldClass(keyset.ClassMgmtKeys)
		v2 := r.ksLink(h1)
		h2, _, _ := keyset.Parse(v2)
		v3 := r.ksLink(h2)
		dir := filepath.Join(r.build, "keysets")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mgmt-keys.json"), append(v3, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		out, _, code := r.run("keysets.sh", nil, "restore")
		if code != 1 || !strings.Contains(out, "previous") {
			t.Fatalf("restore: exit %d, %s, want the refusal previous", code, out)
		}
		oneJSON(t, out)
		if got := r.heldClass(keyset.ClassMgmtKeys).Set.Version.Counter; got != 1 {
			t.Errorf("mgmtd holds version %d after a refused jump, want 1", got)
		}
	})
	t.Run("nothing to restore", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		out, _, code := r.run("keysets.sh", nil, "restore")
		if code != 1 || !strings.Contains(out, "nothing can be restored") {
			t.Fatalf("restore: exit %d, %s", code, out)
		}
	})
}

// TestKeysetsRestoreFromCell: with no cache, restore takes the envelope of keyset-state from the live cell with the highest version.
func TestKeysetsRestoreFromCell(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	gen := r.holdGenesis(ksRoot(t))
	h1 := r.heldClass(keyset.ClassMgmtKeys)
	v2 := r.ksLink(h1)
	h2, _, _ := keyset.Parse(v2)
	v3 := r.ksLink(h2)
	_ = h2
	state := func(mk []byte) []byte {
		b, _ := json.Marshal(map[string]json.RawMessage{keyset.ClassRecovery: gen[keyset.ClassRecovery], keyset.ClassMgmtKeys: mk, keyset.ClassEnvRoots: gen[keyset.ClassEnvRoots]})
		return b
	}
	// mgmtd holds version 2 already, so the version 3 of the second cell chains to it.
	r.putMgmt("held-mgmt-keys.env", v2)
	for cell, mk := range map[string][]byte{"dev-cell-1": v2, "dev-cell-2": v3} {
		if err := os.WriteFile(filepath.Join(r.stub, "cells", cell+".json"), state(mk), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, errOut, code := r.run("keysets.sh", nil, "restore")
	if code != 0 {
		t.Fatalf("restore: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if got := r.heldClass(keyset.ClassMgmtKeys).Set.Version.Counter; got != 3 {
		t.Fatalf("mgmtd holds mgmt-keys version %d, want 3 from dev-cell-2", got)
	}
	if got := callsWith(r.calls(), "restore "); !slices.Equal(got, []string{"restore mgmt-keys 1.3"}) {
		t.Fatalf("links posted: %v, want only version 1.3", got)
	}
	if res := oneJSON(t, out); !strings.Contains(fmt.Sprint(res["from"]), "keyset-state of dev-cell-2") {
		t.Errorf("restore printed %v", res)
	}
	if got := mustRead(t, filepath.Join(r.build, "keysets", "mgmt-keys.json")); compact(t, got) != compact(t, v3) {
		t.Error("the cache does not hold the restored envelope")
	}
}

// TestKeysetsServePostsForced: serve sends the envelope to mgmt keysets serve --force for the class, and refuses a bad class or file.
func TestKeysetsServePostsForced(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	file := filepath.Join(r.root, "env.json")
	if err := os.WriteFile(file, []byte(`{"payloadType":"application/vnd.poc.keyset+json","payload":"e30=","signatures":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	r.holdGenesis(ksRoot(t))
	out, _, code := r.run("keysets.sh", nil, "serve", "--class", "mgmt-keys", "--envelope", file)
	if code != 0 || len(callsWith(r.calls(), "mgmt keysets serve --class mgmt-keys --force")) != 1 {
		t.Fatalf("serve: exit %d, %s\n%s", code, out, strings.Join(r.calls(), "\n"))
	}
	if !bytes.Equal(mustRead(t, r.mgmtPath("forced-mgmt-keys.env")), mustRead(t, file)) {
		t.Error("mgmtd got another envelope than the file")
	}
	for _, args := range [][]string{{"serve", "--class", "other", "--envelope", file}, {"serve", "--class", "recovery"}, {"serve", "--class", "recovery", "--envelope", filepath.Join(r.root, "none")}} {
		if o, _, code := r.run("keysets.sh", nil, args...); code != 1 {
			t.Errorf("%v: exit %d, %s", args, code, o)
		}
	}
}

// TestScriptsKeepSeedsInPipes: no line of the key set, epoch, resume, approvers and approve scripts reads or writes the secret manager
// outside a pipe with the pinned form, no line holds a seed in a variable, a here-string, a heredoc or a temporary file, no script makes a
// key, and every signature of a key set comes from a pinned call with --expect or from genesis. Runs under xtrace leave no seed.
func TestScriptsKeepSeedsInPipes(t *testing.T) {
	t.Parallel()
	readLine := regexp.MustCompile(`^\s*bash -c "\$POC_SECRET_READ_CMD" _ "\$name" \| mise run keysetctl -- (pub|sign "\$@"|genesis "\$@")$`)
	rootLine := regexp.MustCompile(`^\s*bash -c "\$POC_SECRET_READ_CMD" _ "\$root_name" \| pem_to_b64 >"\$WORK/roots.b64" \|\| fail "the read of the remote key \$root_name failed"$`)
	settingsLine := regexp.MustCompile(`^\s*(load_local_settings|need_settings) |^\s*for name in`)
	seedVerb := regexp.MustCompile(`keysetctl\s+--\s+(sign|pop|genesis|pub|keygen)\b`)
	for _, f := range []string{"keysets.sh", "epoch.sh", "mgmt-resume.sh", "keysets-lib.sh", "recovery-seed.sh", "approvers.sh", "approve.sh", "script-lib.sh", "approver-lib.sh", "rotation-lib.sh"} {
		b, err := os.ReadFile(filepath.Join("../../scripts", f))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, bad := range []*regexp.Regexp{regexp.MustCompile(`<<<`), regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]`), regexp.MustCompile(`\bmktemp\b`),
				regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`xtrace`), regexp.MustCompile(`\bBASH_XTRACEFD\b`),
				regexp.MustCompile(`bash\s+-c\s+["']?\$\{!`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_(READ|WRITE)_CMD`),
				regexp.MustCompile(`(?i)\b[a-z_]*seed[a-z_]*=`), regexp.MustCompile(`\bread\s+(-[a-z]+\s+)*[a-z_]*seed`), regexp.MustCompile(`\bPOC_SECRET_WRITE_CMD\b`)} {
				if bad.MatchString(line) {
					t.Errorf("%s line %d has %q: %s", f, i+1, bad, line)
				}
			}
			if f != "approvers.sh" && f != "approve.sh" && strings.Contains(line, "POC_SECRET_READ_CMD") && !settingsLine.MatchString(line) && !readLine.MatchString(line) && !rootLine.MatchString(line) {
				t.Errorf("%s line %d uses the read command outside a pinned pipe: %s", f, i+1, line)
			}
			if f != "recovery-seed.sh" && seedVerb.MatchString(line) {
				t.Errorf("%s line %d runs a keysetctl verb that takes a seed outside scripts/recovery-seed.sh: %s", f, i+1, line)
			}
			if f != "recovery-seed.sh" && strings.Contains(line, "recovery_seed_sign ") && !strings.HasPrefix(strings.TrimSpace(line), "recovery_seed_sign()") && !strings.Contains(line, "--expect ") {
				t.Errorf("%s line %d signs with no --expect of the built payload: %s", f, i+1, line)
			}
			if strings.Contains(line, "recovery_seed_genesis ") && !strings.HasPrefix(strings.TrimSpace(line), "recovery_seed_genesis()") && f != "keysets.sh" {
				t.Errorf("%s line %d signs a genesis outside keysets.sh: %s", f, i+1, line)
			}
			if f != "recovery-seed.sh" && regexp.MustCompile(`\bkeygen\b`).MatchString(line) {
				t.Errorf("%s line %d makes a key: %s", f, i+1, line)
			}
		}
	}

	trace := "SHELLOPTS=xtrace"
	r := newKsRig(t)
	r.putRootCert(ksRoot(t))
	if out, errOut, code := r.run("keysets.sh", []string{trace}, "init"); code != 0 || !strings.Contains(errOut, "+ ") {
		t.Fatalf("init under xtrace: exit %d, traced %v\nstdout %s\nstderr %s", code, strings.Contains(errOut, "+ "), out, errOut)
	}
	if out, errOut, code := r.run("epoch.sh", []string{trace}, "bump"); code != 0 || !strings.Contains(errOut, "+ ") {
		t.Fatalf("bump under xtrace: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	r2 := newKsRig(t)
	gen := r2.holdGenesis(ksRoot(t))
	for class, env := range gen {
		r2.writeCache(class, env)
	}
	if out, errOut, code := r2.run("mgmt-resume.sh", []string{trace}); code != 0 || !strings.Contains(errOut, "+ ") {
		t.Fatalf("resume under xtrace: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
}

// installApprovers makes two platform approvers: the seeds in the secret manager, build/approvers/keys.env, and the directory that the
// fake mgmtd holds.
func (r *ksRig) installApprovers() []apKey {
	r.t.Helper()
	var d approve.Directory
	d.Env, d.Version = recoveryEnv, approve.Version{Epoch: 1, Counter: 1}
	var keys []apKey
	var b strings.Builder
	for _, id := range []string{"approver-a", "approver-b"} {
		_, k := apGen(r.t)
		ak := apKey{id: id, roles: []string{"platform"}, key: k, name: "poc/approver/" + id + "/20260101T000000Z"}
		keys = append(keys, ak)
		d.Approvers = append(d.Approvers, approve.Approver{ID: id, Roles: ak.roles, PublicKey: k.Public().(ed25519.PublicKey)})
		if err := os.WriteFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(ak.name, "/", "_")), []byte(apSeedLine(k)), 0o600); err != nil {
			r.t.Fatal(err)
		}
		v := strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
		fmt.Fprintf(&b, "APPROVER_%s_NAME=%s\nAPPROVER_%s_SHA256=%s\nAPPROVER_%s_PUB=%s\nAPPROVER_%s_ROLES=platform\n", v, ak.name, v, ak.sha(), v, ak.pub(), v)
	}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, r.mgmt)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, ak := range keys {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, ak.id, ak.key); err != nil {
			r.t.Fatal(err)
		}
	}
	r.putMgmt("held-directory.env", env)
	if err := os.MkdirAll(filepath.Join(r.build, "approvers"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.build, "approvers", "keys.env"), []byte(b.String()), 0o644); err != nil {
		r.t.Fatal(err)
	}
	return keys
}

// pendingMgmtKeys writes a pending mgmt-keys set that adds a second key to the held one, signed by mgmtd, in the given mode.
func (r *ksRig) pendingMgmtKeys(mode string) []byte {
	r.t.Helper()
	held := r.heldClass(keyset.ClassMgmtKeys)
	next := held.Set
	next.Version.Counter++
	next.PreviousSHA256 = held.PayloadSHA256
	pub, _ := apGen(r.t)
	next.Keys = append(slices.Clone(held.Set.Keys), keyset.Key{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)})
	slices.SortFunc(next.Keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
	env, err := keyset.Sign(next, "mgmtd", r.mgmt)
	if err != nil {
		r.t.Fatal(err)
	}
	r.putMgmt("pending-mgmt-keys.env", env)
	r.putMgmt("mode-mgmt-keys", []byte(mode))
	return env
}

// TestKeysetsApproveRefusesWithoutPending: approve fails before any seed read when mgmtd holds no pending mgmt-keys set, and when the
// pending set is an emergency change that only the recovery quorum adopts.
func TestKeysetsApproveRefusesWithoutPending(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, mode, want string
	}{
		{"no pending set", "", "no pending mgmt-keys set"},
		{"an emergency set", "quorum", "emergency change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newKsRig(t)
			r.holdGenesis(ksRoot(t))
			r.installApprovers()
			if tc.mode != "" {
				r.pendingMgmtKeys(tc.mode)
			}
			out, errOut, code := r.run("keysets.sh", nil, "approve", "--as", "approver-a", "--yes")
			if code != 1 || len(r.seedReads()) != 0 {
				t.Fatalf("approve: exit %d, %s, %s, reads %v", code, out, errOut, r.seedReads())
			}
			if res := oneJSON(t, out); !strings.Contains(res["error"].(string), tc.want) {
				t.Errorf("approve printed %v, want %q", res, tc.want)
			}
		})
	}
}

// TestKeysetsApproveRefusesSwappedSet: a pending set that changes between the show and the second fetch is refused before any seed read.
func TestKeysetsApproveRefusesSwappedSet(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	r.installApprovers()
	swap := r.pendingMgmtKeys("planned")
	r.pendingMgmtKeys("planned")
	r.putMgmt("swap-pending.env", swap)
	out, errOut, code := r.run("keysets.sh", nil, "approve", "--as", "approver-a", "--yes")
	if code != 1 || len(r.seedReads()) != 0 {
		t.Fatalf("approve: exit %d, %s, %s, reads %v", code, out, errOut, r.seedReads())
	}
	if res := oneJSON(t, out); !strings.Contains(res["error"].(string), "changed after it was shown") {
		t.Errorf("approve printed %v", res)
	}
	if got := callsWith(r.calls(), "mgmt keysets sign"); len(got) != 0 {
		t.Errorf("signatures reached mgmtd: %v", got)
	}
}

// TestKeysetsApproveSignsPlannedSet: two platform approvers sign the pending set. The first signature leaves it pending, the second
// makes mgmtd adopt it, and each seed is read once through approverctl keyset sign with --expect.
func TestKeysetsApproveSignsPlannedSet(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	keys := r.installApprovers()
	r.pendingMgmtKeys("planned")
	for i, ak := range keys {
		out, errOut, code := r.run("keysets.sh", nil, "approve", "--as", ak.id, "--yes")
		if code != 0 {
			t.Fatalf("approve as %s: exit %d\nstdout %s\nstderr %s", ak.id, code, out, errOut)
		}
		if i == 0 {
			if _, err := os.Stat(r.mgmtPath("pending-mgmt-keys.env")); err != nil || r.heldClass(keyset.ClassMgmtKeys).Set.Version.Counter != 1 {
				t.Fatal("the first signature adopted the set")
			}
		}
	}
	if got := r.heldClass(keyset.ClassMgmtKeys); got.Set.Version.Counter != 2 {
		t.Fatalf("mgmtd holds mgmt-keys version %d, want 2", got.Set.Version.Counter)
	}
	if _, err := os.Stat(r.mgmtPath("pending-mgmt-keys.env")); err == nil {
		t.Error("the pending set stays after the adoption")
	}
	want := []string{keys[0].name, keys[1].name}
	if got := r.seedReads(); !slices.Equal(got, want) {
		t.Errorf("seed reads %v, want %v", got, want)
	}
	if got := callsWith(r.calls(), "mise run approverctl -- keyset sign "); len(got) != 2 || !strings.Contains(got[0], "--expect") {
		t.Errorf("approverctl calls %v, want two with --expect", got)
	}
}
