//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// m10Author is the author that the M10 tests put on the sets that they sign. It is no approver.
	m10Author = "gate-m10"
	// m10Bound bounds one call of mise run that reads or writes mgmtd.
	m10Bound = 3 * time.Minute
	// m10DirectoryWait is the time that each connected cell has to hold a new approver directory.
	m10DirectoryWait = 3 * time.Minute
)

// m10GateFile returns the path of a breadcrumb under build/gate. POC_BUILD_ROOT names another build directory, as for the scripts.
func m10GateFile(name string) string {
	if root := os.Getenv("POC_BUILD_ROOT"); root != "" {
		return filepath.Join(root, "gate", name)
	}
	return filepath.FromSlash("../../build/gate/" + name)
}

// m10BuildFile returns the path of a file under build/, with the same rule.
func m10BuildFile(rel string) string {
	if root := os.Getenv("POC_BUILD_ROOT"); root != "" {
		return filepath.Join(root, filepath.FromSlash(rel))
	}
	return filepath.FromSlash("../../build/" + rel)
}

// m10Mark appends a line to a breadcrumb of gate:m10:repair. The test writes it before the change that the repair has to undo.
func m10Mark(t *testing.T, name, line string) {
	t.Helper()
	path := m10GateFile(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	known, _ := os.ReadFile(path)
	if slices.Contains(strings.Split(string(known), "\n"), line) {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, werr := fmt.Fprintln(f, line)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		t.Fatalf("write the breadcrumb %s: %v", name, werr)
	}
}

// m10Unmark removes one line from a breadcrumb, and the file when no line is left. It reports an error and keeps the file when it fails.
func m10Unmark(t *testing.T, name, line string) {
	t.Helper()
	path := m10GateFile(name)
	known, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Errorf("read the breadcrumb %s: %v", name, err)
		return
	}
	var keep []string
	for _, l := range strings.Split(string(known), "\n") {
		if l != "" && l != line {
			keep = append(keep, l)
		}
	}
	if len(keep) == 0 {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove the breadcrumb %s: %v", name, err)
		}
		return
	}
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
		t.Errorf("write the breadcrumb %s: %v", name, err)
	}
}

// m10Need skips the test when no harness answers, or when the settings of an approver are missing. It returns the approver ID.
func m10Need(t *testing.T) string {
	t.Helper()
	if _, err := kubectl(t, mgmtCluster, "", "-n", mgmtNamespace, "get", "pod", "mgmtd-0", "-o", "name"); err != nil {
		t.Skipf("no harness answers (pod mgmtd-0 in %s): %v", mgmtNamespace, err)
	}
	id := os.Getenv("POC_APPROVER")
	if id == "" {
		t.Skip("POC_APPROVER is empty, so the test cannot publish the set that restores a target. Run it through: mise run gate:m10")
	}
	if _, err := os.Stat(m10BuildFile("approvers/keys.env")); err != nil {
		t.Skipf("no approver keys: %v", err)
	}
	if out, err := mgmtCtlErr("approvers", "get"); err != nil {
		if strings.Contains(out, "no_directory") {
			t.Skip("mgmtd holds no approver directory yet. Run: mise run approvers -- init")
		}
		t.Fatalf("mise run mgmt -- approvers get: %v\n%s", err, out)
	}
	return id
}

// m10KeyEntry returns the roles and the standard base64 public key of an approver from build/approvers/keys.env, which holds public data only.
func m10KeyEntry(t *testing.T, id string) (roles, pub string) {
	t.Helper()
	raw, err := os.ReadFile(m10BuildFile("approvers/keys.env"))
	if err != nil {
		t.Fatalf("read keys.env: %v", err)
	}
	name := strings.NewReplacer("-", "_").Replace(strings.ToUpper(id))
	for _, l := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(l, "APPROVER_"+name+"_ROLES="):
			roles = strings.TrimPrefix(l, "APPROVER_"+name+"_ROLES=")
		case strings.HasPrefix(l, "APPROVER_"+name+"_PUB="):
			pub = strings.TrimPrefix(l, "APPROVER_"+name+"_PUB=")
		}
	}
	if roles == "" || pub == "" {
		t.Fatalf("keys.env holds no roles or public key of %s. Run: mise run approver:create-key -- --id %s --role <role>", id, id)
	}
	return roles, pub
}

// m10Version formats a version as <epoch>.<counter>, the form of the flags of approve.sh and of build/gate/m10-floors.
func m10Version(v bundle.Version) string { return fmt.Sprintf("%d.%d", v.Epoch, v.Counter) }

// m10LastJSON returns the last line of out that is a JSON object.
func m10LastJSON(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "{") {
			return strings.TrimSpace(lines[i])
		}
	}
	return ""
}

// m10Sign asks mgmtd to sign the components as the next set of the target with the author. With a directory held, the set waits for approvals
// and the result has Pending true and no operation ID.
func m10Sign(t *testing.T, target string, comps []bundle.Component, author string, raiseFloor bool) mgmtapi.BundleSignResult {
	t.Helper()
	comps = slices.Clone(comps)
	slices.SortFunc(comps, func(a, b bundle.Component) int { return strings.Compare(a.Name, b.Name) })
	body, err := json.Marshal(comps)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"run", "mgmt", "--", "bundle", "sign", "--target", target, "--author", author}
	if raiseFloor {
		args = append(args, "--raise-floor")
	}
	out, err := m8Command(t, m10Bound, string(body), args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var res mgmtapi.BundleSignResult
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &res); err != nil || !res.Pending || res.OpID != "" {
		t.Fatalf("mgmt -- bundle sign printed %q, want a pending set with no operation: %v", out, err)
	}
	return res
}

// m10Pending returns the pending set of the target.
func m10Pending(t *testing.T, target string) mgmtapi.PendingBundle {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "bundle", "pending", "--target", target)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var p mgmtapi.PendingBundle
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &p); err != nil {
		t.Fatalf("mgmt -- bundle pending printed %q: %v", out, err)
	}
	return p
}

// m10Signature returns the standard base64 signature of an approver over the pending set, through approve -- sign --print-only. The script
// posts nothing, and the approval binds to the root and the version of the set.
func m10Signature(t *testing.T, target, id string, res mgmtapi.BundleSignResult) string {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "approve", "--", "sign", "--target", target, "--as", id, "--yes", "--print-only",
		"--expect-root", res.RootDigest, "--expect-version", m10Version(res.Version))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var sig struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &sig); err != nil || sig.Sig == "" || sig.KeyID != id {
		t.Fatalf("approve -- sign --print-only printed %q, want the signature of %s: %v", out, id, err)
	}
	return sig.Sig
}

// m10Approve posts the signature of the approver to mgmtd. With noCheck, mgmtd attaches it as it is and never serves the set.
func m10Approve(t *testing.T, target, id, sig string, noCheck bool) mgmtapi.PendingBundle {
	t.Helper()
	args := []string{"run", "mgmt", "--", "bundle", "approve", "--target", target, "--id", id}
	if noCheck {
		args = append(args, "--no-check")
	}
	out, err := m8Command(t, m10Bound, sig, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var p mgmtapi.PendingBundle
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &p); err != nil {
		t.Fatalf("mgmt -- bundle approve printed %q: %v", out, err)
	}
	return p
}

// m10ApproveAs approves the pending set as the approver through approve -- sign, which posts the signature with the check of mgmtd. A set
// that passes the policy is served, and the result carries the operation ID.
func m10ApproveAs(t *testing.T, target, id string, res mgmtapi.BundleSignResult) mgmtapi.PendingBundle {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "approve", "--", "sign", "--target", target, "--as", id, "--yes",
		"--expect-root", res.RootDigest, "--expect-version", m10Version(res.Version))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var p mgmtapi.PendingBundle
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &p); err != nil {
		t.Fatalf("approve -- sign printed %q: %v", out, err)
	}
	return p
}

// m10Serve serves the pending set of the target. With force it serves the set as it is, and with an envelope it wraps that attestation in a
// new operation, as a replay does.
func m10Serve(t *testing.T, target string, force bool, envelope []byte) mgmtapi.BundleSignResult {
	t.Helper()
	args := []string{"run", "mgmt", "--", "bundle", "serve", "--target", target}
	stdin := ""
	if force {
		args = append(args, "--force")
	}
	if len(envelope) > 0 {
		args = append(args, "--envelope", "-")
		stdin = string(envelope)
	}
	out, err := m8Command(t, m10Bound, stdin, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var res mgmtapi.BundleSignResult
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &res); err != nil || res.OpID == "" {
		t.Fatalf("mgmt -- bundle serve printed %q: %v", out, err)
	}
	return res
}

// m10Result waits for the final result of the operation of the target.
func m10Result(t *testing.T, target, opID string) *op.Result {
	t.Helper()
	return m8Wait(t, target, opID, m8SetWait).Result
}

// m10PushRoot pushes the root of the set to the mirror, and fails the test when it differs from the root that mgmtd signed.
func m10PushRoot(t *testing.T, target string, comps []bundle.Component, res mgmtapi.BundleSignResult) {
	t.Helper()
	if pushed := m8PushRoot(t, target, comps); pushed != res.RootDigest {
		t.Fatalf("the root that bundlectl pushed for %s (%s) differs from the root that mgmtd signed (%s)", target, pushed, res.RootDigest)
	}
}

// m10Cosign attaches the Sigstore bundle of the last served set of the target. mgmtd answers for the last served set, and a pending set has no
// operation, so the call goes after the approval that served the set. The bundle holds the signature of mgmtd only.
func m10Cosign(t *testing.T, target string) {
	t.Helper()
	if err := m8AttachCosign(t, target); err != nil {
		t.Fatal(err)
	}
}

// m10Change returns the live set of the target with one component changed by one object. kind is "app" for the marker in apps-sample, and
// "platform" for an annotation on an object of the bundle cell-system. Each call makes a bundle that no earlier run pushed.
func m10Change(t *testing.T, target, kind string) []bundle.Component {
	t.Helper()
	live := m8LiveSet(t, target)
	run := randomHex(t, 6)
	component, wave, namespace := "apps-sample", 0, m8AppNS
	if kind == "platform" {
		component, wave, namespace = "cell-system", 0, ""
	}
	for _, c := range live {
		if c.Name == component {
			wave, namespace = c.Wave, c.Namespace
		}
	}
	var objs []map[string]any
	if d := m8LiveDigest(live, component); d != "" {
		objs = m8Objects(t, m8LiveManifests(t, target, component, d))
	}
	switch kind {
	case "app":
		// A marker of an earlier applied set is replaced, so that the bundle holds one object of that name.
		objs = slices.DeleteFunc(objs, func(o map[string]any) bool {
			meta, _ := o["metadata"].(map[string]any)
			return o["kind"] == "ConfigMap" && meta["name"] == "m10-marker"
		})
		objs = append(objs, m8Objects(t, []byte(m8Marker("m10-marker", "m10-"+run)))...)
	case "platform":
		if len(objs) == 0 {
			t.Fatalf("%s runs no bundle cell-system", target)
		}
		pick := 0
		for i, o := range objs {
			if o["kind"] == "ConfigMap" {
				pick = i
				break
			}
		}
		m8Annotate(objs[pick], "cell.poc.internal/e2e-run", "m10-"+run)
	default:
		t.Fatalf("unknown change kind %q", kind)
	}
	digest := m8PushBundle(t, target, component, m8Render(t, objs))
	return m8WithDigest(live, component, wave, namespace, digest)
}

// m10RestoreTarget records the target in build/gate/m10-targets, and registers the restore in t.Cleanup: a signed publish of the hydrated set of
// the target, as POC_APPROVER, which takes a version above every probe set and above a mark that a test lowered. The marker goes first, so a
// test that stops early leaves a breadcrumb for gate:m10:repair.
func m10RestoreTarget(t *testing.T, target string) {
	t.Helper()
	m10Mark(t, "m10-targets", target)
	t.Cleanup(func() {
		m8WaitNoOpen(t, target)
		res, err := m8PublishHydrated(t, target)
		if err != nil {
			t.Errorf("restore the hydrated set of %s: %v", target, err)
			return
		}
		if res["outcome"] != op.OutcomeApplied && res["outcome"] != op.OutcomeAlreadyApplied {
			t.Errorf("restore of %s ended %v", target, res)
			return
		}
		m8DeleteProbeObjects(t, target)
		m10Unmark(t, "m10-targets", target)
	})
}

// m10UnknownSignature returns the signature of a key that only this test holds, over the payload of the pending set, and the ID that it
// signs as. No directory holds the key.
func m10UnknownSignature(t *testing.T, target string) (id, sig string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id = "m10-" + randomHex(t, 3)
	pending := m10Pending(t, target)
	body, _, err := record.Signatures(pending.Envelope, bundle.PayloadType)
	if err != nil {
		t.Fatalf("decode the pending set of %s: %v", target, err)
	}
	signed, err := record.SignEnvelopeAs(bundle.PayloadType, id, body, priv)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := record.Signatures(signed, bundle.PayloadType)
	if err != nil || len(sigs) != 1 {
		t.Fatalf("the test signature does not decode: %v", err)
	}
	return id, base64.StdEncoding.EncodeToString(sigs[0].Sig)
}

// m10WantRefusal reports an error unless the result is a refusal of the reason and the detail.
func m10WantRefusal(t *testing.T, res *op.Result, reason, detail string) {
	t.Helper()
	m8WantResult(t, res, op.OutcomeRefused, reason, detail)
}

// m10AlertProof pushes the fire series of an alert rule every 15 seconds under its own m15-<hex> value, waits until Grafana lists an alert of the
// rule for that value with the marker synthetic=true, then pushes the clear series and waits until the alert is gone. The series carry the
// resource attribute service.name=m15-synthetic, which the panels and the variables leave out. A counter series starts at its fire value, so
// the first-event path of the rule is tested, and its clear series keeps the value until the window of the rule passes.
func m10AlertProof(t *testing.T, creds, title, label string, fire, clear func(v string) []m15Synth, fireWait, clearWait time.Duration) {
	t.Helper()
	v := "m15-" + randomHex(t, 4)
	start := time.Now().Add(-time.Minute)
	t.Cleanup(func() { _ = m15PushErr(clear(v), start) })
	phase := func(what string, series func(string) []m15Synth, bound time.Duration, done func([]m15Alert) bool) time.Duration {
		began := time.Now()
		for {
			m15Push(t, series(v), start)
			if done(m15Alerts(t, creds)) {
				d := time.Since(began)
				if m15Late(d, bound) {
					t.Fatalf("the rule %q showed its %s for %s after %s, over the limit of %s", title, what, v, d.Round(time.Second), bound)
				}
				return d
			}
			if time.Since(began) > bound {
				t.Fatalf("the rule %q did not %s for %s within %s", title, what, v, bound)
			}
			time.Sleep(m15PushEvery)
		}
	}
	took := phase("fire", fire, fireWait, func(a []m15Alert) bool { return m15Firing(a, title, label, v, true) })
	t.Logf("%s FIRE_SECONDS=%.0f", title, took.Seconds())
	took = phase("clear", clear, clearWait, func(a []m15Alert) bool { return !m15Firing(a, title, label, v, true) })
	t.Logf("%s CLEAR_SECONDS=%.0f", title, took.Seconds())
}

// m10JSONBody returns the compact JSON of a value, for a kubectl patch.
func m10JSONBody(t *testing.T, v any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}
