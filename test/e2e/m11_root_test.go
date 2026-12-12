//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	// m11RootStepWait bounds one run of pki:rotate-root. The script waits for the SVID lifetime and for acknowledgements itself.
	m11RootStepWait = 45 * time.Minute
	// m11RootMaxTTL is the longest live SVID lifetime that the test accepts. The queued operation lives one hour and waits through the retire.
	m11RootMaxTTL = 20 * time.Minute
	// m11RootHold is the time, beyond the SVID lifetime, that the cut of the island holds. The test heals it earlier.
	m11RootHold = 75 * time.Minute
	// m11RootBundleWait is the time that a cell has to write its trust bundles after it adopts a set.
	m11RootBundleWait = 5 * time.Minute
	m11RetireWaits    = 4 // the exit status of pki:rotate-root --step retire while a cell has not acknowledged
	// m11RootAckWait is PKI_ROTATE_ACK_WAIT of the retire step during the island, in seconds. The island cannot acknowledge, and the
	// connected cell restarts celld on its new bundle and then reports every 30 s.
	m11RootAckWait = "120"
)

// m11HasField reports whether the env text has a line NAME=value with a non-empty value.
func m11HasField(text, name string) bool {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, name+"="); ok && v != "" {
			return true
		}
	}
	return false
}

// m11BundleTarget is one trust bundle ConfigMap of a cell and the Deployment that reads it.
type m11BundleTarget struct{ Namespace, ConfigMap, Deployment string }

// m11BundleTargets are the --trust-bundle-targets of celld (components/cell-identity/manifests.yaml).
var m11BundleTargets = []m11BundleTarget{
	{"cell-identity-system", "spire-trust-bundle", "celld"},
	{"argocd", "spire-trust-bundle-argocd-agent", "argocd-agent"},
	{"mesh-view-system", "spire-trust-bundle-mesh-view", "mesh-view"},
	{"observability-system", "spire-trust-bundle-otel-uplink", "otel-uplink"},
}

// m11PEMSums returns the SHA-256 in hex of the DER of each certificate in the PEM, sorted.
func m11PEMSums(data string) []string {
	var sums []string
	rest := []byte(data)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			s := sha256.Sum256(b.Bytes)
			sums = append(sums, hex.EncodeToString(s[:]))
		}
	}
	slices.Sort(sums)
	return sums
}

// m11EnvField returns the value of KEY in a file of KEY=value lines, or "" when it is absent.
func m11EnvField(t *testing.T, rel, key string) string {
	t.Helper()
	raw, err := os.ReadFile(m10BuildFile(rel))
	if err != nil {
		t.Fatalf("read build/%s: %v", rel, err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	return ""
}

// m11Rotate runs one step of pki:rotate-root and returns its combined output.
func m11Rotate(t *testing.T, step string, env []string) (string, error) {
	t.Helper()
	start := time.Now()
	out, err := miseRun(t, m11RootStepWait, env, "pki:rotate-root", "--", "--step", step)
	t.Logf("pki:rotate-root --step %s took %s (error: %v)", step, time.Since(start).Round(time.Second), err)
	return out, err
}

// m11BundleData returns the PEM in the trust bundle ConfigMap of a target.
func m11BundleData(t *testing.T, cell string, tg m11BundleTarget) (string, error) {
	t.Helper()
	return kubectl(t, cell, "", "-n", tg.Namespace, "get", "configmap", tg.ConfigMap, "-o", `jsonpath={.data.bundle\.crt}`)
}

// m11BundleProblems lists the targets of the cell whose bundle does not hold exactly the roots (digests in hex).
func m11BundleProblems(t *testing.T, cell string, want []string) []string {
	t.Helper()
	slices.Sort(want)
	var bad []string
	for _, tg := range m11BundleTargets {
		data, err := m11BundleData(t, cell, tg)
		if err != nil {
			bad = append(bad, err.Error())
			continue
		}
		if got := m11PEMSums(data); !slices.Equal(got, want) {
			bad = append(bad, fmt.Sprintf("%s/%s holds %d roots %v", tg.Namespace, tg.ConfigMap, len(got), got))
		}
	}
	return bad
}

// m11WaitBundles waits until each trust bundle of the cell holds exactly the roots.
func m11WaitBundles(t *testing.T, cell string, within time.Duration, want ...string) {
	t.Helper()
	waitFor(t, "the four trust bundles of "+cell+" to hold exactly "+fmt.Sprint(len(want))+" roots", within, func() (bool, string) {
		bad := m11BundleProblems(t, cell, want)
		return len(bad) == 0, strings.Join(bad, "; ")
	})
}

// m11OwnerProblems lists the owner Deployments of the cell that do not carry the digest of their current bundle, or have a pod that is not ready.
func m11OwnerProblems(t *testing.T, cell string) []string {
	t.Helper()
	var bad []string
	for _, tg := range m11BundleTargets {
		data, err := m11BundleData(t, cell, tg)
		if err != nil {
			bad = append(bad, err.Error())
			continue
		}
		sum := sha256.Sum256([]byte(data))
		out, err := kubectl(t, cell, "", "-n", tg.Namespace, "get", "deployment", tg.Deployment, "-o", "json")
		if err != nil {
			bad = append(bad, err.Error())
			continue
		}
		var d struct {
			Metadata struct {
				Generation int64 `json:"generation"`
			} `json:"metadata"`
			Spec struct {
				Replicas *int32 `json:"replicas"`
				Template struct {
					Metadata struct {
						Annotations map[string]string `json:"annotations"`
					} `json:"metadata"`
				} `json:"template"`
			} `json:"spec"`
			Status struct {
				ObservedGeneration int64 `json:"observedGeneration"`
				Replicas           int32 `json:"replicas"`
				UpdatedReplicas    int32 `json:"updatedReplicas"`
				ReadyReplicas      int32 `json:"readyReplicas"`
			} `json:"status"`
		}
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			bad = append(bad, tg.Deployment+": "+err.Error())
			continue
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		if got := d.Spec.Template.Metadata.Annotations["cell.poc.internal/trust-bundle-sha256"]; got != hex.EncodeToString(sum[:]) {
			bad = append(bad, fmt.Sprintf("%s/%s carries the digest %q, want %s", tg.Namespace, tg.Deployment, got, hex.EncodeToString(sum[:])))
		}
		if d.Status.ObservedGeneration < d.Metadata.Generation || d.Status.Replicas != want || d.Status.UpdatedReplicas != want || d.Status.ReadyReplicas != want {
			bad = append(bad, fmt.Sprintf("%s/%s has %d updated and %d ready of %d replicas", tg.Namespace, tg.Deployment, d.Status.UpdatedReplicas, d.Status.ReadyReplicas, want))
		}
	}
	return bad
}

// m11WaitOwners waits until the owner Deployments of the cell are current and ready.
func m11WaitOwners(t *testing.T, cell string, within time.Duration) {
	t.Helper()
	waitFor(t, "the owner Deployments of "+cell+" to carry the digest of their bundle and be ready", within, func() (bool, string) {
		bad := m11OwnerProblems(t, cell)
		return len(bad) == 0, strings.Join(bad, "; ")
	})
}

// m11ServerBundles returns, for each SPIRE server pod of dev-cp, the digests of the roots in the bundle that it serves, sorted. The bundle
// lives in the shared datastore, and verify row 12 asks that each server serves the expected roots.
func m11ServerBundles(t *testing.T) map[string][]string {
	t.Helper()
	bundles := map[string][]string{}
	for _, pod := range mustSpireServerPods(t) {
		out, err := spireServerAt(t, spireCluster, pod, "bundle", "show", "-format", "pem", "-socketPath", spireSocket)
		if err != nil {
			t.Fatal(err)
		}
		bundles[pod] = m11PEMSums(out)
	}
	return bundles
}

// m11RetiredRoots returns the digests that build/pki/retired-roots.env lists, one root per line.
func m11RetiredRoots(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(m10BuildFile("pki/retired-roots.env"))
	if err != nil {
		t.Fatal(err)
	}
	var sums []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		for f := range strings.FieldsSeq(line) {
			if v, ok := strings.CutPrefix(f, "ROOT_SHA256="); ok {
				sums = append(sums, v)
			}
		}
	}
	return sums
}

// m11CheckServerBundle fails unless the bundle of each SPIRE server holds every root of want and no other root except a listed retired one.
func m11CheckServerBundle(t *testing.T, when string, want []string) {
	t.Helper()
	retired := m11RetiredRoots(t)
	bundles := m11ServerBundles(t)
	for _, pod := range slices.Sorted(maps.Keys(bundles)) {
		got := bundles[pod]
		if missing := slices.DeleteFunc(slices.Clone(want), func(r string) bool { return slices.Contains(got, r) }); len(missing) > 0 {
			t.Errorf("the bundle of the SPIRE server %s holds %v after the %s, want the roots %v", pod, got, when, sortedCopy(want))
			continue
		}
		for _, r := range got {
			if !slices.Contains(want, r) && !slices.Contains(retired, r) {
				t.Errorf("the bundle of the SPIRE server %s holds the root %s after the %s, which is neither of %v nor listed in build/pki/retired-roots.env", pod, r, when, sortedCopy(want))
			}
		}
	}
}

// m11ActiveSKIs returns, for each SPIRE server pod of dev-cp, the subject key ID of the upstream authority of its active X.509 authority, in
// the form of m13NormSKI. Each server signs through an intermediate of its own.
func m11ActiveSKIs(t *testing.T) map[string]string {
	t.Helper()
	skis := map[string]string{}
	for _, pod := range mustSpireServerPods(t) {
		out, err := spireServerAt(t, spireCluster, pod, "localauthority", "x509", "show", "-output", "json", "-socketPath", spireSocket)
		if err != nil {
			t.Fatal(err)
		}
		ski, err := m13AuthoritySKI(out)
		if err != nil {
			t.Fatalf("localauthority x509 show in %s: %v", pod, err)
		}
		skis[pod] = ski
	}
	return skis
}

// m11CelldEvent is one line of the celld log of a cell, with the pod that logged it.
type m11CelldEvent struct {
	Pod  string
	Line logLine
	At   time.Time
}

// m11CelldEvents adds the lines of every celld pod of the cell since the time to seen, including a pod that is ending.
// A rollout of celld replaces the pod, so the reads repeat until the wait is over.
func m11CelldEvents(t *testing.T, cell string, since time.Time, seen map[string]m11CelldEvent) {
	t.Helper()
	names, err := kubectl(t, cell, "", "-n", celldNamespace, "get", "pods", "-l", "app.kubernetes.io/name="+celldDeployment, "-o", "jsonpath={.items[*].metadata.name}")
	if err != nil {
		t.Logf("list the celld pods of %s: %v", cell, err)
		return
	}
	for _, pod := range strings.Fields(names) {
		logs, err := podLog(t, cell, pod, celldContainer, since)
		if err != nil {
			continue
		}
		for _, l := range matching(logs, func(l logLine) bool { return !lineTime(l).Before(since) }) {
			key := fmt.Sprint(pod, l.str("time"), l.str("msg"), l.str("op_id"), l.str("class"), l["counter"])
			seen[key] = m11CelldEvent{Pod: pod, Line: l, At: lineTime(l)}
		}
	}
}

// TestM11RootRotationIsland rotates the root CA of dev-cp (pki:rotate-root, steps add, switch and retire) while dev-cell-2 is an island, cut from
// dev-cp after the add step. The old root leaves the connected cell and stays in the island until it heals. After the heal, celld must adopt the
// key sets before it claims the operation that waited in the queue. It runs only with GATE_M11_ROOT=1 (the gate skips it otherwise).
func TestM11RootRotationIsland(t *testing.T) {
	if os.Getenv("GATE_M11_ROOT") != "1" {
		t.Skip("GATE_M11_ROOT is not 1")
	}
	m11Need(t)
	connected := m11Cells[0]
	if connected == islandCell {
		t.Fatal("the connected cell is the island cell")
	}
	if _, err := os.Stat(m10BuildFile("pki/root-next.env")); err == nil {
		t.Fatal("build/pki/root-next.env exists, so a rotation of the root is under way. Run: mise run gate:m11:repair")
	}
	if rootEnv, err := os.ReadFile(m10BuildFile("pki/root.env")); err == nil {
		text := string(rootEnv)
		if m11HasField(text, "SWITCHED_AT") && !m11HasField(text, "RETIRE_ACKED") {
			t.Fatal("build/pki/root.env shows a switched root that is not retired, so a rotation of the root is under way. Run: mise run gate:m11:repair")
		}
	}
	if _, err := os.Stat(m10GateFile("m11-root")); err == nil {
		t.Fatal("build/gate/m11-root exists. Run: mise run gate:m11:repair")
	}
	ttl := m9ptLiveTTL(t)
	if ttl > m11RootMaxTTL {
		t.Fatalf("the live SVID lifetime is %s, above %s, and the retire step waits that long while the queued operation ages", ttl, m11RootMaxTTL)
	}
	started := time.Now()

	rootAdded := m10Mark(t, "m11-root", "mode=planned")
	if out, err := m11Rotate(t, "add", nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	oldSHA := m11EnvField(t, "pki/root-next.env", "OLD_ROOT_SHA256")
	newSHA := m11EnvField(t, "pki/root-next.env", "ROOT_SHA256")
	if oldSHA == "" || newSHA == "" || oldSHA == newSHA {
		t.Fatalf("build/pki/root-next.env names the old root %q and the new root %q", oldSHA, newSHA)
	}
	both := []string{oldSHA, newSHA}

	t.Run("added", func(t *testing.T) {
		kv := m11View(t).Classes["env-roots"]
		if len(kv.Unacked) != 0 {
			t.Errorf("mgmtd lists %v as not acknowledged for env-roots %s", kv.Unacked, m10Version(kv.Version))
		}
		for _, cell := range m11Cells {
			if got := m11CellSets(t, cell)["env-roots"]; got != kv.Version {
				t.Errorf("%s holds env-roots %s, want %s", cell, m10Version(got), m10Version(kv.Version))
			}
			m11WaitBundles(t, cell, m11RootBundleWait, both...)
		}
	})

	cut := cutLink(t, islandCell, spireCluster, "both", ttl+m11RootHold)
	cutAt := time.Now()
	t.Logf("%s is cut from %s after %s", islandCell, spireCluster, cutAt.Sub(started).Round(time.Second))
	waitFor(t, "the gateway to hold no stream of "+islandCell, 3*time.Minute, func() (bool, string) {
		s := gwStatus(t)
		return s.Streams[islandCell] == 0, fmt.Sprintf("streams %v", s.Streams)
	})

	if out, err := m11Rotate(t, "switch", nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Run("switched", func(t *testing.T) {
		// pki:rotate-root stages one intermediate for each server pod spire-server-<n>, as NEXT_INTERMEDIATE_SKI_<n>.
		skis := m11ActiveSKIs(t)
		for _, pod := range slices.Sorted(maps.Keys(skis)) {
			key := "NEXT_INTERMEDIATE_SKI_" + strings.TrimPrefix(pod, "spire-server-")
			want := m13NormSKI(m11EnvField(t, "pki/root.env", key))
			if want == "" {
				t.Errorf("build/pki/root.env names no %s for %s", key, pod)
				continue
			}
			if skis[pod] != want {
				t.Errorf("the active authority of %s has the upstream subject key ID %q, want %q of its staged intermediate that the new root signed", pod, skis[pod], want)
			}
		}
		if got := m11EnvField(t, "pki/root.env", "ROOT_SHA256"); got != newSHA {
			t.Errorf("build/pki/root.env names the root %q, want the new root %s", got, newSHA)
		}
		m11CheckServerBundle(t, "switch", both)
	})

	id, envelope, err := m9SignOp(islandCell, "m11 root island "+randomHex(t, 3), m9OpTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := m9Enqueue(islandCell, envelope); err != nil {
		t.Fatal(err)
	}
	if n := demoLogCount(t, islandCell, id); n != 0 {
		t.Fatalf("the demo log of %s holds the queued operation %s %d times before the heal", islandCell, id, n)
	}
	t.Logf("queued the operation %s for %s", id, islandCell)

	out, retireErr := m11Rotate(t, "retire", []string{"PKI_ROTATE_ACK_WAIT=" + m11RootAckWait})
	var ee *exec.ExitError
	if !errors.As(retireErr, &ee) || ee.ExitCode() != m11RetireWaits {
		t.Fatalf("the retire step ended with %v, want exit status %d (a cell in an island has not acknowledged)\n%s", retireErr, m11RetireWaits, out)
	}
	var wait struct {
		Step    string   `json:"step"`
		Version string   `json:"version"`
		Unacked []string `json:"unacked"`
	}
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &wait); err != nil || wait.Step != "retire" || !slices.Equal(wait.Unacked, []string{islandCell}) {
		t.Fatalf("the retire step printed %+v (%v), want the cell %s alone as not acknowledged\n%s", wait, err, islandCell, out)
	}
	t.Logf("retire waits for %v at the env-roots set %s", wait.Unacked, wait.Version)

	t.Run("server_keeps_old_root", func(t *testing.T) {
		m11CheckServerBundle(t, "retire", both)
		raw, err := os.ReadFile(m10BuildFile("pki/retired-roots.env"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "ROOT_SHA256="+oldSHA+" ") {
			t.Errorf("build/pki/retired-roots.env does not name the old root %s", oldSHA)
		}
		if _, set := m11Held(t, "env-roots"); len(set.Keys) != 1 {
			t.Errorf("mgmtd holds %d env-roots keys after the retire, want 1", len(set.Keys))
		}
	})
	t.Run("connected_cell_new_only", func(t *testing.T) {
		m11WaitBundles(t, connected, m11RootBundleWait, newSHA)
	})
	t.Run("owners_restarted", func(t *testing.T) {
		m11WaitOwners(t, connected, 10*time.Minute)
	})
	t.Run("island_keeps_old_root", func(t *testing.T) {
		if bad := m11BundleProblems(t, islandCell, both); len(bad) > 0 {
			t.Errorf("during the cut, %s lost a root: %v", islandCell, bad)
		}
		want := m11View(t).Classes["env-roots"].Version
		if got := m11CellSets(t, islandCell)["env-roots"]; got.Compare(want) >= 0 {
			t.Errorf("%s holds env-roots %s during the cut, at or above the %s of mgmtd, so it is not behind", islandCell, m10Version(got), m10Version(want))
		}
		if n := demoLogCount(t, islandCell, id); n != 0 {
			t.Errorf("%s applied the queued operation %s during the cut", islandCell, id)
		}
	})

	since := m9Now(t)
	cut.Heal(t)
	t.Logf("healed the cut after %s", time.Since(cutAt).Round(time.Second))
	want := m11View(t).Classes["env-roots"].Version

	t.Run("heal_sets_first", func(t *testing.T) {
		seen := map[string]m11CelldEvent{}
		var adopted, result *m11CelldEvent
		waitFor(t, "celld of "+islandCell+" to log keyset_adopted for env-roots "+m10Version(want)+" and the result of "+id+" (the adopting celld pod may have been replaced before its log was read)", 15*time.Minute, func() (bool, string) {
			m11CelldEvents(t, islandCell, since, seen)
			adopted, result = nil, nil
			for _, e := range seen {
				switch {
				case e.Line.str("msg") == "keyset_adopted" && e.Line.str("class") == "env-roots" && e.Line["counter"] == float64(want.Counter) && e.Line["epoch"] == float64(want.Epoch):
					if adopted == nil || e.At.Before(adopted.At) {
						adopted = &e
					}
				case e.Line.str("msg") == "operation result" && e.Line.str("op_id") == id && e.Line.str("outcome") == "applied":
					if result == nil || e.At.Before(result.At) {
						result = &e
					}
				}
			}
			return adopted != nil && result != nil, fmt.Sprintf("%d celld lines, adopted %v, result %v", len(seen), adopted != nil, result != nil)
		})
		if !adopted.At.Before(result.At) {
			t.Errorf("celld logged keyset_adopted at %s (pod %s) and the result of %s at %s (pod %s), want the sets first",
				adopted.At.Format(time.RFC3339Nano), adopted.Pod, id, result.At.Format(time.RFC3339Nano), result.Pod)
		}
		waitFor(t, "the operation "+id+" to be applied in "+islandCell, 5*time.Minute, func() (bool, string) {
			n := demoLogCount(t, islandCell, id)
			return n == 1, fmt.Sprintf("demo-log holds %d lines of it", n)
		})
		if st := opRecordState(t, islandCell, id); st != "applied" && st != "reported" {
			t.Errorf("the record op-%s in %s is in the state %q", id, islandCell, st)
		}
	})
	t.Run("island_cell_new_only", func(t *testing.T) {
		m11WaitBundles(t, islandCell, m11RootBundleWait*2, newSHA)
		m11WaitOwners(t, islandCell, 10*time.Minute)
		waitFor(t, "the agents of "+islandCell+" to attest", m9ptSlowRecover, func() (bool, string) {
			w := m9Whoami(t, islandCell)
			return w.Err == "", w.Err
		})
	})

	m9ptSettled(t, islandCell)
	if out, err := m11Rotate(t, "retire", nil); err != nil {
		t.Fatalf("the retire step did not end after the heal: %v\n%s", err, out)
	}
	if got := m11EnvField(t, "pki/root.env", "RETIRE_ACKED"); got == "" {
		t.Fatal("build/pki/root.env holds no RETIRE_ACKED after the retire")
	}
	m11CheckServerBundle(t, "acknowledged retire", []string{newSHA})
	if rootAdded {
		m10Unmark(t, "m11-root", "mode=planned")
	}
	t.Logf("verify rows 2, 3, 9 and 13, gate check 1: the root rotation with an island took %s", time.Since(started).Round(time.Second))
}

// sortedCopy returns a sorted copy of the list.
func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}
