//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/ocistore"
)

const (
	// m10RootRestoreWait is the time that the guard has to put the tag back and that Argo CD has to follow it.
	m10RootRestoreWait = 60 * time.Second
	// m10RootRepo is the repository of the root in the loopback registry of the store, and m10RootTag the tag that the Application root reads.
	m10RootRepo = "bundles/root"
	m10RootTag  = "current"
	// m10LogWindow is the longest time between an event and the read of its log line, because the kubelet rotates the log of a container.
	m10LogWindow = 10 * time.Minute
)

// m10Signed is the signed root of a target as the bundle state holds it, with the artifact from the mirror.
type m10Signed struct {
	digest string
	art    bundle.Artifact
}

// m10SignedRoot reads the root digest of the bundle state of the target and the root artifact from the mirror, where every signed root is kept.
func m10SignedRoot(t *testing.T, target string) m10Signed {
	t.Helper()
	st := m8State(t, target)
	if st.Source != "signed" {
		t.Fatalf("%s runs the %q source, and the root guard acts only for a signed root. Run: mise run bundle -- publish --target %s --wait", target, st.Source, target)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	art, err := ocistore.Fetch(ctx, m8Mirror(t), "bundles/"+target+"/root", st.Root.Digest)
	if err != nil {
		t.Fatalf("read the signed root %s of %s from the mirror: %v", st.Root.Digest, target, err)
	}
	return m10Signed{digest: st.Root.Digest, art: art}
}

// m10ForeignRoot returns a root that differs from the signed root by one annotation on the first Application of its layer.
func m10ForeignRoot(t *testing.T, signed m10Signed) bundle.Artifact {
	t.Helper()
	files, err := bundle.Unpack(signed.art.Layer, bundle.MaxUnpackedBytes)
	if err != nil {
		t.Fatalf("unpack the signed root: %v", err)
	}
	var names []string
	for n := range files {
		if strings.HasSuffix(n, ".yaml") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		t.Fatal("the signed root holds no Application")
	}
	slices.Sort(names)
	var obj map[string]any
	if err := yaml.Unmarshal(files[names[0]], &obj); err != nil {
		t.Fatalf("decode %s of the signed root: %v", names[0], err)
	}
	m8Annotate(obj, "cell.poc.internal/e2e-run", "m10-"+randomHex(t, 6))
	if files[names[0]], err = yaml.Marshal(obj); err != nil {
		t.Fatal(err)
	}
	art, err := bundle.Pack(files)
	if err != nil {
		t.Fatalf("pack the foreign root: %v", err)
	}
	if art.Digest == signed.digest {
		t.Fatal("the foreign root has the digest of the signed root")
	}
	return art
}

// m10MoveTag pushes the artifact to the loopback registry of the store, under the tag that the Application root reads, as bundle -- repair does.
func m10MoveTag(t *testing.T, store *ocistore.Store, art bundle.Artifact) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := store.PushBlob(ctx, m10RootRepo, art.ConfigDigest, art.Config); err != nil {
		t.Fatalf("push the config of the root: %v", err)
	}
	if err := store.PushBlob(ctx, m10RootRepo, art.LayerDigest, art.Layer); err != nil {
		t.Fatalf("push the layer of the root: %v", err)
	}
	if _, err := store.PushManifest(ctx, m10RootRepo, m10RootTag, bundle.MediaTypeManifest, art.Manifest); err != nil {
		t.Fatalf("move the tag %s: %v", m10RootTag, err)
	}
}

// m10TagAt returns the digest that the tag of the root resolves to.
func m10TagAt(t *testing.T, store *ocistore.Store) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, err := store.Resolve(ctx, m10RootRepo, m10RootTag)
	if err != nil {
		t.Fatalf("resolve the tag %s: %v", m10RootTag, err)
	}
	return d
}

// m10Refresh asks Argo CD for a hard refresh of the Application root.
func m10Refresh(t *testing.T, target string) {
	t.Helper()
	if _, err := kubectl(t, target, "", "-n", "argocd", "annotate", "application", "root", "argocd.argoproj.io/refresh=hard", "--overwrite"); err != nil {
		t.Fatalf("ask for a hard refresh of root in %s: %v", target, err)
	}
}

// m10RootState returns the sync status, the health and the sync revision of the Application root.
func m10RootState(t *testing.T, target string) (sync, health, revision string) {
	t.Helper()
	app := m8Application(t, target, "root")
	return m8Field(app, "status", "sync", "status"), m8Field(app, "status", "health", "status"), m8Field(app, "status", "sync", "revision")
}

// m10GuardLog returns the log of the engine of the target since the time: celld in a cell, envd in dev-cp.
func m10GuardLog(t *testing.T, target string, since time.Time) string {
	t.Helper()
	if target == cpClusterName {
		out, err := kubectl(t, target, "", "-n", envdNamespace, "logs", "deploy/"+envdDeployment, "-c", envdDeployment, "--since-time="+since.UTC().Format(time.RFC3339))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out, err := m9ptCelldLog(t, target, since)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// m10Restored returns the lines of the log that report the restore of the tag from the foreign root to the signed root.
func m10Restored(logs, foreign, want string) []logLine {
	return matching(logs, func(l logLine) bool {
		return l.str("msg") == "root_tag_restored" && strings.Contains(l.str("seen"), strings.TrimPrefix(foreign, "sha256:")) && strings.Contains(l.str("want"), strings.TrimPrefix(want, "sha256:"))
	})
}

// m10RestoreCount returns the restores of the cluster that the last 5 minutes hold, with the first event of a series counted, as the rule does.
func m10RestoreCount(t *testing.T, cluster string) float64 {
	t.Helper()
	sel := fmt.Sprintf(`bundle_root_restores_total{outcome="restored",k8s_cluster_name=%q}`, cluster)
	sum := 0.0
	for _, s := range promSamples(t, fmt.Sprintf(`sum((%[1]s unless %[1]s offset 5m) or increase(%[1]s[5m]))`, sel)) {
		sum += s.last
	}
	return sum
}

// TestM10RootTagMoved moves the tag of the root to a root that differs by one annotation, on dev-cell-1 and then on dev-cp, and asks Argo CD for
// a hard refresh. The root guard must put the signed root back. Verify rows 3 and 6, gate check 5.
func TestM10RootTagMoved(t *testing.T) {
	m10Need(t)
	m15RequireGrafana(t)
	for _, target := range []string{"dev-cell-1", cpClusterName} {
		t.Run(target, func(t *testing.T) { m10RootMoved(t, target) })
	}
}

func m10RootMoved(t *testing.T, target string) {
	signed := m10SignedRoot(t, target)
	addr, store := m8ForwardStore(t, target)
	_ = addr
	// A failed run leaves a breadcrumb, and gate:m10:repair publishes the hydrated set of the target again.
	added := m10Mark(t, "m10-targets", target)
	t.Cleanup(func() {
		if t.Failed() || !added {
			return
		}
		m10Unmark(t, "m10-targets", target)
	})
	// The last cleanup puts the signed root back by hand when the guard did not.
	t.Cleanup(func() {
		if m10TagAt(t, store) != signed.digest {
			m10MoveTag(t, store, signed.art)
			m10Refresh(t, target)
		}
	})
	ns := m8StateNamespace(target)

	foreign := m10ForeignRoot(t, signed)
	m10MoveTag(t, store, foreign)
	if got := m10TagAt(t, store); got != foreign.Digest {
		t.Fatalf("the tag resolves to %s after the move, want %s", got, foreign.Digest)
	}
	began := time.Now()
	m10Refresh(t, target)

	t.Run("restored", func(t *testing.T) {
		m15Within(t, "ROOT_RESTORE_SECONDS", "root in "+target+" Synced and Healthy at the signed root", began, m10RootRestoreWait, func() (bool, string) {
			sync, health, rev := m10RootState(t, target)
			tag := m10TagAt(t, store)
			return tag == signed.digest && sync == "Synced" && health == "Healthy" && strings.Contains(rev, strings.TrimPrefix(signed.digest, "sha256:")),
				fmt.Sprintf("tag %s, root %s/%s at %s", tag, sync, health, rev)
		})
	})

	t.Run("logged", func(t *testing.T) {
		if time.Since(began) > m10LogWindow {
			t.Fatalf("the restore was %s ago, over the %s in which the log of %s still holds it", time.Since(began).Round(time.Second), m10LogWindow, target)
		}
		logs := m10GuardLog(t, target, began.Add(-logMargin))
		lines := m10Restored(logs, foreign.Digest, signed.digest)
		if len(lines) != 1 {
			t.Errorf("the log of %s holds %d root_tag_restored lines with seen %s and want %s, want 1:\n%s", target, len(lines), foreign.Digest, signed.digest, lastLines(logs, 5))
		}
		waitFor(t, "bundle.root.restores of "+target+" to rise", 5*time.Minute, func() (bool, string) {
			n := m10RestoreCount(t, target)
			return n > 0, fmt.Sprintf("restores %v", n)
		})
	})

	// With the pause of the break glass set, the guard leaves a moved tag. The cleanup removes the pause and the guard puts the tag back.
	t.Run("paused", func(t *testing.T) {
		unpause := func() {
			if _, err := kubectl(t, target, "", "-n", ns, "annotate", "configmap", "bundle-state", "cell.poc.internal/root-guard-"); err != nil {
				t.Errorf("remove the guard pause of %s: %v", target, err)
			}
		}
		if _, err := kubectl(t, target, "", "-n", ns, "annotate", "configmap", "bundle-state", "cell.poc.internal/root-guard=paused", "--overwrite"); err != nil {
			t.Fatalf("pause the guard of %s: %v", target, err)
		}
		t.Cleanup(unpause)
		other := m10ForeignRoot(t, signed)
		start := time.Now()
		m10MoveTag(t, store, other)
		m10Refresh(t, target)
		time.Sleep(m10RootRestoreWait)
		if got := m10TagAt(t, store); got != other.Digest {
			t.Errorf("the tag of %s resolves to %s after %s of pause, want the moved tag %s", target, got, m10RootRestoreWait, other.Digest)
		}
		logs := m10GuardLog(t, target, start.Add(-logMargin))
		if lines := m10Restored(logs, other.Digest, signed.digest); len(lines) != 0 {
			t.Errorf("the guard of %s restored the tag while it was paused:\n%s", target, lastLines(logs, 5))
		}
	})

	// The pause ended with the subtest above, so the guard puts the signed root back.
	t.Run("unpaused", func(t *testing.T) {
		m15Within(t, "UNPAUSED_SECONDS", "the guard of "+target+" to put the signed root back after the pause", time.Now(), 5*time.Minute, func() (bool, string) {
			got := m10TagAt(t, store)
			return got == signed.digest, "tag " + got
		})
	})
}

// TestM10RootTagRestoredAlert proves that the rule "Root tag restored" fires on a restore counter with outcome restored and clears when its window
// has passed.
func TestM10RootTagRestoredAlert(t *testing.T) {
	creds := m15RequireGrafana(t)
	const slack = 3 * time.Minute
	counter := func(v string) []m15Synth {
		return []m15Synth{{Instrument: "bundle.root.restores", Value: 1,
			Resource: map[string]string{"k8s.cluster.name": v}, Attrs: map[string]string{"outcome": "restored"}}}
	}
	m10AlertProof(t, creds, "Root tag restored", "k8s_cluster_name", counter, counter, slack, 5*time.Minute+slack)
}
