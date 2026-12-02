package executor

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// rotatedRecovery returns the recovery set 1.2 that replaces the key of slot 0 with newKey, signed by
// three other held keys and the new key.
func (f *ksFix) rotatedRecovery(t *testing.T) ([]byte, signer) {
	t.Helper()
	nk := seedKey(90)
	set := recoverySet(keyset.Version{Epoch: 1, Counter: 2}, f.recovery.PayloadSHA256)
	set.Keys[0].Data = pubB64(nk)
	n := signer{"recovery-1", nk}
	return signSet(t, set, recSigner(1), recSigner(2), recSigner(3), n), n
}

// The statement verifies only under a recovery set that the same record carries, and the set of a
// higher epoch needs that statement.
func TestStatementInsideTheAdoptionLoop(t *testing.T) {
	f := newKS(t, ksOpt{})
	recEnv, n1 := f.rotatedRecovery(t)
	proof := statementOf(t, 2, n1, recSigner(1), recSigner(2))
	up := signSet(t, mgmtSet(keyset.Version{Epoch: 2, Counter: 1}, f.mgmt.PayloadSHA256, f.r.priv, seedKey(40)), recSigner(1), recSigner(2), recSigner(3))
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{up, recEnv}, proof, nil))
	if f.version(keyset.ClassRecovery).Counter != 2 || f.ks.Epoch() != 2 {
		t.Fatalf("recovery %+v epoch %d", f.version(keyset.ClassRecovery), f.ks.Epoch())
	}
	if got := f.version(keyset.ClassMgmtKeys); got != (keyset.Version{Epoch: 2, Counter: 1}) {
		t.Fatalf("mgmt-keys %+v, want 2.1 in the same frame", got)
	}
}

func rootsRecord(t *testing.T, f *ksFix, key []byte) (set []byte, root2 *x509.Certificate) {
	t.Helper()
	root2 = newRootCert(t)
	return signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 2}, f.roots.PayloadSHA256, f.root1, root2), quorum()...), root2
}

func (f *ksFix) argocdBundle(t *testing.T) string {
	t.Helper()
	cm, err := f.r.client.CoreV1().ConfigMaps("argocd").Get(context.Background(), "spire-trust-bundle-argocd-agent", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return cm.Data["bundle.crt"]
}

func TestBundleAckFollowsTheWrite(t *testing.T) {
	status := func(f *ksFix) keyset.Version {
		return NewStatus("cell-1", "p", "u", "v", f.r.clock.Now, f.e)().KeySets[keyset.ClassEnvRoots]
	}
	t.Run("failed_write_is_retried_and_acknowledged_after", func(t *testing.T) {
		f := newKS(t, ksOpt{bundles: true})
		set2, _ := rootsRecord(t, f, nil)
		fail := true
		f.r.client.PrependReactor("update", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if cm := a.(clienttesting.UpdateAction).GetObject().(*corev1.ConfigMap); fail && cm.Name == "spire-trust-bundle-argocd-agent" {
				return true, nil, errors.New("boom")
			}
			return false, nil, nil
		})
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
		if got := status(f); got.Counter == 2 {
			t.Fatalf("status acknowledges env-roots %+v while a bundle write failed", got)
		}
		fail = false
		f.e.syncBundles(t.Context())
		if f.argocdBundle(t) == "old" {
			t.Fatal("the retry did not write the bundle")
		}
		if got := status(f); got.Counter != 2 {
			t.Fatalf("status %+v after the write, want 1.2", got)
		}
	})
	t.Run("failed_owner_patch_withholds_the_ack", func(t *testing.T) {
		f := newKS(t, ksOpt{bundles: true})
		set2, _ := rootsRecord(t, f, nil)
		fail := true
		f.r.client.PrependReactor("patch", "deployments", func(clienttesting.Action) (bool, runtime.Object, error) {
			if fail {
				return true, nil, errors.New("boom")
			}
			return false, nil, nil
		})
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
		if got := status(f); got.Counter == 2 {
			t.Fatalf("status acknowledges %+v with an owner not restarted", got)
		}
		fail = false
		f.e.syncBundles(t.Context())
		if got := status(f); got.Counter != 2 {
			t.Fatalf("status %+v, want 1.2", got)
		}
	})
	t.Run("drift_is_corrected", func(t *testing.T) {
		f := newKS(t, ksOpt{bundles: true})
		set2, _ := rootsRecord(t, f, nil)
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
		want := f.argocdBundle(t)
		cm, _ := f.r.client.CoreV1().ConfigMaps("argocd").Get(t.Context(), "spire-trust-bundle-argocd-agent", metav1.GetOptions{})
		cm.Data["bundle.crt"] = "tampered"
		if _, err := f.r.client.CoreV1().ConfigMaps("argocd").Update(t.Context(), cm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		f.e.syncBundles(t.Context())
		if got := f.argocdBundle(t); got != want {
			t.Fatalf("bundle %q after the sync, want the held roots", got)
		}
	})
	t.Run("a_set_of_an_unverified_record_is_not_written_by_the_retry", func(t *testing.T) {
		f := newKS(t, ksOpt{bundles: true})
		set2, _ := rootsRecord(t, f, nil)
		f.e.TakeRecord(t.Context(), ksRecord(t, seedKey(77), "cell-1", ksEnv, [][]byte{set2}, nil, nil))
		f.e.syncBundles(t.Context())
		if f.argocdBundle(t) != "old" {
			t.Fatal("the retry wrote a set that no verified record vouched for")
		}
	})
}

func TestFrameChainOverMaxRefusesTheRecord(t *testing.T) {
	f := newKS(t, ksOpt{bundles: true})
	prev := f.mgmt.PayloadSHA256
	var chain [][]byte
	for c := uint64(2); c <= 2+keyset.MaxChain; c++ {
		env := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: c}, prev, f.r.priv, seedKey(byte(40+c))), quorum()...)
		chain = append(chain, env)
		prev = parsed(t, env).PayloadSHA256
	}
	d2 := nextEnv(t, f.dir, f.r.priv)
	base := len(f.r.client.Actions())
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, chain, nil, chainJSON(d2)))
	if got := heldVersion(t, f.ap); got != v(1) {
		t.Fatalf("directory %+v: a record with a chain over the limit applied its directory", got)
	}
	for _, a := range f.r.client.Actions()[base:] {
		if a.GetResource().Resource == "deployments" || a.GetVerb() == "update" {
			t.Fatalf("the refused record wrote: %v", a)
		}
	}
}

func TestBadRecordWithoutApprovalsIsCounted(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{noApprovals: true, meter: reader})
	f.e.TakeRecord(t.Context(), ksRecord(t, seedKey(77), "cell-1", ksEnv, nil, nil, nil))
	if n := counterBy(t, reader, "celld.keysets.refused"); n["record/record"] != 1 {
		t.Fatalf("refusals %v, want one record/record", n)
	}
}

func TestDroppedStatementIsAStateNotARefusal(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	proof := statementOf(t, 2, quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, proof, nil))
	recEnv, _ := f.rotatedRecovery(t)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{recEnv}, proof, nil))
	if f.ks.Epoch() != 2 || !f.ks.StatementMissing() {
		t.Fatalf("epoch %d missing %v after the rotation", f.ks.Epoch(), f.ks.StatementMissing())
	}
	for range 3 {
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{recEnv}, proof, nil))
	}
	if n := counterBy(t, reader, "celld.keysets.refused"); len(n) != 0 {
		t.Fatalf("refusals %v: a dropped statement is a state", n)
	}
	st := NewStatus("cell-1", "p", "u", "v", f.r.clock.Now, f.e)()
	if !st.StatementMissing || st.Epoch != 2 {
		t.Fatalf("status %+v", st)
	}
}

func TestPlannedSetRetriedAfterTheDirectory(t *testing.T) {
	f := newKS(t, ksOpt{})
	apprD := seedKey(4)
	h, _, _ := approve.ParseDirectory(f.dir)
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	d.Approvers = append(append([]approve.Approver(nil), d.Approvers...), approve.Approver{ID: "approver-d", Roles: []string{approve.RolePlatform}, PublicKey: apprPub(apprD)})
	d2, err := approve.SignDirectory(d, approve.KeyIDMgmt, f.r.priv)
	if err != nil {
		t.Fatal(err)
	}
	d2 = addSig(t, addSig(t, d2, "approver-a", apprA), "approver-b", apprB)
	planned := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 2}, f.mgmt.PayloadSHA256, f.r.priv, seedKey(40)),
		signer{approve.KeyIDMgmt, f.r.priv}, signer{"approver-a", apprA}, signer{"approver-d", apprD})
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{planned}, nil, chainJSON(d2)))
	if got := heldVersion(t, f.ap); got != v(2) {
		t.Fatalf("directory %+v, want 1.2", got)
	}
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 2 {
		t.Fatalf("mgmt-keys %+v, want 1.2: the planned set was not retried after the directory", got)
	}
}
