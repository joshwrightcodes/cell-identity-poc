package keyset

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
)

const (
	testNS   = "cell-ops-system"
	testName = "keyset-state"
)

type dirStub struct{ h *approve.Held }

func (d dirStub) Held(context.Context) (*approve.Held, error) { return d.h, nil }

func newStore(objs ...runtime.Object) (*Store, *fake.Clientset) {
	c := fake.NewClientset(objs...)
	return &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv, Directory: dirStub{approverDir()}}, c
}

// seeded returns a store that holds the recovery set and the one-key mgmt-keys set, from the pins.
func seeded(t *testing.T, objs ...runtime.Object) (*Store, *fake.Clientset, chainFixture) {
	t.Helper()
	s, c := newStore(objs...)
	f := newFixture(t)
	for _, h := range []*Held{f.recovery, f.mgmt} {
		if ok, err := s.Pin(t.Context(), h.Envelope, testEnv, nil); !ok || err != nil {
			t.Fatalf("pin %s: %v, %v", h.Set.Class, ok, err)
		}
	}
	return s, c, f
}

func storedData(t *testing.T, c *fake.Clientset) map[string]string {
	t.Helper()
	obj, err := c.Tracker().Get(corev1.SchemeGroupVersion.WithResource("configmaps"), testNS, testName)
	if err != nil {
		t.Fatal(err)
	}
	return obj.(*corev1.ConfigMap).Data
}

func TestStoreRoundTrip(t *testing.T) {
	s, c, f := seeded(t)
	if ok, err := s.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv); !ok || err != nil {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	again := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv}
	h, err := again.Set(t.Context(), ClassMgmtKeys)
	if err != nil || h == nil || h.Set.Version != ver(1, 2) {
		t.Fatalf("reload: %+v, %v", h, err)
	}
	tr, err := again.Held(t.Context())
	if err != nil || tr.Recovery == nil {
		t.Fatalf("recovery after reload: %+v, %v", tr, err)
	}
}

func TestStoreAdoptModes(t *testing.T) {
	f := newFixture(t)
	planned := envelope(t, f.nextMgmt(2), signer{approve.KeyIDMgmt, mgmtA}, signer{"approver-a", keyA}, signer{"approver-b", keyB})
	quorum := envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2))
	mgmtOnly := envelope(t, f.nextMgmt(2), signer{approve.KeyIDMgmt, mgmtA})
	for name, row := range map[string]struct {
		env    []byte
		detail string
	}{
		"planned": {planned, ""}, "quorum": {quorum, ""}, "mgmtd_alone": {mgmtOnly, DetailSigners},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := seeded(t)
			ok, err := s.Adopt(t.Context(), row.env, testEnv)
			if row.detail != "" {
				wantDetail(t, err, row.detail)
				return
			}
			if !ok || err != nil {
				t.Fatalf("adopt: %v, %v", ok, err)
			}
		})
	}
	t.Run("no_held_set", func(t *testing.T) {
		s, _ := newStore()
		_, err := s.Adopt(t.Context(), quorum, testEnv)
		wantDetail(t, err, DetailVersion)
	})
}

func TestStoreWritesByResourceVersion(t *testing.T) {
	f := newFixture(t)
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testName, ResourceVersion: "7", Labels: map[string]string{markerLabel: markerValue}},
		Data:       map[string]string{KeysetsKey: `{"mgmt-keys":` + string(f.mgmt.Envelope) + `,"recovery":` + string(f.recovery.Envelope) + `}`},
	}
	s, c := newStore(existing)
	var mu sync.Mutex
	var versions []string
	c.PrependReactor("update", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		cm := a.(clienttesting.UpdateAction).GetObject().(*corev1.ConfigMap)
		mu.Lock()
		defer mu.Unlock()
		versions = append(versions, cm.ResourceVersion)
		if len(versions) == 1 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, testName, errors.New("stale"))
		}
		return false, nil, nil
	})
	c.PrependReactor("get", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		cm := existing.DeepCopy()
		if len(versions) > 0 {
			cm.ResourceVersion = "8"
		}
		return true, cm, nil
	})
	if ok, err := s.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv); !ok || err != nil {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	if len(versions) != 2 || versions[0] != "7" || versions[1] != "8" {
		t.Fatalf("update resource versions %v, want [7 8]", versions)
	}
	if got := storedData(t, c)[KeysetsKey]; got == "" {
		t.Fatal("nothing stored")
	}
}

func TestStoreFailedWriteKeepsSetAndRetries(t *testing.T) {
	s, c, f := seeded(t)
	fail := true
	c.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		if fail {
			return true, nil, errors.New("api down")
		}
		return false, nil, nil
	})
	ok, err := s.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv)
	if !ok || !errors.Is(err, ErrWrite) {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	if v, _ := s.Current(ClassMgmtKeys); v != ver(1, 2) {
		t.Fatalf("held %+v, want 1.2 in memory", v)
	}
	fail = false
	if _, err := s.Held(t.Context()); err != nil {
		t.Fatal(err)
	}
	again := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv}
	if h, _ := again.Set(t.Context(), ClassMgmtKeys); h == nil || h.Set.Version != ver(1, 2) {
		t.Fatalf("the retry did not write: %+v", h)
	}
}

// A rotation of the key that signed the held statement leaves the statement unverifiable. The floor
// stays, the statement goes, and the stored state is the same after a reload.
func TestStoreKeepsEpochFloorOnSignerRotation(t *testing.T) {
	s, c, f := seeded(t)
	proof := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	if ok, err := s.AdoptStatement(t.Context(), proof, testEnv); !ok || err != nil {
		t.Fatalf("statement: %v, %v", ok, err)
	}
	next := f.recovery.Set
	next.Version, next.PreviousSHA256 = ver(2, 1), f.recovery.PayloadSHA256
	next.Keys = append([]Key(nil), next.Keys...)
	next.Keys[0].Data = b64(pub(newRec))
	rot := envelope(t, next, rec(1), rec(2), rec(3), signer{"recovery-1", newRec})
	if ok, err := s.Adopt(t.Context(), rot, testEnv); !ok || err != nil {
		t.Fatalf("rotation: %v, %v", ok, err)
	}
	if got := s.Epoch(); got != 2 {
		t.Fatalf("epoch %d after the rotation, want 2", got)
	}
	tr, _ := s.Held(t.Context())
	if len(tr.Statement) != 0 || tr.Epoch != 0 {
		t.Fatalf("the statement of a retired signer stays held: %+v", tr)
	}
	before := len(c.Actions())
	again := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv}
	if _, err := again.Held(t.Context()); err != nil {
		t.Fatal(err)
	}
	if again.Epoch() != 2 {
		t.Fatalf("reloaded epoch %d, want 2", again.Epoch())
	}
	for _, a := range c.Actions()[before:] {
		if a.GetVerb() != "get" {
			t.Fatalf("the reload wrote: %v", a)
		}
	}
	lower := statementEnv(t, Statement{Env: testEnv, Epoch: 1, IssuedAt: time.Now().UTC()}, rec(1), rec(2), rec(3))
	if _, err := s.AdoptStatement(t.Context(), lower, testEnv); Detail(err) != DetailLower {
		t.Fatalf("a lower statement: %v", err)
	}
}

func TestStatementNeedsHeldRecovery(t *testing.T) {
	s, _ := newStore()
	proof := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	_, err := s.AdoptStatement(t.Context(), proof, testEnv)
	wantDetail(t, err, DetailQuorum)
}

func TestPinRules(t *testing.T) {
	f := newFixture(t)
	other := heldOf(t, envelope(t, mgmtSet(ver(1, 1), "", mgmtB), rec(0)))
	t.Run("held_set_never_replaced", func(t *testing.T) {
		s, _, _ := seeded(t)
		held2 := envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2))
		if _, err := s.Adopt(t.Context(), held2, testEnv); err != nil {
			t.Fatal(err)
		}
		for name, pin := range map[string][]byte{"genesis": f.mgmt.Envelope, "other_payload": other.Envelope} {
			ok, err := s.Pin(t.Context(), pin, testEnv, nil)
			if ok {
				t.Fatalf("%s: the pin took the place of a held set", name)
			}
			_ = err
		}
		if h, _ := s.Set(t.Context(), ClassMgmtKeys); h.Set.Version != ver(1, 2) {
			t.Fatalf("held %+v", h.Set.Version)
		}
	})
	t.Run("held_genesis_must_equal_pin", func(t *testing.T) {
		s, _, _ := seeded(t)
		ok, err := s.Pin(t.Context(), other.Envelope, testEnv, nil)
		if ok {
			t.Fatal("a pin of another payload changed the held genesis")
		}
		wantDetail(t, err, DetailConflict)
	})
	t.Run("other_env", func(t *testing.T) {
		s, _ := newStore()
		_, err := s.Pin(t.Context(), f.mgmt.Envelope, "prod", nil)
		wantDetail(t, err, DetailEnv)
	})
}

func TestPinGenesisWhenNoneHeld(t *testing.T) {
	f := newFixture(t)
	s, c := newStore()
	for _, h := range []*Held{f.recovery, f.mgmt} {
		if ok, err := s.Pin(t.Context(), h.Envelope, testEnv, nil); !ok || err != nil {
			t.Fatalf("%s: %v, %v", h.Set.Class, ok, err)
		}
	}
	// A later set is a first set as well, on trust.
	later := envelope(t, rootsSet(ver(1, 3), strings64(), goodRoot(t)), rec(0))
	if ok, err := s.Pin(t.Context(), later, testEnv, nil); !ok || err != nil {
		t.Fatalf("a pin above 1.1 with no held set: %v, %v", ok, err)
	}
	if got := s.Versions(); len(got) != 3 || got[ClassEnvRoots] != ver(1, 3) {
		t.Fatalf("versions %v", got)
	}
	if storedData(t, c)[KeysetsKey] == "" {
		t.Fatal("the pin was not stored")
	}
}

func TestPinCannotReplaceHeldSet(t *testing.T) {
	s, _, f := seeded(t)
	if _, err := s.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv); err != nil {
		t.Fatal(err)
	}
	held2, _ := s.Set(t.Context(), ClassMgmtKeys)
	above := envelope(t, mgmtSet(ver(1, 3), held2.PayloadSHA256, mgmtA), rec(0), rec(1), rec(2))
	other := envelope(t, mgmtSet(ver(1, 2), f.mgmt.PayloadSHA256, mgmtB), rec(0), rec(1), rec(2))
	for name, pin := range map[string][]byte{"genesis": f.mgmt.Envelope, "same_version_other_payload": other, "above": above} {
		if ok, _ := s.Pin(t.Context(), pin, testEnv, nil); ok {
			t.Fatalf("%s: the pin changed a held set", name)
		}
		if h, _ := s.Set(t.Context(), ClassMgmtKeys); h.PayloadSHA256 != held2.PayloadSHA256 {
			t.Fatalf("%s: the held set changed", name)
		}
	}
}

func TestPinGenesisMustMatchFiles(t *testing.T) {
	root := goodRoot(t)
	rootCert, _ := Roots(*heldOf(t, envelope(t, rootsSet(ver(1, 1), "", root), rec(0))))
	rows := []struct {
		name  string
		env   []byte
		check func(Held) error
		want  string
	}{
		{"mgmt_keys_with_an_op_key", envelope(t, mgmtSet(ver(1, 1), "", mgmtA, mgmtB), rec(0)), MatchOpKeys([]ed25519.PublicKey{pub(mgmtB)}), ""},
		{"mgmt_keys_with_no_op_key", envelope(t, mgmtSet(ver(1, 1), "", mgmtA), rec(0)), MatchOpKeys([]ed25519.PublicKey{pub(mgmtB)}), DetailSigners},
		{"roots_equal_to_the_file", envelope(t, rootsSet(ver(1, 1), "", root), rec(0)), MatchRoots(rootCert), ""},
		{"roots_other_than_the_file", envelope(t, rootsSet(ver(1, 1), "", goodRoot(t)), rec(0)), MatchRoots(rootCert), DetailSigners},
		{"roots_with_an_extra_root", envelope(t, rootsSet(ver(1, 1), "", root, goodRoot(t)), rec(0)), MatchRoots(rootCert), DetailSigners},
		{"wrong_class", envelope(t, recoverySet(ver(1, 1), "", recKeys), rec(0)), MatchClass(ClassMgmtKeys, nil), DetailClass},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			s, _ := newStore()
			ok, err := s.Pin(t.Context(), r.env, testEnv, r.check)
			if r.want != "" {
				wantDetail(t, err, r.want)
				if ok || len(s.Versions()) != 0 {
					t.Fatal("a pin that does not match took a class")
				}
				return
			}
			if !ok || err != nil {
				t.Fatalf("%v, %v", ok, err)
			}
		})
	}
}

// A higher stored set that chains under the held rules is a legitimate newer writer: the store takes it
// and writes nothing. A higher stored set that does not chain is foreign: the held set goes over it.
func TestStoreNeverWritesLowerOverHigher(t *testing.T) {
	t.Run("chained_newer_set_is_adopted", func(t *testing.T) {
		a, c, f := seeded(t)
		b := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv, Directory: dirStub{approverDir()}}
		if _, err := b.Held(t.Context()); err != nil {
			t.Fatal(err)
		}
		if ok, err := a.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv); !ok || err != nil {
			t.Fatalf("adopt: %v %v", ok, err)
		}
		before := len(c.Actions())
		if _, err := b.Held(t.Context()); err != nil {
			t.Fatal(err)
		}
		if v, _ := b.Current(ClassMgmtKeys); v.Counter != 2 {
			t.Fatalf("the second store holds %+v, want 1.2", v)
		}
		for _, act := range c.Actions()[before:] {
			if act.GetVerb() != "get" {
				t.Fatalf("adopting a chained set wrote: %v", act)
			}
		}
	})
	t.Run("foreign_higher_set_is_overwritten", func(t *testing.T) {
		var logs bytes.Buffer
		a, c, f := seeded(t)
		b := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv, Directory: dirStub{approverDir()}, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
		if _, err := b.Held(t.Context()); err != nil {
			t.Fatal(err)
		}
		e2 := envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2))
		e3 := envelope(t, mgmtSet(ver(1, 3), heldOf(t, e2).PayloadSHA256, mgmtA), rec(0), rec(1), rec(2))
		for _, e := range [][]byte{e2, e3} {
			if ok, err := a.Adopt(t.Context(), e, testEnv); !ok || err != nil {
				t.Fatalf("adopt: %v %v", ok, err)
			}
		}
		if _, err := b.Held(t.Context()); err != nil {
			t.Fatal(err)
		}
		fresh := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv}
		_, _ = fresh.Held(t.Context())
		if v := fresh.Versions()[ClassMgmtKeys]; v.Counter != 1 {
			t.Fatalf("stored mgmt-keys %+v, want the held 1.1 over the foreign 1.3", v)
		}
		if !strings.Contains(logs.String(), "keyset_store_foreign") || !strings.Contains(logs.String(), ClassMgmtKeys) {
			t.Fatalf("no keyset_store_foreign line: %s", logs.String())
		}
	})
}

func TestPinConflictAtAnyVersion(t *testing.T) {
	s, _, f := seeded(t)
	if _, err := s.Adopt(t.Context(), envelope(t, f.nextMgmt(2), rec(0), rec(1), rec(2)), testEnv); err != nil {
		t.Fatal(err)
	}
	other := envelope(t, mgmtSet(ver(1, 2), f.mgmt.PayloadSHA256, mgmtB), rec(0), rec(1), rec(2))
	_, err := s.Pin(t.Context(), other, testEnv, nil)
	wantDetail(t, err, DetailConflict)
}

// A statement is bounded by the epoch of the held sets, as in envd, even when the floor is lost.
func TestStatementBelowHeldSetEpochRefused(t *testing.T) {
	s, _, f := seeded(t)
	proof := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	if _, err := s.AdoptStatement(t.Context(), proof, testEnv); err != nil {
		t.Fatal(err)
	}
	up := envelope(t, mgmtSet(ver(2, 1), f.mgmt.PayloadSHA256, mgmtA, mgmtB), rec(0), rec(1), rec(2))
	if _, err := s.Adopt(t.Context(), up, testEnv); err != nil {
		t.Fatal(err)
	}
	// The stored epoch is lost.
	s2, c := newStore()
	_ = c
	for _, h := range []*Held{f.recovery, heldOf(t, up)} {
		if _, err := s2.Pin(t.Context(), h.Envelope, testEnv, nil); err != nil {
			t.Fatal(err)
		}
	}
	old := statementEnv(t, Statement{Env: testEnv, Epoch: 1, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	_, err := s2.AdoptStatement(t.Context(), old, testEnv)
	wantDetail(t, err, DetailLower)
	if s2.StatementMissing() {
		t.Fatal("a cell at epoch 0 holds no statement and misses none")
	}
}

// HeldMgmtKeys follows the held mgmt-keys set with no lock: empty with no set, the new keys after a change, and the keys of a reload.
func TestHeldMgmtKeysFollowsTheHeldSet(t *testing.T) {
	s, c, f := seeded(t)
	if _, err := s.Set(t.Context(), ClassMgmtKeys); err != nil {
		t.Fatal(err)
	}
	before := s.HeldMgmtKeys()
	if len(before) == 0 {
		t.Fatal("no keys after the set was read")
	}
	next := f.nextMgmt(2)
	if ok, err := s.Adopt(t.Context(), envelope(t, next, rec(0), rec(1), rec(2)), testEnv); !ok || err != nil {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	h, err := s.Set(t.Context(), ClassMgmtKeys)
	if err != nil || h == nil {
		t.Fatalf("set: %+v, %v", h, err)
	}
	after := s.HeldMgmtKeys()
	if !slices.EqualFunc(after, MgmtKeys(*h), func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
		t.Errorf("keys %d, want those of the held set %d", len(after), len(MgmtKeys(*h)))
	}
	again := &Store{Client: c, Namespace: testNS, Name: testName, Env: testEnv}
	if got := again.HeldMgmtKeys(); got != nil {
		t.Errorf("a store that read nothing holds keys %v", got)
	}
	if _, err := again.Set(t.Context(), ClassMgmtKeys); err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(again.HeldMgmtKeys(), after, func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
		t.Error("a reload holds other keys")
	}
}
