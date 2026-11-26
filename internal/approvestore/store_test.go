package approvestore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

var (
	keyA, keyB, keyC, keyM = seedKey(1), seedKey(2), seedKey(3), seedKey(9)
	mgmtKeys               = []ed25519.PublicKey{keyM.Public().(ed25519.PublicKey)}
)

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func genesis(t *testing.T) []byte {
	t.Helper()
	d := approve.Directory{Env: "dev", Version: bundle.Version{Epoch: 1, Counter: 1}, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyA)},
		{ID: "approver-b", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyB)},
		{ID: "approver-c", Roles: []string{approve.RoleApp}, PublicKey: pub(keyC)},
	}}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, keyM)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func next(t *testing.T, prev []byte) []byte {
	t.Helper()
	h, _, err := approve.ParseDirectory(prev)
	if err != nil {
		t.Fatal(err)
	}
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, keyM)
	if err != nil {
		t.Fatal(err)
	}
	for id, k := range map[string]ed25519.PrivateKey{"approver-a": keyA, "approver-b": keyB} {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, id, k); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func chain(envs ...[]byte) []byte {
	parts := make([]json.RawMessage, len(envs))
	for i, e := range envs {
		parts[i] = e
	}
	out, _ := json.Marshal(parts)
	return out
}

func newStore(objs ...runtime.Object) (*Store, *fake.Clientset) {
	c := fake.NewClientset(objs...)
	return &Store{Client: c, Namespace: "cell-ops-system", Name: "approval-state"}, c
}

func stored(t *testing.T, c *fake.Clientset) map[string]string {
	t.Helper()
	obj, err := c.Tracker().Get(corev1.SchemeGroupVersion.WithResource("configmaps"), "cell-ops-system", "approval-state")
	if err != nil {
		t.Fatal(err)
	}
	return obj.(*corev1.ConfigMap).Data
}

func TestStoreRoundTrip(t *testing.T) {
	s, c := newStore()
	if h, err := s.Held(t.Context()); err != nil || h != nil {
		t.Fatalf("empty store held %v, %v", h, err)
	}
	g := genesis(t)
	if ok, err := s.Pin(t.Context(), g, "dev", mgmtKeys); !ok || err != nil {
		t.Fatalf("pin %v, %v", ok, err)
	}
	if got := stored(t, c)["directory.json"]; got != string(g) {
		t.Fatalf("stored %q", got)
	}
	d2 := next(t, g)
	if ok, err := s.Adopt(t.Context(), chain(d2), "dev", mgmtKeys); !ok || err != nil {
		t.Fatalf("adopt %v, %v", ok, err)
	}
	if got := stored(t, c)["directory.json"]; got != string(d2) {
		t.Fatalf("stored %q after the change", got)
	}
	// A fresh store reads what the first one wrote.
	s2 := &Store{Client: c, Namespace: "cell-ops-system", Name: "approval-state"}
	h, err := s2.Held(t.Context())
	if err != nil || h == nil || h.Directory.Version != (bundle.Version{Epoch: 1, Counter: 2}) {
		t.Fatalf("fresh store held %+v, %v", h, err)
	}
}

func TestStoreFailsClosedWhenReadFails(t *testing.T) {
	s, c := newStore()
	c.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api down")
	})
	if _, err := s.Held(t.Context()); !errors.Is(err, ErrRead) {
		t.Fatalf("Held error %v, want ErrRead", err)
	}
	if _, err := s.Pin(t.Context(), genesis(t), "dev", mgmtKeys); !errors.Is(err, ErrRead) {
		t.Fatalf("Pin error %v, want ErrRead: a cell that cannot read its state must not take a pin", err)
	}
	if _, ok := s.Current(); ok {
		t.Fatal("a directory in memory")
	}
}

func TestStoreWritesByResourceVersion(t *testing.T) {
	g := genesis(t)
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state", ResourceVersion: "7"},
		Data:       map[string]string{"directory.json": string(g)},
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
			// Another writer got in first: the object now carries version 8.
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "approval-state", errors.New("stale"))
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
	if err := s.RaiseFloor(t.Context(), bundle.Version{Epoch: 1, Counter: 4}); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0] != "7" || versions[1] != "8" {
		t.Fatalf("update resource versions %v, want [7 8]", versions)
	}
	if got := stored(t, c)["floor.json"]; got != `{"floor":{"epoch":1,"counter":4}}` {
		t.Fatalf("floor.json %q", got)
	}
}

func TestStoreFailedWriteKeepsDirectoryAndRetries(t *testing.T) {
	g := genesis(t)
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
		Data:       map[string]string{"directory.json": string(g)},
	}
	s, c := newStore(existing)
	fail := true
	c.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		if fail {
			return true, nil, errors.New("write refused")
		}
		return false, nil, nil
	})
	if _, err := s.Held(t.Context()); err != nil {
		t.Fatal(err)
	}
	d2 := next(t, g)
	rec := chain(d2)
	// Sign d2 so that the approvers of g approve it: next() does that, and mgmtd signs it.
	ok, err := s.Adopt(t.Context(), rec, "dev", mgmtKeys)
	if !ok || !errors.Is(err, ErrWrite) {
		t.Fatalf("adopt %v, %v, want a change and ErrWrite", ok, err)
	}
	if v, held := s.Current(); !held || v.Counter != 2 {
		t.Fatalf("memory holds %v %v, want 1.2", v, held)
	}
	if stored(t, c)["directory.json"] != string(g) {
		t.Fatal("the failed write changed the ConfigMap")
	}
	fail = false
	// The next frame writes the directory that memory holds, with no new change.
	if ok, err := s.Adopt(t.Context(), rec, "dev", mgmtKeys); ok || err != nil {
		t.Fatalf("second adopt %v, %v", ok, err)
	}
	if stored(t, c)["directory.json"] != string(d2) {
		t.Fatal("the retry did not write the directory")
	}
}

func TestStoreFloorNeverFalls(t *testing.T) {
	s, c := newStore()
	hi, lo := bundle.Version{Epoch: 1, Counter: 5}, bundle.Version{Epoch: 1, Counter: 3}
	if err := s.RaiseFloor(t.Context(), hi); err != nil {
		t.Fatal(err)
	}
	if err := s.RaiseFloor(t.Context(), lo); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Floor(t.Context()); err != nil || got != hi {
		t.Fatalf("floor %v, %v, want %v", got, err, hi)
	}
	if stored(t, c)["floor.json"] != `{"floor":{"epoch":1,"counter":5}}` {
		t.Fatalf("stored floor %q", stored(t, c)["floor.json"])
	}
	// A ConfigMap with a lower floor does not lower the floor in memory either.
	c.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state", ResourceVersion: "1"},
			Data:       map[string]string{"floor.json": `{"floor":{"epoch":1,"counter":1}}`},
		}, nil
	})
	if got, _ := s.Floor(t.Context()); got != hi {
		t.Fatalf("floor %v after a lower stored floor, want %v", got, hi)
	}
}

func TestStoreAdoptRefusesWithNoDirectory(t *testing.T) {
	s, _ := newStore()
	g := genesis(t)
	_, err := s.Adopt(t.Context(), chain(next(t, g)), "dev", mgmtKeys)
	if approve.RefusalDetail(err) != approve.DetailUnpinned {
		t.Fatalf("error %v, want detail unpinned", err)
	}
	_, err = s.Adopt(t.Context(), []byte(`{"not":"an array"}`), "dev", mgmtKeys)
	if err == nil {
		t.Fatal("a field that is not an array was accepted")
	}
}

func TestStoreHeldNeverFallsInProcess(t *testing.T) {
	s, c := newStore()
	g := genesis(t)
	d2 := next(t, g)
	if _, err := s.Pin(t.Context(), d2, "dev", mgmtKeys); err != nil {
		t.Fatal(err)
	}
	// Another writer puts the lower directory back into the ConfigMap.
	if err := c.Tracker().Update(corev1.SchemeGroupVersion.WithResource("configmaps"), &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
		Data:       map[string]string{"directory.json": string(g)},
	}, "cell-ops-system"); err != nil {
		t.Fatal(err)
	}
	h, err := s.Held(t.Context())
	if err != nil || h == nil || h.Directory.Version.Counter != 2 {
		t.Fatalf("held %+v, %v, want 1.2", h, err)
	}
	if got := stored(t, c)["directory.json"]; got != string(d2) {
		t.Fatalf("the ConfigMap holds %q, want it written back to 1.2", got)
	}
}

func TestStoreDecodeErrorIsErrState(t *testing.T) {
	s, _ := newStore(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
		Data:       map[string]string{"floor.json": "{bad"},
	})
	if _, err := s.Floor(t.Context()); !errors.Is(err, ErrState) || errors.Is(err, ErrRead) {
		t.Fatalf("Floor error %v, want ErrState only", err)
	}
}
