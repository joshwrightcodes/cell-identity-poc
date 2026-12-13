package approvestore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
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
	if ok, err := s.Pin(t.Context(), g, "dev", approve.Signers{MgmtKeys: mgmtKeys}); !ok || err != nil {
		t.Fatalf("pin %v, %v", ok, err)
	}
	if got := stored(t, c)["directory.json"]; got != string(g) {
		t.Fatalf("stored %q", got)
	}
	d2 := next(t, g)
	if ok, err := s.Adopt(t.Context(), chain(d2), "dev", approve.Signers{MgmtKeys: mgmtKeys}); !ok || err != nil {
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

// The ConfigMap carries the marker label of celld, which cell:verify checks, and a ConfigMap that an
// earlier celld wrote without it gets the label at the next call.
func TestStoreMarksTheConfigMap(t *testing.T) {
	labels := func(c *fake.Clientset) map[string]string {
		obj, err := c.Tracker().Get(corev1.SchemeGroupVersion.WithResource("configmaps"), "cell-ops-system", "approval-state")
		if err != nil {
			t.Fatal(err)
		}
		return obj.(*corev1.ConfigMap).Labels
	}
	t.Run("created", func(t *testing.T) {
		s, c := newStore()
		if _, err := s.Pin(t.Context(), genesis(t), "dev", approve.Signers{MgmtKeys: mgmtKeys}); err != nil {
			t.Fatal(err)
		}
		if got := labels(c)["poc.internal/made-by"]; got != "celld" {
			t.Fatalf("marker %q", got)
		}
	})
	t.Run("an old ConfigMap with no label", func(t *testing.T) {
		s, c := newStore(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
			Data:       map[string]string{"directory.json": string(genesis(t)), "floor.json": `{"floor":{"epoch":0,"counter":0}}`},
		})
		if _, err := s.Floor(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := labels(c)["poc.internal/made-by"]; got != "celld" {
			t.Fatalf("marker %q", got)
		}
	})
}

func TestStoreFailsClosedWhenReadFails(t *testing.T) {
	s, c := newStore()
	c.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api down")
	})
	if _, err := s.Held(t.Context()); !errors.Is(err, ErrRead) {
		t.Fatalf("Held error %v, want ErrRead", err)
	}
	if _, err := s.Pin(t.Context(), genesis(t), "dev", approve.Signers{MgmtKeys: mgmtKeys}); !errors.Is(err, ErrRead) {
		t.Fatalf("Pin error %v, want ErrRead: a cell that cannot read its state must not take a pin", err)
	}
	if _, ok := s.Current(); ok {
		t.Fatal("a directory in memory")
	}
}

func TestStoreWritesByResourceVersion(t *testing.T) {
	g := genesis(t)
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state", ResourceVersion: "7", Labels: map[string]string{markerLabel: markerValue}},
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

// A write that loses a race and then fails to read the ConfigMap again is a failed write, not a
// failed read, because memory holds the new state.
func TestStoreLostRaceThenFailedReadIsAWriteError(t *testing.T) {
	g := genesis(t)
	s, c := newStore(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
		Data:       map[string]string{"directory.json": string(g)},
	})
	gets := 0
	c.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		gets++
		if gets > 1 {
			return true, nil, errors.New("api down")
		}
		return false, nil, nil
	})
	c.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "approval-state", errors.New("stale"))
	})
	err := s.RaiseFloor(t.Context(), bundle.Version{Epoch: 1, Counter: 4})
	if !errors.Is(err, ErrWrite) || errors.Is(err, ErrRead) {
		t.Fatalf("error %v, want ErrWrite and not ErrRead", err)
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
	ok, err := s.Adopt(t.Context(), rec, "dev", approve.Signers{MgmtKeys: mgmtKeys})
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
	if ok, err := s.Adopt(t.Context(), rec, "dev", approve.Signers{MgmtKeys: mgmtKeys}); ok || err != nil {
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
	_, err := s.Adopt(t.Context(), chain(next(t, g)), "dev", approve.Signers{MgmtKeys: mgmtKeys})
	if approve.RefusalDetail(err) != approve.DetailUnpinned {
		t.Fatalf("error %v, want detail unpinned", err)
	}
	_, err = s.Adopt(t.Context(), []byte(`{"not":"an array"}`), "dev", approve.Signers{MgmtKeys: mgmtKeys})
	if err == nil {
		t.Fatal("a field that is not an array was accepted")
	}
}

func TestStoreHeldNeverFallsInProcess(t *testing.T) {
	s, c := newStore()
	g := genesis(t)
	d2 := next(t, g)
	if _, err := s.Pin(t.Context(), d2, "dev", approve.Signers{MgmtKeys: mgmtKeys}); err != nil {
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

// putDirectory replaces the ConfigMap with one that holds env.
func putDirectory(t *testing.T, c *fake.Clientset, env []byte) {
	t.Helper()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
		Data:       map[string]string{"directory.json": string(env)},
	}
	gvr := corev1.SchemeGroupVersion.WithResource("configmaps")
	if err := c.Tracker().Update(gvr, cm, "cell-ops-system"); err != nil {
		if err := c.Tracker().Add(cm); err != nil {
			t.Fatal(err)
		}
	}
}

// signedDirectory returns the directory env at counter, with the given approvers and previous
// digest, signed by mgmtd and by the approvers of signers.
func signedDirectory(t *testing.T, dirEnv string, counter uint64, prev string, signers map[string]ed25519.PrivateKey) []byte {
	t.Helper()
	d := approve.Directory{Env: dirEnv, Version: bundle.Version{Epoch: 1, Counter: counter}, PreviousSHA256: prev, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyA)},
		{ID: "approver-b", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyB)},
		{ID: "approver-c", Roles: []string{approve.RoleApp}, PublicKey: pub(keyC)},
	}}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, keyM)
	if err != nil {
		t.Fatal(err)
	}
	for id, k := range signers {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, id, k); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// A ConfigMap directory above the held one replaces it only when it chains from the held directory
// in the env of the cell, the checks that the record path makes.
func TestStoreReadAdoptsOnlyAChainedDirectory(t *testing.T) {
	both := map[string]ed25519.PrivateKey{"approver-a": keyA, "approver-b": keyB}
	g := genesis(t)
	gh, _, err := approve.ParseDirectory(g)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		cm   []byte
		want uint64
	}{
		"chained":                {next(t, g), 2},
		"two_ahead":              {next(t, next(t, g)), 1},
		"another_previous":       {signedDirectory(t, "dev", 2, strings.Repeat("0", 64), both), 1},
		"without_held_approvers": {signedDirectory(t, "dev", 2, gh.PayloadSHA256, map[string]ed25519.PrivateKey{"approver-a": keyA}), 1},
		"another_env":            {signedDirectory(t, "prod", 2, gh.PayloadSHA256, both), 1},
		"unsigned_by_mgmtd":      {unsignedByMgmt(t, gh.PayloadSHA256, both), 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, c := newStore()
			s.Env, s.Keys = "dev", mgmtKeys
			if _, err := s.Pin(t.Context(), g, "dev", approve.Signers{MgmtKeys: mgmtKeys}); err != nil {
				t.Fatal(err)
			}
			putDirectory(t, c, tc.cm)
			h, err := s.Held(t.Context())
			if err != nil || h == nil || h.Directory.Version.Counter != tc.want {
				t.Fatalf("held %+v, %v, want counter %d", h, err, tc.want)
			}
			if tc.want == 1 && stored(t, c)["directory.json"] != string(g) {
				t.Fatal("the ConfigMap was not written back to the held directory")
			}
		})
	}
	t.Run("foreign_directory_is_logged", func(t *testing.T) {
		var logs bytes.Buffer
		s, c := newStore()
		s.Env, s.Keys, s.Log = "dev", mgmtKeys, slog.New(slog.NewJSONHandler(&logs, nil))
		if _, err := s.Pin(t.Context(), g, "dev", approve.Signers{MgmtKeys: mgmtKeys}); err != nil {
			t.Fatal(err)
		}
		putDirectory(t, c, next(t, next(t, g)))
		if _, err := s.Held(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logs.String(), "approvers_store_foreign") {
			t.Fatalf("log %s", logs.String())
		}
	})
	// After a key rotation with no render, mgmtd signs a directory with the new key, and the pin still holds the old one.
	t.Run("held keys check the stored directory", func(t *testing.T) {
		stale := []ed25519.PublicKey{seedKey(7).Public().(ed25519.PublicKey)}
		for name, tc := range map[string]struct {
			held func() []ed25519.PublicKey
			want uint64
		}{
			"held_keys_sign_it":     {func() []ed25519.PublicKey { return mgmtKeys }, 2},
			"no_held_set":           {func() []ed25519.PublicKey { return nil }, 1},
			"no_source":             {nil, 1},
			"held_keys_do_not_sign": {func() []ed25519.PublicKey { return stale }, 1},
		} {
			t.Run(name, func(t *testing.T) {
				s, c := newStore()
				s.Env, s.Keys, s.HeldKeys = "dev", stale, tc.held
				if _, err := s.Pin(t.Context(), g, "dev", approve.Signers{MgmtKeys: mgmtKeys}); err != nil {
					t.Fatal(err)
				}
				putDirectory(t, c, next(t, g))
				h, err := s.Held(t.Context())
				if err != nil || h == nil || h.Directory.Version.Counter != tc.want {
					t.Fatalf("held %+v, %v, want counter %d", h, err, tc.want)
				}
			})
		}
	})
	t.Run("cold start in another env", func(t *testing.T) {
		s, c := newStore()
		s.Env, s.Keys = "dev", mgmtKeys
		putDirectory(t, c, signedDirectory(t, "prod", 1, "", both))
		if _, err := s.Held(t.Context()); !errors.Is(err, ErrState) {
			t.Fatalf("error %v, want ErrState", err)
		}
		if _, ok := s.Current(); ok {
			t.Fatal("a directory of another env is held")
		}
	})
}

func unsignedByMgmt(t *testing.T, prev string, signers map[string]ed25519.PrivateKey) []byte {
	t.Helper()
	d := approve.Directory{Env: "dev", Version: bundle.Version{Epoch: 1, Counter: 2}, PreviousSHA256: prev, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyA)},
		{ID: "approver-b", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyB)},
		{ID: "approver-c", Roles: []string{approve.RoleApp}, PublicKey: pub(keyC)},
	}}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, seedKey(7))
	if err != nil {
		t.Fatal(err)
	}
	for id, k := range signers {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, id, k); err != nil {
			t.Fatal(err)
		}
	}
	return env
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
