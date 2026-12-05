package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
)

var undoAt = time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC)

type undoRig struct {
	dir          string
	pub          string
	state, key   []byte
	nextKeyBytes []byte
}

func writeKey(t *testing.T, path string) (pub string, pem []byte) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	must(t, mgmt.WriteKey(path, k))
	b, err := os.ReadFile(path)
	must(t, err)
	return base64.StdEncoding.EncodeToString(p), b
}

// newUndoRig writes a state and a key, a staged key when next is true, and resets them at 1700000000.
func newUndoRig(t *testing.T, next bool) *undoRig {
	t.Helper()
	r := &undoRig{dir: t.TempDir()}
	var fp string
	r.pub, r.key = writeKey(t, filepath.Join(r.dir, "ed25519.key"))
	raw, err := base64.StdEncoding.DecodeString(r.pub)
	must(t, err)
	fp = mgmt.KeyFingerprint(ed25519.PublicKey(raw))
	r.state = validState(t, fp)
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json"), r.state, 0o600))
	if next {
		_, r.nextKeyBytes = writeKey(t, filepath.Join(r.dir, "ed25519.next.key"))
	}
	_, err = resetState(r.dir, time.Unix(1700000000, 0))
	must(t, err)
	return r
}

// freshAfterReset writes the state and key that serve makes after a reset.
func (r *undoRig) freshAfterReset(t *testing.T) (state, key []byte) {
	t.Helper()
	_, key = writeKey(t, filepath.Join(r.dir, "ed25519.key"))
	state = validState(t, "fresh")
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json"), state, 0o600))
	return state, key
}

func mustRead(t *testing.T, dir, n string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, n))
	must(t, err)
	return b
}

func TestUndoResetGivesBackTheSameBytes(t *testing.T) {
	for _, next := range []bool{false, true} {
		r := newUndoRig(t, next)
		fState, fKey := r.freshAfterReset(t)
		res, err := undoReset(r.dir, r.pub, undoAt)
		must(t, err)
		if !res.Undone || res.Restored != filepath.Join(r.dir, "state.json") {
			t.Fatalf("result %+v", res)
		}
		if !bytes.Equal(mustRead(t, r.dir, "state.json"), r.state) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), r.key) {
			t.Fatal("the state or the key is not the same bytes")
		}
		if next {
			if !bytes.Equal(mustRead(t, r.dir, "ed25519.next.key"), r.nextKeyBytes) {
				t.Fatal("the staged key is not the same bytes")
			}
		} else if _, err := os.Stat(filepath.Join(r.dir, "ed25519.next.key")); !os.IsNotExist(err) {
			t.Fatalf("a staged key appeared: %v", err)
		}
		if !bytes.Equal(mustRead(t, r.dir, "state.json.replaced-20261206T050000Z"), fState) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key.replaced-20261206T050000Z"), fKey) {
			t.Fatal("the fresh files are not kept")
		}
		for _, n := range []string{"state.json.reset-1700000000", "ed25519.key.reset-1700000000", "ed25519.next.key.reset-1700000000"} {
			if _, err := os.Stat(filepath.Join(r.dir, n)); !os.IsNotExist(err) {
				t.Fatalf("%s is left: %v", n, err)
			}
		}
	}
}

func TestUndoResetMovesALiveStagedKeyAside(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	_, staged := writeKey(t, filepath.Join(r.dir, "ed25519.next.key"))
	_, err := undoReset(r.dir, r.pub, undoAt)
	must(t, err)
	if !bytes.Equal(mustRead(t, r.dir, "ed25519.next.key.replaced-20261206T050000Z"), staged) {
		t.Fatal("the live staged key is not kept")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "ed25519.next.key")); !os.IsNotExist(err) {
		t.Fatalf("a live staged key stays: %v", err)
	}
}

func TestUndoResetKeepsStaleStagedKeys(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	stale := filepath.Join(r.dir, "ed25519.next.key.stale-1699999999")
	must(t, os.WriteFile(stale, []byte("old"), 0o400))
	_, err := undoReset(r.dir, r.pub, undoAt)
	must(t, err)
	if string(mustRead(t, r.dir, "ed25519.next.key.stale-1699999999")) != "old" {
		t.Fatal("a stale staged key changed")
	}
}

func TestUndoResetNoMatch(t *testing.T) {
	r := newUndoRig(t, false)
	fState, _ := r.freshAfterReset(t)
	other, _ := writeKey(t, filepath.Join(t.TempDir(), "k"))
	if _, err := undoReset(r.dir, other, undoAt); err == nil || !strings.Contains(err.Error(), "no ed25519.key.reset-") {
		t.Fatalf("no match: %v", err)
	}
	for _, bad := range []string{"", "!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := undoReset(r.dir, bad, undoAt); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) {
		t.Fatal("a refused undo changed the live state")
	}
}

func TestUndoResetTwoMatches(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	must(t, os.WriteFile(filepath.Join(r.dir, "ed25519.key.reset-1700000500"), r.key, 0o400))
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json.reset-1700000500"), r.state, 0o600))
	if _, err := undoReset(r.dir, r.pub, undoAt); err == nil || !strings.Contains(err.Error(), "2 ed25519.key.reset-") {
		t.Fatalf("two matches: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "state.json.reset-1700000000")); err != nil {
		t.Fatal("a refused undo moved a file")
	}
}

func TestUndoResetStateKeyDiffers(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json.reset-1700000000"), validState(t, "another"), 0o600))
	if _, err := undoReset(r.dir, r.pub, undoAt); err == nil || !strings.Contains(err.Error(), "another signing key") {
		t.Fatalf("state key differs: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json.reset-1700000000"), []byte("not a state"), 0o600))
	if _, err := undoReset(r.dir, r.pub, undoAt); err == nil {
		t.Fatal("an invalid state was accepted")
	}
	must(t, os.Remove(filepath.Join(r.dir, "state.json.reset-1700000000")))
	if _, err := undoReset(r.dir, r.pub, undoAt); err == nil {
		t.Fatal("a missing state was accepted")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "ed25519.key.reset-1700000000")); err != nil {
		t.Fatal("a refused undo moved the key")
	}
}

func TestUndoResetTargetExists(t *testing.T) {
	for _, n := range []string{"state.json.replaced-20261206T050000Z", "ed25519.key.replaced-20261206T050000Z"} {
		r := newUndoRig(t, false)
		fState, fKey := r.freshAfterReset(t)
		must(t, os.WriteFile(filepath.Join(r.dir, n), []byte("taken"), 0o600))
		if _, err := undoReset(r.dir, r.pub, undoAt); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("%s: %v", n, err)
		}
		if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), fKey) {
			t.Fatalf("%s: a refused undo changed the live files", n)
		}
		if string(mustRead(t, r.dir, n)) != "taken" {
			t.Fatalf("%s: the existing file changed", n)
		}
	}
}

// failRename makes the nth call of rename fail, and the others succeed.
func failRename(t *testing.T, nth int) {
	t.Helper()
	calls := 0
	rename = func(from, to string) error {
		calls++
		if calls == nth {
			return errors.New("rename refused")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { rename = os.Rename })
}

func TestUndoResetFailedRenamePutsBack(t *testing.T) {
	for _, next := range []bool{false, true} {
		n := 4
		if next {
			n = 5
		}
		for nth := 3; nth <= n; nth++ {
			r := newUndoRig(t, next)
			fState, fKey := r.freshAfterReset(t)
			failRename(t, nth)
			if _, err := undoReset(r.dir, r.pub, undoAt); err == nil || !strings.Contains(err.Error(), "rename refused") {
				t.Fatalf("next %v, rename %d: %v", next, nth, err)
			}
			rename = os.Rename
			if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), fKey) {
				t.Fatalf("next %v, rename %d: the live files are not put back", next, nth)
			}
			if !bytes.Equal(mustRead(t, r.dir, "state.json.reset-1700000000"), r.state) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key.reset-1700000000"), r.key) {
				t.Fatalf("next %v, rename %d: the reset files changed", next, nth)
			}
			if next && !bytes.Equal(mustRead(t, r.dir, "ed25519.next.key.reset-1700000000"), r.nextKeyBytes) {
				t.Fatalf("next %v, rename %d: the staged reset file changed", next, nth)
			}
			for _, n := range []string{"state.json.replaced-20261206T050000Z", "ed25519.key.replaced-20261206T050000Z"} {
				if _, err := os.Stat(filepath.Join(r.dir, n)); !os.IsNotExist(err) {
					t.Fatalf("rename %d: %s is left: %v", nth, n, err)
				}
			}
		}
	}
}

func TestUndoResetRefusesAHeldSetWithoutTheKey(t *testing.T) {
	r := newUndoRig(t, false)
	fState, _ := r.freshAfterReset(t)
	raw, err := base64.StdEncoding.DecodeString(r.pub)
	must(t, err)
	other, _ := writeKey(t, filepath.Join(t.TempDir(), "k"))
	otherRaw, err := base64.StdEncoding.DecodeString(other)
	must(t, err)
	for name, key := range map[string][]byte{"another key": otherRaw} {
		must(t, os.WriteFile(filepath.Join(r.dir, "state.json.reset-1700000000"), heldState(t, mgmt.KeyFingerprint(raw), key), 0o600))
		if _, err := undoReset(r.dir, r.pub, undoAt); err == nil || !strings.Contains(err.Error(), "mgmt-keys set") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) {
		t.Fatal("a refused undo changed the live state")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "ed25519.key.reset-1700000000")); err != nil {
		t.Fatal("a refused undo moved the key")
	}
	must(t, os.WriteFile(filepath.Join(r.dir, "state.json.reset-1700000000"), heldState(t, mgmt.KeyFingerprint(raw), raw), 0o600))
	if _, err := undoReset(r.dir, r.pub, undoAt); err != nil {
		t.Fatalf("a held set that names the key: %v", err)
	}
}

// heldState is a state of the key with fingerprint fp that holds a mgmt-keys set of the given public key.
func heldState(t *testing.T, fp string, pub []byte) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	set := keyset.Set{Class: keyset.ClassMgmtKeys, Env: "dev", Version: keyset.Version{Epoch: 1, Counter: 1},
		Keys: []keyset.Key{{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}}}
	env, err := keyset.Sign(set, keyset.MgmtKeyID(pub), priv)
	must(t, err)
	var st map[string]any
	must(t, json.Unmarshal(validState(t, fp), &st))
	st["keySets"] = map[string]any{"mgmt-keys": map[string]any{"envelopes": []json.RawMessage{env}}}
	b, err := json.Marshal(st)
	must(t, err)
	return b
}

func TestUndoResetRefusesLinks(t *testing.T) {
	for _, name := range []string{"ed25519.key.reset-1700000000", "ed25519.next.key.reset-1700000000"} {
		r := newUndoRig(t, true)
		fState, fKey := r.freshAfterReset(t)
		target := filepath.Join(t.TempDir(), "elsewhere")
		must(t, os.Rename(filepath.Join(r.dir, name), target))
		must(t, os.Symlink(target, filepath.Join(r.dir, name)))
		if _, err := undoReset(r.dir, r.pub, undoAt); err == nil {
			t.Fatalf("%s: a link was accepted", name)
		}
		if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), fKey) {
			t.Fatalf("%s: a refused undo changed the live files", name)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "state.json.reset-1700000000")); err != nil {
			t.Fatalf("%s: a refused undo moved the state", name)
		}
	}
}

// A stop between the renames leaves the state back and the key still aside. A second run finishes the undo.
func TestUndoResetGoesOnAfterAStop(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	must(t, os.Rename(filepath.Join(r.dir, "state.json"), filepath.Join(r.dir, "state.json.replaced-20261206T045900Z")))
	must(t, os.Rename(filepath.Join(r.dir, "state.json.reset-1700000000"), filepath.Join(r.dir, "state.json")))
	_, err := undoReset(r.dir, r.pub, undoAt)
	must(t, err)
	if !bytes.Equal(mustRead(t, r.dir, "state.json"), r.state) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), r.key) {
		t.Fatal("the state or the key is not the same bytes")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "ed25519.key.reset-1700000000")); !os.IsNotExist(err) {
		t.Fatalf("the key reset file is left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "state.json.replaced-20261206T050000Z")); !os.IsNotExist(err) {
		t.Fatalf("the restored state was moved aside again: %v", err)
	}
}

func TestUndoResetCommand(t *testing.T) {
	r := newUndoRig(t, false)
	r.freshAfterReset(t)
	var out bytes.Buffer
	if code := restoreCommand([]string{"--undo-reset", "--key", r.pub, "--dir", r.dir}, &out, func() time.Time { return undoAt }); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	m := jsonLine(t, out.String())
	if m["undone"] != true || m["restored"] == nil || m["moves"] == nil {
		t.Fatalf("answer %v", m)
	}
	for name, args := range map[string][]string{
		"no_key": {"--undo-reset", "--dir", r.dir}, "from_too": {"--undo-reset", "--key", r.pub, "--from", backupName},
		"key_alone": {"--key", r.pub, "--dir", r.dir},
	} {
		out.Reset()
		if code := restoreCommand(args, &out, time.Now); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}
