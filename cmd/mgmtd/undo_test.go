package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestUndoResetFailedRenamePutsBack(t *testing.T) {
	r := newUndoRig(t, false)
	fState, fKey := r.freshAfterReset(t)
	// A directory in place of the key target makes the last rename fail after the state moved.
	must(t, os.Remove(filepath.Join(r.dir, "ed25519.key.reset-1700000000")))
	must(t, os.Mkdir(filepath.Join(r.dir, "ed25519.key.reset-1700000000"), 0o700))
	if _, err := undoReset(r.dir, r.pub, undoAt); err == nil {
		t.Fatal("the undo succeeded")
	}
	if !bytes.Equal(mustRead(t, r.dir, "state.json"), fState) || !bytes.Equal(mustRead(t, r.dir, "ed25519.key"), fKey) {
		t.Fatal("the live files are not put back")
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
