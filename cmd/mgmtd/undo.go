package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/atomicfile"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
)

var resetKeyName = regexp.MustCompile(`^` + regexp.QuoteMeta(keyFileName) + `\.reset-([0-9]+)$`)

// undoneReset reports what restore-state --undo-reset moved. Restored is the live state file.
type undoneReset struct {
	Undone   bool        `json:"undone"`
	Restored string      `json:"restored"`
	From     string      `json:"from"`
	Moves    []movedFile `json:"moves"`
}

// rename is os.Rename, a seam for the tests.
var rename = os.Rename

// regularFile reports whether path is a regular file that is not a link.
func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// undoReset puts back the files that one reset-state moved aside. It finds the one
// ed25519.key.reset-<S> whose public key is keyB64 and checks that state.json.reset-<S> is a
// state of that key, and that the mgmt-keys set of the state, when it holds one, names the key.
// It moves the live state, key and staged key to <name>.replaced-<UTC time>, and renames the reset
// files back, the staged key only when the reset moved one. It refuses a source that is not a
// regular file and a target name that exists, puts back what moved when a rename fails, and deletes
// nothing. A rerun after a stop between the renames goes on when the live state.json already is the
// state of that key.
func undoReset(dir, keyB64 string, now time.Time) (undoneReset, error) {
	if info, err := os.Stat(dir); err != nil {
		return undoneReset{}, fmt.Errorf("data directory: %w", err)
	} else if !info.IsDir() {
		return undoneReset{}, fmt.Errorf("data directory %s is not a directory", dir)
	}
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return undoneReset{}, errors.New("--key is not a base64 Ed25519 public key")
	}
	pub := ed25519.PublicKey(raw)
	want := mgmt.KeyFingerprint(pub)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return undoneReset{}, fmt.Errorf("read the data directory: %w", err)
	}
	var stamps []string
	unreadable := 0
	for _, e := range ents {
		m := resetKeyName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if !regularFile(path) {
			unreadable++
			continue
		}
		k, err := mgmt.LoadKey(path)
		if err != nil {
			unreadable++
			continue
		}
		if mgmt.KeyFingerprint(k.Public().(ed25519.PublicKey)) == want {
			stamps = append(stamps, m[1])
		}
	}
	switch {
	case len(stamps) == 0:
		return undoneReset{}, fmt.Errorf("no %s.reset-<time> holds that public key (%d unreadable)", keyFileName, unreadable)
	case len(stamps) > 1:
		return undoneReset{}, fmt.Errorf("%d %s.reset-<time> files hold that public key: %v", len(stamps), keyFileName, stamps)
	}
	stamp := stamps[0]
	resetState := filepath.Join(dir, stateFileName+".reset-"+stamp)
	stateDone := false
	src := resetState
	if _, err := os.Lstat(resetState); errors.Is(err, fs.ErrNotExist) {
		src, stateDone = filepath.Join(dir, stateFileName), true
	}
	data, err := readBackup(src)
	if err != nil {
		return undoneReset{}, fmt.Errorf("state of the reset: %w", err)
	}
	if err := mgmt.ValidateState(data); err != nil {
		return undoneReset{}, fmt.Errorf("%s is not a usable state: %w", filepath.Base(src), err)
	}
	fp, held, inSet, err := mgmt.StateKey(data, pub)
	switch {
	case err != nil || fp != want:
		return undoneReset{}, fmt.Errorf("%s names another signing key than --key", filepath.Base(src))
	case held && !inSet:
		return undoneReset{}, fmt.Errorf("the held mgmt-keys set of %s does not name --key, so mgmtd would start blocked", filepath.Base(src))
	}

	asideStamp := now.UTC().Format(restoreStamp)
	var plan []movedFile
	for _, n := range []string{stateFileName, keyFileName, nextKeyFileName} {
		if n == stateFileName && stateDone {
			continue
		}
		live := filepath.Join(dir, n)
		if _, err := os.Lstat(live); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return undoneReset{}, fmt.Errorf("check %s: %w", n, err)
		}
		aside := live + ".replaced-" + asideStamp
		if _, err := os.Lstat(aside); err == nil {
			return undoneReset{}, fmt.Errorf("%s already exists", aside)
		}
		plan = append(plan, movedFile{From: live, To: aside})
	}
	for _, n := range []string{stateFileName, keyFileName, nextKeyFileName} {
		if n == stateFileName && stateDone {
			continue
		}
		from := filepath.Join(dir, n+".reset-"+stamp)
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) && n == nextKeyFileName {
			continue
		}
		if !regularFile(from) {
			return undoneReset{}, fmt.Errorf("%s is not a regular file", filepath.Base(from))
		}
		plan = append(plan, movedFile{From: from, To: filepath.Join(dir, n)})
	}

	done := []movedFile{}
	for _, mv := range plan {
		if _, err := os.Lstat(mv.To); err == nil {
			return undoneReset{}, putBack(done, fmt.Errorf("%s already exists", mv.To))
		}
		if err := rename(mv.From, mv.To); err != nil {
			return undoneReset{}, putBack(done, fmt.Errorf("move %s: %w", filepath.Base(mv.From), err))
		}
		done = append(done, mv)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return undoneReset{}, fmt.Errorf("sync the data directory: %w; the files are moved: %v", err, done)
	}
	return undoneReset{Undone: true, Restored: filepath.Join(dir, stateFileName), From: src, Moves: done}, nil
}

// putBack renames the moved files back in the reverse order and returns err, with the files that it could not put back.
func putBack(done []movedFile, err error) error {
	for i := len(done) - 1; i >= 0; i-- {
		if rerr := rename(done[i].To, done[i].From); rerr != nil {
			err = fmt.Errorf("%w; %s stays at %s: %v", err, filepath.Base(done[i].From), done[i].To, rerr)
		}
	}
	return err
}
