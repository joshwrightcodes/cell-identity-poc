package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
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

// undoReset puts back the files that one reset-state moved aside. It finds the one
// ed25519.key.reset-<S> whose public key is keyB64 and checks that state.json.reset-<S> is a
// state of that key. It moves the live state, key and staged key to <name>.replaced-<UTC time>,
// and renames the reset files back, the staged key only when the reset moved one. It refuses when
// a target name exists, puts back what moved when a rename fails, and deletes nothing.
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
	want := mgmt.KeyFingerprint(ed25519.PublicKey(raw))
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
		k, err := mgmt.LoadKey(filepath.Join(dir, e.Name()))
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
	data, err := readBackup(resetState)
	if err != nil {
		return undoneReset{}, fmt.Errorf("state of the reset: %w", err)
	}
	if err := mgmt.ValidateState(data); err != nil {
		return undoneReset{}, fmt.Errorf("%s is not a usable state: %w", filepath.Base(resetState), err)
	}
	var head struct {
		KeySHA256 string `json:"keySHA256"`
	}
	if err := json.Unmarshal(data, &head); err != nil || head.KeySHA256 != want {
		return undoneReset{}, fmt.Errorf("%s names another signing key than --key", filepath.Base(resetState))
	}

	asideStamp := now.UTC().Format(restoreStamp)
	var plan []movedFile
	for _, n := range []string{stateFileName, keyFileName, nextKeyFileName} {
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
		from := filepath.Join(dir, n+".reset-"+stamp)
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) && n == nextKeyFileName {
			continue
		} else if err != nil {
			return undoneReset{}, fmt.Errorf("check %s: %w", filepath.Base(from), err)
		}
		plan = append(plan, movedFile{From: from, To: filepath.Join(dir, n)})
	}

	done := []movedFile{}
	for _, mv := range plan {
		if _, err := os.Lstat(mv.To); err == nil {
			return undoneReset{}, putBack(done, fmt.Errorf("%s already exists", mv.To))
		}
		if err := os.Rename(mv.From, mv.To); err != nil {
			return undoneReset{}, putBack(done, fmt.Errorf("move %s: %w", filepath.Base(mv.From), err))
		}
		done = append(done, mv)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return undoneReset{}, fmt.Errorf("sync the data directory: %w; the files are moved: %v", err, done)
	}
	return undoneReset{Undone: true, Restored: filepath.Join(dir, stateFileName), From: resetState, Moves: done}, nil
}

// putBack renames the moved files back in the reverse order and returns err, with the files that it could not put back.
func putBack(done []movedFile, err error) error {
	for i := len(done) - 1; i >= 0; i-- {
		if rerr := os.Rename(done[i].To, done[i].From); rerr != nil {
			err = fmt.Errorf("%w; %s stays at %s: %v", err, filepath.Base(done[i].From), done[i].To, rerr)
		}
	}
	return err
}
