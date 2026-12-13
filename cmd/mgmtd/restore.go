package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/atomicfile"
	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
)

const restoreUsage = "usage: mgmtd restore-state --from <backup name> --dir <data directory> | --undo-reset --key <base64 public key> --dir <data directory>"

// maxBackupBytes bounds the read of a backup. A state far above it is not a state of this plane.
const maxBackupBytes = 256 << 20

// restoreStamp is the layout of the UTC time in the name of the moved live state.
const restoreStamp = "20060102T150405Z"

// staleRestoreCopy is the age after which a restore copy that no restore renamed is removed.
const staleRestoreCopy = time.Hour

// restoredFile reports what restore-state moved and what it copied.
type restoredFile struct {
	Replaced string `json:"replaced,omitempty"`
	Restored string `json:"restored"`
	From     string `json:"from"`
	// RemovedCopies counts the copies of an earlier restore that this restore removed.
	RemovedCopies int `json:"removedCopies,omitempty"`
}

// restoreState checks the backup name in dir, reads the backup without following a link, and
// validates it as a state. It writes the copy to a temporary file in dir, moves the live state
// file to <state file>.replaced-<UTC time>, and renames the copy into place. A failure before the
// move leaves the live state where it is, and a failed rename puts it back. It removes the copies
// of an earlier restore that a kill left more than an hour before now. It deletes nothing else and
// never touches a key file: the signing key and the staged key stay as they are. A live state that
// is absent is not an error, so a volume that lost its state can restore too.
func restoreState(dir, from string, now time.Time) (restoredFile, error) {
	if !mgmt.BackupName(stateFileName, from) {
		return restoredFile{}, fmt.Errorf("%q is not the name of a state backup", from)
	}
	if info, err := os.Stat(dir); err != nil {
		return restoredFile{}, fmt.Errorf("data directory: %w", err)
	} else if !info.IsDir() {
		return restoredFile{}, fmt.Errorf("data directory %s is not a directory", dir)
	}
	src := filepath.Join(dir, from)
	data, err := readBackup(src)
	if err != nil {
		return restoredFile{}, err
	}
	if err := mgmt.ValidateState(data); err != nil {
		return restoredFile{}, fmt.Errorf("backup %s is not a usable state: %w", from, err)
	}
	live := filepath.Join(dir, stateFileName)
	aside := live + ".replaced-" + now.UTC().Format(restoreStamp)
	removed := atomicfile.RemoveStale(dir, stateFileName+".restore-", now, staleRestoreCopy)
	tmp, err := atomicfile.WriteTemp(dir, stateFileName+".restore-", data, 0o600)
	if err != nil {
		return restoredFile{}, fmt.Errorf("write the copy of the backup: %w", err)
	}
	out := restoredFile{Restored: live, From: src, RemovedCopies: removed}
	moved := false
	if _, err := os.Lstat(live); err == nil {
		if _, err := os.Lstat(aside); err == nil {
			_ = os.Remove(tmp)
			return restoredFile{}, fmt.Errorf("%s already exists", aside)
		}
		if err := os.Rename(live, aside); err != nil {
			_ = os.Remove(tmp)
			return restoredFile{}, fmt.Errorf("move the live state aside: %w", err)
		}
		out.Replaced, moved = aside, true
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = os.Remove(tmp)
		return restoredFile{}, fmt.Errorf("check the live state: %w", err)
	}
	if err := os.Rename(tmp, live); err != nil {
		_ = os.Remove(tmp)
		if moved {
			if rerr := os.Rename(aside, live); rerr != nil {
				return out, fmt.Errorf("put the copy in place: %w; the live state is at %s: %v", err, aside, rerr)
			}
		}
		return restoredFile{}, fmt.Errorf("put the copy in place: %w", err)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return out, fmt.Errorf("sync the data directory: %w", err)
	}
	return out, nil
}

// readBackup opens a regular backup file without following a link, and reads at most
// maxBackupBytes.
func readBackup(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, fmt.Errorf("backup: %w", err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("backup %s is not a regular file", path)
	case info.Size() > maxBackupBytes:
		return nil, fmt.Errorf("backup %s is larger than %d bytes", path, maxBackupBytes)
	}
	return io.ReadAll(io.LimitReader(f, maxBackupBytes+1))
}

// restoreCommand runs mgmtd restore-state. It prints one JSON line with the moved and the
// restored file, or one error line.
func restoreCommand(args []string, stdout io.Writer, now func() time.Time) int {
	fl := newFlags("restore-state")
	from := fl.String("from", "", "name of the backup in the data directory")
	undo := fl.Bool("undo-reset", false, "put back the state and the key files that one reset-state moved aside")
	key := fl.String("key", "", "base64 public key of the signing key that the reset moved aside")
	dir := fl.String("dir", "/var/lib/mgmtd", "data directory of the signing key and the state")
	if err := parseFlags(fl, args); err != nil {
		cli.Fail(stdout, name, fmt.Errorf("%w; %s", err, restoreUsage))
		return exitConfig
	}
	if *undo {
		if *from != "" || *key == "" {
			cli.Fail(stdout, name, fmt.Errorf("--undo-reset takes --key and no --from; %s", restoreUsage))
			return exitConfig
		}
		return cli.Run(stdout, name, func(out io.Writer) error {
			res, err := undoReset(*dir, *key, now())
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(res)
		})
	}
	if *from == "" || *key != "" {
		cli.Fail(stdout, name, fmt.Errorf("restore-state needs --from and no --key; %s", restoreUsage))
		return exitConfig
	}
	return cli.Run(stdout, name, func(out io.Writer) error {
		res, err := restoreState(*dir, *from, now())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res)
	})
}
