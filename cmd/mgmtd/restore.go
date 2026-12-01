package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
)

const restoreUsage = "usage: mgmtd restore-state --from <backup name> --dir <data directory>"

// maxBackupBytes bounds the read of a backup. A state far above it is not a state of this plane.
const maxBackupBytes = 256 << 20

// restoreStamp is the layout of the UTC time in the name of the moved live state.
const restoreStamp = "20060102T150405Z"

// restoredFile reports what restore-state moved and what it copied.
type restoredFile struct {
	Replaced string `json:"replaced,omitempty"`
	Restored string `json:"restored"`
	From     string `json:"from"`
}

// restoreState checks the backup name in dir, moves the live state file to
// <state file>.replaced-<UTC time>, and copies the backup to the state file. It reads the backup
// and validates it as a state before it moves anything. It deletes nothing and never touches a key
// file: the signing key and the staged key stay as they are. A live state that is absent is not an
// error, so a volume that lost its state can restore too.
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
	out := restoredFile{Restored: live, From: src}
	if _, err := os.Lstat(live); err == nil {
		aside := live + ".replaced-" + now.UTC().Format(restoreStamp)
		if _, err := os.Lstat(aside); err == nil {
			return restoredFile{}, fmt.Errorf("%s already exists", aside)
		}
		if err := os.Rename(live, aside); err != nil {
			return restoredFile{}, fmt.Errorf("move the live state aside: %w", err)
		}
		out.Replaced = aside
	} else if !errors.Is(err, fs.ErrNotExist) {
		return restoredFile{}, fmt.Errorf("check the live state: %w", err)
	}
	if err := writeFileAtomic(live, data, 0o600); err != nil {
		return out, fmt.Errorf("write the restored state (the live state is at %s): %w", out.Replaced, err)
	}
	return out, nil
}

// readBackup reads a regular backup file of at most maxBackupBytes.
func readBackup(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return nil, fmt.Errorf("backup: %w", err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("backup %s is not a regular file", path)
	case info.Size() > maxBackupBytes:
		return nil, fmt.Errorf("backup %s is larger than %d bytes", path, maxBackupBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBackupBytes+1))
}

// writeFileAtomic writes data to path through a temporary file in the same directory, a sync and
// a rename.
func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// restoreCommand runs mgmtd restore-state. It prints one JSON line with the moved and the
// restored file, or one error line.
func restoreCommand(args []string, stdout io.Writer, now func() time.Time) int {
	fl := newFlags("restore-state")
	from := fl.String("from", "", "name of the backup in the data directory")
	dir := fl.String("dir", "/var/lib/mgmtd", "data directory of the signing key and the state")
	if err := parseFlags(fl, args); err != nil {
		cli.Fail(stdout, name, fmt.Errorf("%w; %s", err, restoreUsage))
		return exitConfig
	}
	if *from == "" {
		cli.Fail(stdout, name, fmt.Errorf("restore-state needs --from; %s", restoreUsage))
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
