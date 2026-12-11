package main

import (
	"context"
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
	"github.com/joshwrightcodes/cell-identity-poc/internal/gateway"
)

const restoreUsage = "usage: cellgw restore-store --from <backup name> [--dir <data directory>]"

// restoreStamp is the layout of the UTC time in the name of the moved live store.
const restoreStamp = "20060102T150405Z"

// staleRestoreCopy is the age after which a restore copy that no restore renamed is removed.
const staleRestoreCopy = time.Hour

// sideSuffixes are the files that SQLite keeps next to a store in WAL mode. They move with it.
var sideSuffixes = []string{"-wal", "-shm"}

// restoredFile reports what restore-store moved and what it copied.
type restoredFile struct {
	Replaced string `json:"replaced,omitempty"`
	Restored string `json:"restored"`
	From     string `json:"from"`
	// RemovedCopies counts the copies of an earlier restore that this restore removed.
	RemovedCopies int `json:"removedCopies,omitempty"`
}

// restoreStore checks the backup name in dir, copies the backup to a temporary file in dir without
// following a link, and checks the copy as a backup. It moves the live store and its -wal and -shm
// files to <store file>.replaced-<UTC time>, and renames the copy into place. A failure before the
// move leaves the live store where it is, and a failed rename puts it back. It removes the copies
// of an earlier restore that a kill left more than an hour before now, and no live file.
// A live store that is absent is not an error.
func restoreStore(ctx context.Context, dir, from string, now time.Time) (restoredFile, error) {
	if !gateway.BackupName(from) {
		return restoredFile{}, fmt.Errorf("%q is not the name of a store backup", from)
	}
	if info, err := os.Stat(dir); err != nil {
		return restoredFile{}, fmt.Errorf("data directory: %w", err)
	} else if !info.IsDir() {
		return restoredFile{}, fmt.Errorf("data directory %s is not a directory", dir)
	}
	src := filepath.Join(dir, from)
	removed := atomicfile.RemoveStale(dir, gateway.StoreFileName+".restore-", now, staleRestoreCopy)
	tmp, err := copyBackup(src, dir)
	if err != nil {
		return restoredFile{}, err
	}
	if err := gateway.CheckBackup(ctx, tmp); err != nil {
		_ = os.Remove(tmp)
		return restoredFile{}, fmt.Errorf("backup %s is not usable: %w", from, err)
	}
	live := filepath.Join(dir, gateway.StoreFileName)
	aside := live + ".replaced-" + now.UTC().Format(restoreStamp)
	out := restoredFile{Restored: live, From: src, RemovedCopies: removed}
	paths := [][2]string{{live, aside}}
	for _, suf := range sideSuffixes {
		paths = append(paths, [2]string{live + suf, aside + suf})
	}
	var moved [][2]string
	putBack := func() error {
		var errs []error
		for _, m := range moved {
			if err := os.Rename(m[1], m[0]); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, p := range paths {
		if _, err := os.Lstat(p[0]); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			_ = os.Remove(tmp)
			return restoredFile{}, errors.Join(fmt.Errorf("check %s: %w", p[0], err), putBack())
		}
		if _, err := os.Lstat(p[1]); err == nil {
			_ = os.Remove(tmp)
			return restoredFile{}, errors.Join(fmt.Errorf("%s already exists", p[1]), putBack())
		}
		if err := os.Rename(p[0], p[1]); err != nil {
			_ = os.Remove(tmp)
			return restoredFile{}, errors.Join(fmt.Errorf("move %s aside: %w", p[0], err), putBack())
		}
		moved = append(moved, p)
	}
	if len(moved) > 0 {
		out.Replaced = aside
	}
	if err := os.Rename(tmp, live); err != nil {
		_ = os.Remove(tmp)
		if perr := putBack(); perr != nil {
			return out, fmt.Errorf("put the copy in place: %w; the live store is at %s: %v", err, aside, perr)
		}
		return restoredFile{}, fmt.Errorf("put the copy in place: %w", err)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return out, fmt.Errorf("sync the data directory: %w", err)
	}
	return out, nil
}

// copyBackup opens the regular file src without following a link and copies it to a new
// temporary file in dir. The temporary file is synced and has mode 0600. The caller renames it
// into place or removes it.
func copyBackup(src, dir string) (name string, err error) {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("backup %s is not a regular file", src)
	}
	out, err := os.CreateTemp(dir, gateway.StoreFileName+".restore-")
	if err != nil {
		return "", fmt.Errorf("write the copy of the backup: %w", err)
	}
	name = out.Name()
	defer func() {
		if err != nil {
			_ = out.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err = io.Copy(out, in); err != nil {
		return "", fmt.Errorf("copy the backup: %w", err)
	}
	if err = out.Chmod(0o600); err != nil {
		return "", err
	}
	if err = out.Sync(); err != nil {
		return "", err
	}
	if err = out.Close(); err != nil {
		return "", err
	}
	return name, nil
}

// restoreCommand runs cellgw restore-store. It prints one JSON line with the moved and the
// restored file, or one error line.
func restoreCommand(ctx context.Context, args []string, stdout io.Writer, now func() time.Time) int {
	fl := newFlags("restore-store")
	from := fl.String("from", "", "name of the backup in the data directory")
	dir := fl.String("dir", "/var/lib/cellgw", "data directory of the queue store")
	if err := parseFlags(fl, args); err != nil {
		cli.Fail(stdout, name, fmt.Errorf("%w; %s", err, restoreUsage))
		return exitConfig
	}
	if *from == "" {
		cli.Fail(stdout, name, fmt.Errorf("restore-store needs --from; %s", restoreUsage))
		return exitConfig
	}
	return cli.Run(stdout, name, func(out io.Writer) error {
		res, err := restoreStore(ctx, *dir, *from, now())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res)
	})
}
