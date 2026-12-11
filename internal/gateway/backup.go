package gateway

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/atomicfile"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

// StoreFileName is the name of the queue database in the data directory.
const StoreFileName = "queue.db"

// BackupPrefix starts the name of each backup: the store file name, then this prefix and the UTC
// time of the copy.
const BackupPrefix = ".backup-"

// BackupKeep is how many backups the gateway keeps. The oldest copies go first.
const BackupKeep = 3

// ReasonNoSpace is the refusal of a backup when the volume has less than twice the store size free.
const ReasonNoSpace = "no_space"

// ErrNoSpace is the refusal of a backup when the volume has too little free space.
var ErrNoSpace = errors.New("less than twice the store size is free")

// vacuumInfix is between the store file name and the random suffix of a copy in progress.
const vacuumInfix = ".vacuum-"

// backupStamp is the layout of the time in a backup name. It sorts as text in time order.
const backupStamp = "20060102T150405.000Z"

// freeBytes returns the bytes that a non-root user can still write in dir. A variable so that a
// test can replace it.
var freeBytes = func(dir string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), nil //nolint:gosec // both fields are non-negative sizes
}

// backupTailRE matches the UTC time at the end of a backup name.
var backupTailRE = regexp.MustCompile(`^\d{8}T\d{6}\.\d{3}Z$`)

// BackupName reports whether name is the name of a backup of the store file. It stops a restore
// from reading any other file.
func BackupName(name string) bool {
	tail, ok := strings.CutPrefix(name, StoreFileName+BackupPrefix)
	return ok && backupTailRE.MatchString(tail)
}

// Dir returns the directory of the store file.
func (s *Store) Dir() string { return filepath.Dir(s.path) }

// Backup copies the store with VACUUM INTO to <store file>.backup-<UTC time> in dir, sets meta
// backup_of in the copy, and keeps the newest BackupKeep copies. VACUUM INTO runs on the database
// handle and not in s.tx, because SQLite refuses it inside a transaction. The copy holds no key.
// It refuses with ErrNoSpace when dir has less than twice the size of the store free.
func (s *Store) Backup(ctx context.Context, dir string, now time.Time) (string, int64, error) {
	size, err := s.size(ctx)
	if err != nil {
		return "", 0, err
	}
	free, err := freeBytes(dir)
	if err != nil {
		return "", 0, fmt.Errorf("free space of %s: %w", dir, err)
	}
	if free < 2*size {
		return "", 0, ErrNoSpace
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", 0, err
	}
	tmp := filepath.Join(dir, StoreFileName+vacuumInfix+hex.EncodeToString(rnd[:]))
	defer func() { _ = os.Remove(tmp) }()
	// SQLite accepts an empty file as the target. Creating it first fixes its mode at 0600.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create the copy: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return "", 0, fmt.Errorf("vacuum into: %w", err)
	}
	if err := markCopy(ctx, tmp, s.storeID); err != nil {
		return "", 0, err
	}
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	stamp := now.UTC().Truncate(time.Millisecond)
	var path string
	for {
		path = filepath.Join(dir, StoreFileName+BackupPrefix+stamp.Format(backupStamp))
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			break
		}
		stamp = stamp.Add(time.Millisecond)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", 0, fmt.Errorf("name the backup: %w", err)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return "", 0, fmt.Errorf("sync %s: %w", dir, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if err := pruneBackups(dir, filepath.Base(path), now, s.log.Error); err != nil {
		return "", 0, err
	}
	name := filepath.Base(path)
	s.log.Info("store_backup", "name", name, "bytes", fi.Size())
	return name, fi.Size(), nil
}

// size returns the bytes that the pages of the database take.
func (s *Store) size(ctx context.Context) (uint64, error) {
	var pages, pageSize uint64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, fmt.Errorf("page count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("page size: %w", err)
	}
	return pages * pageSize, nil
}

// copyDSN opens a copy. A read-write copy leaves WAL mode, so that it stays one file.
func copyDSN(path, mode string) string {
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	dsn := "file:" + esc + "?mode=" + mode
	if mode == "rw" {
		dsn += "&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)"
	}
	return dsn
}

// markCopy sets meta backup_of in the copy at path and syncs it.
func markCopy(ctx context.Context, path, storeID string) error {
	db, err := sql.Open("sqlite", copyDSN(path, "rw"))
	if err != nil {
		return fmt.Errorf("open the copy: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('backup_of', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, storeID); err != nil {
		return fmt.Errorf("mark the copy: %w", err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("close the copy: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// CheckBackup opens the file at path read-only and checks that it is a backup that this build can
// restore: the schema version matches and meta backup_of is set.
func CheckBackup(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", copyDSN(path, "ro"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version int
	if err := db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&version); err != nil {
		return fmt.Errorf("read the schema version: %w", err)
	}
	if version != SchemaVersion {
		return fmt.Errorf("schema version %d is not supported, want %d", version, SchemaVersion)
	}
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&check); err != nil || check != "ok" {
		return fmt.Errorf("the copy fails quick_check: %q, %v", check, err)
	}
	var from sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'backup_of'`).Scan(&from); err != nil || from.String == "" {
		return errors.New("the file is not a backup: meta backup_of is not set")
	}
	return nil
}

// backupNames returns the names of the backups in dir, oldest first.
func backupNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list backups: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && BackupName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// pruneBackups removes the oldest backups above BackupKeep and the temporary copies that a crash
// left more than an hour before now. It never removes the backup named keep.
func pruneBackups(dir, keep string, now time.Time, logErr func(string, ...any)) error {
	names, err := backupNames(dir)
	if err != nil {
		return err
	}
	for _, n := range names[:max(0, len(names)-BackupKeep)] {
		if n == keep {
			continue
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			logErr("backup_remove_failed", "name", n, "error", err.Error())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list copies: %w", err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), StoreFileName+vacuumInfix) {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > time.Hour {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				logErr("backup_remove_failed", "name", e.Name(), "error", err.Error())
			}
		}
	}
	return nil
}

// Backups lists the backups in dir, oldest first.
func Backups(dir string) ([]mgmtapi.BackupResult, error) {
	names, err := backupNames(dir)
	if err != nil {
		return nil, err
	}
	out := make([]mgmtapi.BackupResult, 0, len(names))
	for _, n := range names {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			return nil, fmt.Errorf("stat backup: %w", err)
		}
		out = append(out, mgmtapi.BackupResult{Name: n, Bytes: fi.Size()})
	}
	return out, nil
}
