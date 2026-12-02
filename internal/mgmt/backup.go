package mgmt

import (
	"context"
	"encoding/json"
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

	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

// BackupPrefix starts the name of each state backup: the state file name, then this prefix and
// the UTC time of the copy.
const BackupPrefix = ".backup-"

// BackupKeep is how many backups the plane keeps. The oldest copies go first.
const BackupKeep = 3

// ReasonNoSpace is the refusal of a backup when the volume has less than twice the state size free.
const ReasonNoSpace = "no_space"

// ReasonBackupOff is the refusal of a backup call when the plane has no state file.
const ReasonBackupOff = "backup_unavailable"

// backupStamp is the layout of the time in a backup name. It sorts as text in time order.
const backupStamp = "20060102T150405.000Z"

// freeBytes returns the bytes that a non-root user can still write in the directory of dir. A
// variable so that a test can replace it.
var freeBytes = func(dir string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), nil //nolint:gosec // both fields are non-negative sizes
}

// BackupName reports whether name is the name of a backup of the state file stateName. It stops a
// restore from reading any other file.
func BackupName(stateName, name string) bool {
	tail, ok := strings.CutPrefix(name, stateName+BackupPrefix)
	return ok && backupTailRE.MatchString(tail)
}

// backupTailRE matches the UTC time at the end of a backup name.
var backupTailRE = regexp.MustCompile(`^\d{8}T\d{6}\.\d{3}Z$`)

// Backup copies the state to <state file>.backup-<UTC time> in the directory of the state file,
// and keeps the newest BackupKeep copies. The copy holds the state only: no key file. It refuses
// with no_space when the volume has less than twice the size of the copy free.
func (p *Plane) Backup(ctx context.Context) (mgmtapi.BackupResult, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.BackupResult{}, err
	}
	if p.cfg.StatePath == "" {
		return mgmtapi.BackupResult{}, refuse(ReasonBackupOff, "")
	}
	// The mutex keeps a commit from running while the copy is made, so the copy is one saved state.
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := json.Marshal(p.snap.Load().st)
	if err != nil {
		return mgmtapi.BackupResult{}, fmt.Errorf("encode state: %w", err)
	}
	dir := filepath.Dir(p.cfg.StatePath)
	free, err := freeBytes(dir)
	if err != nil {
		return mgmtapi.BackupResult{}, fmt.Errorf("free space of %s: %w", dir, err)
	}
	if free < 2*uint64(len(data)) {
		return mgmtapi.BackupResult{}, refuse(ReasonNoSpace, "")
	}
	stamp := p.cfg.Now().UTC().Truncate(time.Millisecond)
	var path string
	for {
		path = p.cfg.StatePath + BackupPrefix + stamp.Format(backupStamp)
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			break
		}
		stamp = stamp.Add(time.Millisecond)
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return mgmtapi.BackupResult{}, fmt.Errorf("write backup: %w", err)
	}
	names, err := p.backupNames()
	if err != nil {
		return mgmtapi.BackupResult{}, err
	}
	for _, n := range names[:max(0, len(names)-BackupKeep)] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			p.cfg.Log.Error("backup_remove_failed", "name", n, "error", err.Error())
		}
	}
	res := mgmtapi.BackupResult{Name: filepath.Base(path), Bytes: int64(len(data))}
	p.cfg.Log.Info("state_backup", "name", res.Name, "bytes", res.Bytes)
	return res, nil
}

// backupNames returns the names of the backups next to the state file, oldest first.
func (p *Plane) backupNames() ([]string, error) {
	dir, base := filepath.Split(p.cfg.StatePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list backups: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && BackupName(base, e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// Backups lists the backups next to the state file, oldest first.
func (p *Plane) Backups() ([]mgmtapi.BackupResult, error) {
	if p.cfg.StatePath == "" {
		return nil, refuse(ReasonBackupOff, "")
	}
	names, err := p.backupNames()
	if err != nil {
		return nil, err
	}
	out := make([]mgmtapi.BackupResult, 0, len(names))
	for _, n := range names {
		fi, err := os.Stat(filepath.Join(filepath.Dir(p.cfg.StatePath), n))
		if err != nil {
			return nil, fmt.Errorf("stat backup: %w", err)
		}
		out = append(out, mgmtapi.BackupResult{Name: n, Bytes: fi.Size()})
	}
	return out, nil
}

// ValidateState checks that data is a state of this version that the plane can load. A restore
// calls it before it moves the live state aside.
func ValidateState(data []byte) error {
	st, err := parseState(data)
	if err != nil {
		return fmt.Errorf("state does not parse: %w", err)
	}
	return st.validate()
}
