// Package atomicfile writes a file so that a reader sees the old file or the whole new one.
package atomicfile

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WriteTemp writes data to a new temporary file in dir, syncs it and sets mode. The name starts
// with prefix. The caller renames the file into place, or removes it.
func WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (name string, err error) {
	f, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return "", err
	}
	name = f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return "", err
	}
	if err = f.Chmod(mode); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return name, nil
}

// SyncDir syncs the directory, so that a rename in it survives a crash.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Write writes data to a temporary file next to path, syncs it, renames it over path and syncs the
// directory.
func Write(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := WriteTemp(dir, filepath.Base(path)+".tmp-", data, mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return SyncDir(dir)
}

// RemoveStale removes the regular files in dir whose name starts with prefix and whose modification
// time is more than age before now. It reports the number removed. A file that it cannot remove stays.
func RemoveStale(dir, prefix string, now time.Time, age time.Duration) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > age && os.Remove(filepath.Join(dir, e.Name())) == nil {
			n++
		}
	}
	return n
}
