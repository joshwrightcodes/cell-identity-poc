package clusterjwt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

const limitsVersion = 1

// limitsDoc is the content of the limits file.
type limitsDoc struct {
	Version int           `json:"version"`
	Sources []sourceState `json:"sources"`
}

// loadLimits reads the limits file. An absent file gives an empty map. A file that cannot be used gives an
// empty map and an error. Tokens stay as written: the bucket refills from At on its first use. An At in the
// future counts as now.
func loadLimits(path string, now time.Time) (map[netip.Addr]sourceState, error) {
	out := map[netip.Addr]sourceState{}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLimitsFileSize+1))
	if err != nil {
		return out, err
	}
	if len(data) > maxLimitsFileSize {
		return out, errors.New("limits file is too large")
	}
	var d limitsDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return out, fmt.Errorf("decode limits: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return out, errors.New("decode limits: trailing data")
	}
	if d.Version != limitsVersion {
		return out, fmt.Errorf("limits file version %d is not %d", d.Version, limitsVersion)
	}
	for _, s := range d.Sources {
		if !s.IP.IsValid() || s.Tokens != s.Tokens || s.Tokens < 0 || s.At.IsZero() {
			return map[netip.Addr]sourceState{}, fmt.Errorf("limits entry %q is not valid", s.IP)
		}
		s.IP = s.IP.WithZone("").Unmap()
		if s.IP.IsLoopback() || s.IP.IsUnspecified() {
			continue
		}
		if s.At.After(now) {
			s.At = now
		}
		out[s.IP] = s
	}
	return out, nil
}

// writeLimits writes the sources to path through a temporary file in the same directory.
func writeLimits(path string, s []sourceState) (err error) {
	if s == nil {
		s = []sourceState{}
	}
	data, err := json.Marshal(limitsDoc{Version: limitsVersion, Sources: s})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".limits-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
