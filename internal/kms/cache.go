package kms

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/atomicfile"
)

const (
	// KindKEK and KindTLS are the kinds of a cache entry.
	KindKEK = "kek"
	KindTLS = "tls"
	// States of a cache entry. A TLS key is pending until the nodes hold its pin. A KEK is retiring from its promote until its retire.
	StateActive   = "active"
	StateRetired  = "retired"
	StatePending  = "pending"
	StateRetiring = "retiring"
	// TLSSection is the section of the remote name of a TLS key.
	TLSSection = "kmsd-tls"

	maxCacheField = 128
)

var (
	namePartRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
)

// CacheEntry names one key in the secret manager. It holds public data only.
type CacheEntry struct {
	Kind    string // KindKEK or KindTLS
	Cluster string // the cluster of a KEK, and "-" for a TLS key
	KeyID   string
	State   string // StateActive or StateRetired
	Name    string // <item>/<section>/<UTC>
}

// KEKSection returns the section of the remote name of a KEK of cluster.
func KEKSection(cluster string) string { return cluster + "-kek" }

// RemoteName returns <item>/<section>/<utc>, the three-part name of a key in the secret manager. The item is one word with no
// slash and no white space.
func RemoteName(item, section, utc string) (string, error) {
	for _, part := range []string{item, section, utc} {
		if !namePartRE.MatchString(part) {
			return "", errors.New("a remote name part is empty, or holds a slash, white space or a character outside A-Za-z0-9._-")
		}
	}
	if !ValidKeyID(utc) {
		return "", errors.New("the last part of a remote name is a UTC time yyyymmddThhmmssZ")
	}
	return item + "/" + section + "/" + utc, nil
}

func (e CacheEntry) validate() error {
	for _, f := range []string{e.Kind, e.Cluster, e.KeyID, e.State, e.Name} {
		if f == "" || len(f) > maxCacheField || strings.ContainsAny(f, " \t\r\n:") {
			return errors.New("a cache field is empty, too long or holds white space or a colon")
		}
		if strings.Contains(f, KEKPrefix) || strings.Contains(f, TLSPrefix) {
			return errors.New("a cache field holds a key prefix")
		}
	}
	switch e.Kind {
	case KindKEK:
		if !ValidCluster(e.Cluster) {
			return errors.New("invalid cluster in a cache entry")
		}
	case KindTLS:
		if e.Cluster != "-" {
			return errors.New("a TLS cache entry has the cluster -")
		}
	default:
		return errors.New("unknown kind in a cache entry")
	}
	if !ValidKeyID(e.KeyID) {
		return errors.New("invalid key_id in a cache entry")
	}
	switch {
	case e.State == StateActive || e.State == StateRetired:
	case e.State == StatePending && e.Kind == KindTLS:
	case e.State == StateRetiring && e.Kind == KindKEK:
	default:
		return errors.New("unknown state in a cache entry")
	}
	if !nameRE.MatchString(e.Name) {
		return errors.New("a cache name has no three parts")
	}
	parts := strings.Split(e.Name, "/")
	section := TLSSection
	if e.Kind == KindKEK {
		section = KEKSection(e.Cluster)
	}
	if parts[1] != section || parts[2] != e.KeyID {
		return errors.New("a cache name does not match its section and key_id")
	}
	return nil
}

// LoadCache reads the cache file: one line for each key, "<kind> <cluster> <key_id> <state> <name>". A missing file is an empty
// cache. A line that holds more than these five fields, or a field that could hold key bytes, is an error.
func LoadCache(path string) ([]CacheEntry, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the key cache: %w", err)
	}
	var out []CacheEntry
	seen := map[string]bool{}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, " ")
		if len(f) != 5 {
			return nil, fmt.Errorf("key cache line %d: want 5 fields", i+1)
		}
		e := CacheEntry{Kind: f[0], Cluster: f[1], KeyID: f[2], State: f[3], Name: f[4]}
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("key cache line %d: %w", i+1, err)
		}
		if k := e.Kind + e.Cluster + e.KeyID; seen[k] {
			return nil, fmt.Errorf("key cache line %d: duplicate key_id", i+1)
		} else {
			seen[k] = true
		}
		out = append(out, e)
	}
	return out, nil
}

// SaveCache writes the cache file, sorted, through a rename. It refuses an entry that could hold key bytes.
func SaveCache(path string, e []CacheEntry) error {
	sorted := append([]CacheEntry(nil), e...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Cluster != b.Cluster {
			return a.Cluster < b.Cluster
		}
		return a.KeyID < b.KeyID
	})
	var buf bytes.Buffer
	for _, x := range sorted {
		if err := x.validate(); err != nil {
			return fmt.Errorf("refuse to save the key cache: %w", err)
		}
		fmt.Fprintf(&buf, "%s %s %s %s %s\n", x.Kind, x.Cluster, x.KeyID, x.State, x.Name)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create the key cache directory: %w", err)
	}
	return atomicfile.Write(path, buf.Bytes(), 0o644)
}
