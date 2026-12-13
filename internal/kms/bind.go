package kms

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/atomicfile"
)

const (
	nodeUserPrefix = "system:node:"
	nodeUserSuffix = "-control-plane"
	nodesGroup     = "system:nodes"
	bindingsDoc    = 1
)

// ErrDenied means that a client certificate does not authenticate. It never says why, so a caller learns nothing.
var ErrDenied = errors.New("client denied")

type binding struct {
	certs []*x509.Certificate
	pool  *x509.CertPool
}

// Bindings maps each bound cluster to its CA certificate. It holds public data only.
type Bindings struct {
	mu      sync.RWMutex
	entries map[string]binding
}

// NewBindings returns an empty set.
func NewBindings() *Bindings { return &Bindings{entries: map[string]binding{}} }

type bindingsFile struct {
	Version  int                    `json:"version"`
	Clusters map[string]clusterFile `json:"clusters"`
}

type clusterFile struct {
	CA string `json:"ca"`
}

func parseCA(caPEM []byte) (binding, error) {
	var b binding
	rest := caPEM
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			break
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return binding{}, errors.New("a binding holds CERTIFICATE blocks only")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return binding{}, errors.New("a binding certificate does not parse")
		}
		if !cert.IsCA || !cert.BasicConstraintsValid {
			return binding{}, errors.New("a binding certificate is no CA")
		}
		b.certs = append(b.certs, cert)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return binding{}, errors.New("a binding holds data beside CERTIFICATE blocks")
	}
	if len(b.certs) == 0 {
		return binding{}, errors.New("a binding needs a CA certificate")
	}
	b.pool = x509.NewCertPool()
	for _, c := range b.certs {
		b.pool.AddCert(c)
	}
	return b, nil
}

func (b binding) pemText() string {
	var out []byte
	for _, c := range b.certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out)
}

// Bind binds cluster to a CA certificate, or replaces its CA after a rebuild. caPEM holds CERTIFICATE blocks of CA
// certificates, and nothing else.
func (b *Bindings) Bind(cluster, caPEM string) error {
	if !ValidCluster(cluster) {
		return errors.New("invalid cluster name")
	}
	parsed, err := parseCA([]byte(caPEM))
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.entries[cluster] = parsed
	b.mu.Unlock()
	return nil
}

// Fingerprint returns the SHA-256 of the CA certificates of a cluster, as hex, and "" for a cluster that is not bound.
func (b *Bindings) Fingerprint(cluster string) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	e, ok := b.entries[cluster]
	if !ok {
		return ""
	}
	h := sha256.New()
	for _, c := range e.certs {
		h.Write(c.Raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Clusters returns the bound cluster names, sorted.
func (b *Bindings) Clusters() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(b.entries))
	for name := range b.entries {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Save writes the bindings as JSON through a rename. The file is public data.
func (b *Bindings) Save(path string) error {
	b.mu.RLock()
	doc := bindingsFile{Version: bindingsDoc, Clusters: map[string]clusterFile{}}
	for name, e := range b.entries {
		doc.Clusters[name] = clusterFile{CA: e.pemText()}
	}
	b.mu.RUnlock()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return errors.New("marshal the bindings failed")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create the bindings directory: %w", err)
	}
	return atomicfile.Write(path, append(data, '\n'), 0o644)
}

// Load replaces the bindings with the file. A missing file leaves the set empty. The decode is strict.
func (b *Bindings) Load(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the bindings: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc bindingsFile
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode the bindings: %w", err)
	}
	if doc.Version != bindingsDoc {
		return errors.New("the bindings file has an unknown version")
	}
	entries := map[string]binding{}
	for name, c := range doc.Clusters {
		if !ValidCluster(name) {
			return errors.New("the bindings file holds an invalid cluster name")
		}
		parsed, err := parseCA([]byte(c.CA))
		if err != nil {
			return fmt.Errorf("the binding of %s: %w", name, err)
		}
		entries[name] = parsed
	}
	b.mu.Lock()
	b.entries = entries
	b.mu.Unlock()
	return nil
}

// Authenticate returns the cluster of a client certificate chain. The leaf must have the subject
// system:node:<cluster>-control-plane in the group system:nodes, a client authentication usage, and a chain to the CA
// that the cluster is bound to. A chain to another CA, even one of a bound cluster, is denied.
func (b *Bindings) Authenticate(chain []*x509.Certificate, now time.Time) (string, error) {
	if len(chain) == 0 {
		return "", ErrDenied
	}
	leaf := chain[0]
	cn := leaf.Subject.CommonName
	if !strings.HasPrefix(cn, nodeUserPrefix) || !strings.HasSuffix(cn, nodeUserSuffix) {
		return "", ErrDenied
	}
	cluster := strings.TrimSuffix(strings.TrimPrefix(cn, nodeUserPrefix), nodeUserSuffix)
	if !ValidCluster(cluster) || !slices.Contains(leaf.Subject.Organization, nodesGroup) {
		return "", ErrDenied
	}
	b.mu.RLock()
	bound, ok := b.entries[cluster]
	b.mu.RUnlock()
	if !ok {
		return "", ErrDenied
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: bound.pool, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return "", ErrDenied
	}
	return cluster, nil
}
