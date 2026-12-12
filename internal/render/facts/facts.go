// Package facts serves the live facts that a config render reads, and records each one in a lock.
//
// A render never runs a command or opens a connection itself. It asks for a fact by name, and only the
// names of Kinds below exist. A Recorder fetches each name once per render, in parallel with other
// names, through a Source: Live (the cluster and the Mac), Fixture (a JSON file, for the tests) or
// Replay (an earlier lock, so a render repeats byte for byte). Every value lands in the Lock that the
// render writes next to its bundles.
//
// Security facts (roots, keys, image pins) are gated: Gate fails when one differs from the previous
// lock, unless the operator accepts the change by name, as MGMT_KEY_ACCEPT_CHANGE=1 does for the
// signing key of mgmtd today.
package facts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Class says whether a change of a fact needs an operator decision.
type Class string

const (
	// Info facts (addresses, live cells) are recorded but may change between renders.
	Info Class = "info"
	// Security facts (keys, roots, image pins) must match the previous lock unless accepted.
	Security Class = "security"
)

// Shape is the JSON shape that a fact value must have.
type Shape string

const (
	ShapeString    Shape = "string"
	ShapeStrings   Shape = "strings"
	ShapeStringMap Shape = "string-map"
	// ShapeJSON is any JSON value. Objects are written with sorted keys.
	ShapeJSON Shape = "json"
)

// Kind is one allowed family of fact names: a fixed prefix and, for most, one argument.
type Kind struct {
	// Prefix is the name, or the part before "/" for a kind with an argument.
	Prefix string
	// Arg matches the argument after "/". Nil means the kind takes no argument.
	Arg   *regexp.Regexp
	Class Class
	Shape Shape
	Doc   string
}

var (
	clusterArg = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	repoArg    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	envArg     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	// peerArg is <cluster>/<trust domain>: the trust bundle of the SPIRE server of the cluster, checked
	// against the trust domain.
	peerArg = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?/[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

// Kinds lists every fact that a render may read. A name outside this list is refused, so the config
// cannot reach anything that this file does not name. Each kind has one reader in live.go.
var Kinds = []Kind{
	{Prefix: "cluster", Arg: clusterArg, Class: Info, Shape: ShapeStringMap,
		Doc: "the facts.env values of a cluster: POD_CIDR, SERVICE_CIDR, NODE_IPS, API_SERVER_IPS, API_SERVER_PORT, API_SERVICE_IP, DNS_SERVICE_IP"},
	{Prefix: "live-cells", Class: Info, Shape: ShapeStrings,
		Doc: "the clusters of the catalog that exist now (live_cells in components/lib/live-cells.sh)"},
	{Prefix: "kind-clusters", Class: Info, Shape: ShapeStrings,
		Doc: "every kind cluster (kind_clusters in components/lib/live-cells.sh)"},
	{Prefix: "hostsvc-cluster", Arg: clusterArg, Class: Info, Shape: ShapeJSON,
		Doc: "the host service facts of a cluster, with its node address (mise run hostsvc -- facts --cluster)"},
	{Prefix: "registry", Class: Info, Shape: ShapeJSON,
		Doc: "the registry mirror: address and port (mise run hostsvc -- facts --registry)"},
	{Prefix: "hostsvc-address", Arg: clusterArg, Class: Info, Shape: ShapeString,
		Doc: "the address of host.docker.internal in the node of a cluster (hostsvc_address in components/lib/hostsvc-pin.sh)"},
	{Prefix: "hostsvc-pin", Class: Security, Shape: ShapeStringMap,
		Doc: "the certificate that the host service presents: pem and sha256 (hostsvc_pin_configmap in components/lib/hostsvc-pin.sh)"},
	{Prefix: "api-resources", Arg: clusterArg, Class: Info, Shape: ShapeJSON,
		Doc: "the API resources of a cluster: plural, group, namespaced and kind (kubectl api-resources)"},
	{Prefix: "spire-server-exists", Arg: clusterArg, Class: Info, Shape: ShapeStrings,
		Doc: "the StatefulSet spire-server of a cluster, or nothing when it does not exist"},
	{Prefix: "mgmt-signing-pub", Class: Security, Shape: ShapeString,
		Doc: "the public signing key of mgmtd (mgmt_signing_pub in components/lib/mgmt-key.sh)"},
	{Prefix: "mgmt-signing-next-pub", Class: Security, Shape: ShapeString,
		Doc: "the staged next signing key of mgmtd, or an empty string (mgmt_signing_next_pub in components/lib/mgmt-key.sh)"},
	{Prefix: "approvers-pin", Arg: envArg, Class: Security, Shape: ShapeString,
		Doc: "the approver directory that celld pins for an env, or an empty string (mgmt_approvers_pin in components/lib/mgmt-key.sh)"},
	{Prefix: "operator-keys", Arg: clusterArg, Class: Security, Shape: ShapeStrings,
		Doc: "the operator keys that a cluster pins, through the pins envd, gateway and server (operator_pub_keys in components/lib/operator-key.sh)"},
	{Prefix: "operator-keys-mgmtd", Arg: clusterArg, Class: Security, Shape: ShapeStrings,
		Doc: "the operator keys that mgmtd pins (operator_pub_keys <cluster> mgmtd)"},
	{Prefix: "operator-pub", Class: Security, Shape: ShapeJSON,
		Doc: "ConfigMap mgmt-system/operator-pub of management, or null when it is absent (operator_pub_cm)"},
	{Prefix: "peer-root", Arg: peerArg, Class: Security, Shape: ShapeString,
		Doc: "the checked trust bundle of the SPIRE server of a cluster, as PEM (peer_root_pem in components/lib/peer-root.sh)"},
	{Prefix: "image", Arg: repoArg, Class: Security, Shape: ShapeString,
		Doc: "a ko image of build/images.env, pinned by digest (ko_image in scripts/ko-image.sh)"},
	{Prefix: "binary-sha256", Arg: repoArg, Class: Security, Shape: ShapeString,
		Doc: "the SHA-256 of /ko-app/<repo> in the ko image of repo (ko_binary_sha256 in scripts/ko-image.sh)"},
	{Prefix: "bundle-objects", Arg: clusterArg, Class: Info, Shape: ShapeJSON,
		Doc: "a summary of each object in build/<cluster>/bundles/*/manifests.yaml, the bundles of the last hydrate: bundle, apiVersion, kind, ns, the harness label, and group, kind, plural and scope of a CRD (AGENT_BUNDLES names another directory, as in components/argocd-agent/render.sh)"},
	{Prefix: "keytest", Arg: clusterArg, Class: Info, Shape: ShapeStrings,
		Doc: "traces of the M2 key rotation test on the node of a cell (keytest_leftover in scripts/gate-traces.sh); a render refuses any"},
}

// Lookup returns the kind of name, or an error for a name that no kind allows.
func Lookup(name string) (Kind, error) {
	prefix, arg, hasArg := strings.Cut(name, "/")
	for _, k := range Kinds {
		if k.Prefix != prefix {
			continue
		}
		switch {
		case k.Arg == nil && !hasArg:
			return k, nil
		case k.Arg != nil && hasArg && k.Arg.MatchString(arg):
			return k, nil
		}
		return Kind{}, fmt.Errorf("fact %q: bad argument for %s", name, prefix)
	}
	return Kind{}, fmt.Errorf("fact %q: no such fact", name)
}

// Source fetches the value of one allowed fact.
type Source interface {
	Fetch(ctx context.Context, name string) (json.RawMessage, error)
}

// Entry is one fact of a lock.
type Entry struct {
	Class  Class           `json:"class"`
	Value  json.RawMessage `json:"value"`
	SHA256 string          `json:"sha256"`
}

// Lock holds every fact that one render read, by name.
type Lock struct {
	Version int              `json:"version"`
	Facts   map[string]Entry `json:"facts"`
}

// Digest is the SHA-256 of the canonical encoding of the lock. A signed set can carry it, so that a
// reviewer sees which facts a bundle came from.
func (l Lock) Digest() string {
	data, _ := l.Marshal()
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Marshal encodes the lock with sorted names and compact values, so the same facts give the same bytes.
func (l Lock) Marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{\n  \"version\": 1,\n  \"facts\": {")
	for i, name := range slices.Sorted(maps.Keys(l.Facts)) {
		e := l.Facts[name]
		if i > 0 {
			b.WriteString(",")
		}
		n, _ := json.Marshal(name)
		fmt.Fprintf(&b, "\n    %s: {\"class\": %q, \"sha256\": %q, \"value\": %s}", n, e.Class, e.SHA256, e.Value)
	}
	b.WriteString("\n  }\n}\n")
	return b.Bytes(), nil
}

// ReadLock reads a lock file.
func ReadLock(path string) (Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Lock{}, err
	}
	var l Lock
	if err := json.Unmarshal(data, &l); err != nil {
		return Lock{}, fmt.Errorf("lock %s: %w", path, err)
	}
	return l, nil
}

// Recorder fetches each fact once, checks its name and shape, and records it.
type Recorder struct {
	src     Source
	mu      sync.Mutex
	pending map[string]*call
	lock    Lock
}

type call struct {
	done  chan struct{}
	value json.RawMessage
	err   error
}

// NewRecorder returns a Recorder over src.
func NewRecorder(src Source) *Recorder {
	return &Recorder{src: src, pending: map[string]*call{}, lock: Lock{Version: 1, Facts: map[string]Entry{}}}
}

// Get returns the value of name. Concurrent calls for one name share one fetch.
func (r *Recorder) Get(ctx context.Context, name string) (json.RawMessage, error) {
	kind, err := Lookup(name)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if c, ok := r.pending[name]; ok {
		r.mu.Unlock()
		<-c.done
		return c.value, c.err
	}
	c := &call{done: make(chan struct{})}
	r.pending[name] = c
	r.mu.Unlock()

	c.value, c.err = r.fetch(ctx, name, kind)
	close(c.done)
	return c.value, c.err
}

// GetAll fetches names in parallel and returns their values by name.
func (r *Recorder) GetAll(ctx context.Context, names []string) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(names))
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	for i, n := range names {
		wg.Go(func() {
			v, err := r.Get(ctx, n)
			if err != nil {
				errs[i] = err
				return
			}
			mu.Lock()
			out[n] = v
			mu.Unlock()
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

func (r *Recorder) fetch(ctx context.Context, name string, kind Kind) (json.RawMessage, error) {
	raw, err := r.src.Fetch(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("fact %s: %w", name, err)
	}
	value, err := canonical(raw, kind.Shape)
	if err != nil {
		return nil, fmt.Errorf("fact %s: %w", name, err)
	}
	sum := sha256.Sum256(value)
	r.mu.Lock()
	r.lock.Facts[name] = Entry{Class: kind.Class, Value: value, SHA256: hex.EncodeToString(sum[:])}
	r.mu.Unlock()
	return value, nil
}

// canonical checks raw against shape and returns its compact encoding with sorted keys.
func canonical(raw json.RawMessage, shape Shape) (json.RawMessage, error) {
	var v any
	switch shape {
	case ShapeString:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("want a string: %w", err)
		}
		v = s
	case ShapeStrings:
		var s []string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("want a list of strings: %w", err)
		}
		if s == nil {
			s = []string{}
		}
		v = s
	case ShapeStringMap:
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("want an object of strings: %w", err)
		}
		v = m
	case ShapeJSON:
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("want JSON: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown shape %q", shape)
	}
	return json.Marshal(v) // encoding/json sorts map keys
}

// Lock returns a copy of the facts recorded so far.
func (r *Recorder) Lock() Lock {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Lock{Version: 1, Facts: maps.Clone(r.lock.Facts)}
}

// Gate compares the security facts of next with prev. A fact that prev holds and next changes fails,
// unless its name is in accept. A fact that prev lacks is new, and passes: the first render pins it.
func Gate(prev, next Lock, accept []string) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(next.Facts)) {
		e := next.Facts[name]
		old, ok := prev.Facts[name]
		if e.Class != Security || !ok || old.SHA256 == e.SHA256 || slices.Contains(accept, name) {
			continue
		}
		errs = append(errs, fmt.Errorf("security fact %s changed since the last render (%s, now %s): check the change, then render again with --accept %s",
			name, old.Value, e.Value, name))
	}
	return errors.Join(errs...)
}

// Fixture serves facts from a JSON object of name to value.
type Fixture map[string]json.RawMessage

// ReadFixture reads a fixture file.
func ReadFixture(path string) (Fixture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("fixture %s: %w", path, err)
	}
	return f, nil
}

// Fetch returns the fixture value of name.
func (f Fixture) Fetch(_ context.Context, name string) (json.RawMessage, error) {
	v, ok := f[name]
	if !ok {
		return nil, errors.New("not in the fixture")
	}
	return v, nil
}

// Replay serves facts from an earlier lock only, so a render reads nothing live.
type Replay Lock

// Fetch returns the locked value of name.
func (r Replay) Fetch(_ context.Context, name string) (json.RawMessage, error) {
	e, ok := r.Facts[name]
	if !ok {
		return nil, errors.New("not in the lock, so a replay cannot serve it: render live once")
	}
	return e.Value, nil
}
