package kms

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

const (
	keyIDLayout = "20060102T150405Z"
	ctlLimit    = 256 << 10
	ctlTimeout  = 150 * time.Second
)

// Config holds the settings of a Daemon.
type Config struct {
	// Listen is the address of the mTLS listener, for example 127.0.0.1:17447.
	Listen string
	// Socket is the path of the control socket. It stays under 104 bytes on macOS.
	Socket       string
	BindingsPath string
	CachePath    string
	// Item is POC_KMS_ITEM, the first part of each remote name.
	Item    string
	Secrets Secrets
	Log     *slog.Logger
	Metrics *Metrics
	Now     func() time.Time
}

// Daemon holds the ring, the bindings and the cache, and serves the control socket and the mTLS listener.
type Daemon struct {
	cfg      Config
	ring     KeyRing
	bindings *Bindings
	server   *Server

	// opMu serializes the commands that change keys. mu guards the cache, the listener and the bindings, and is never held across a
	// secret command. certMu guards the serving certificate, so a handshake never waits for a control command.
	opMu     sync.Mutex
	mu       sync.Mutex
	cache    []CacheEntry
	listener net.Listener
	httpSrv  *http.Server
	certMu   sync.Mutex
	cert     *tls.Certificate
	certID   string
}

// CtlRequest is a command of the control socket. Fields that a command does not use stay empty.
type CtlRequest struct {
	Cmd      string   `json:"cmd"`
	Cluster  string   `json:"cluster,omitempty"`
	CA       string   `json:"ca,omitempty"`
	KeyID    string   `json:"key_id,omitempty"`
	Clusters []string `json:"clusters,omitempty"`
}

// ClusterStatus is the state of one cluster in a status answer.
type ClusterStatus struct {
	State    string   `json:"state"` // active or no_kek
	KeyID    string   `json:"key_id,omitempty"`
	Held     int      `json:"held"`
	Retired  int      `json:"retired"`
	Retiring []string `json:"retiring,omitempty"` // key_ids that a promote replaced and no retire has removed
	Bound    bool     `json:"bound"`
	CASHA256 string   `json:"ca_sha256,omitempty"`
}

// CtlResponse is the answer of the control socket. It holds public data only.
type CtlResponse struct {
	OK           bool                     `json:"ok"`
	Error        string                   `json:"error,omitempty"`
	KeyID        string                   `json:"key_id,omitempty"`
	Name         string                   `json:"name,omitempty"`
	Active       *bool                    `json:"active,omitempty"`
	Serving      *bool                    `json:"serving,omitempty"`
	Listen       string                   `json:"listen,omitempty"`
	TLSPin       string                   `json:"tls_pin,omitempty"`
	TLSPinNext   string                   `json:"tls_pin_next,omitempty"`
	TLSKeyID     string                   `json:"tls_key_id,omitempty"`
	TLSKeyIDNext string                   `json:"tls_key_id_next,omitempty"`
	TLSStale     []string                 `json:"tls_stale_key_ids,omitempty"`
	CanWrite     *bool                    `json:"can_write,omitempty"`
	Clusters     map[string]ClusterStatus `json:"clusters,omitempty"`
}

// NewDaemon returns a Daemon with the keys of ring. It loads the bindings and the cache.
func NewDaemon(cfg Config, ring KeyRing) (*Daemon, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	b := NewBindings()
	if cfg.BindingsPath != "" {
		if err := b.Load(cfg.BindingsPath); err != nil {
			return nil, err
		}
	}
	var cache []CacheEntry
	if cfg.CachePath != "" {
		var err error
		if cache, err = LoadCache(cfg.CachePath); err != nil {
			return nil, err
		}
	}
	for _, e := range cache {
		held := true
		switch {
		case e.Kind == KindKEK && (e.State == StateActive || e.State == StateRetiring):
			held = ring.Holds(e.Cluster, e.KeyID)
		case e.Kind == KindTLS && e.State == StateActive:
			_, held = ring.TLSKey(e.KeyID)
		}
		if !held {
			return nil, fmt.Errorf("the key cache names %s, but kmsd did not receive that key at start", e.Name)
		}
	}
	changed := false
	for i := range cache {
		if e := &cache[i]; e.Kind == KindKEK && e.State == StateActive && e.KeyID != ring.Active(e.Cluster) {
			e.State = StateRetiring
			changed = true
		}
	}
	if changed && cfg.CachePath != "" {
		if err := SaveCache(cfg.CachePath, cache); err != nil {
			return nil, fmt.Errorf("the key cache did not save the retiring keys: %w", err)
		}
	}
	d := &Daemon{cfg: cfg, ring: ring, bindings: b, cache: cache}
	d.server = &Server{Ring: ring, Bindings: b, Metrics: cfg.Metrics, Log: cfg.Log, Now: cfg.Now, ServerCert: d.serverCert}
	return d, nil
}

// Server returns the mTLS server of the daemon.
func (d *Daemon) Server() *Server { return d.server }

// Ring returns the key ring.
func (d *Daemon) Ring() KeyRing { return d.ring }

func (d *Daemon) serverCert() (*tls.Certificate, error) {
	d.certMu.Lock()
	defer d.certMu.Unlock()
	id, _, ok := d.ring.TLS()
	if !ok {
		return nil, errors.New("no TLS key")
	}
	if d.cert != nil && d.certID == id {
		return d.cert, nil
	}
	ec, _ := d.ring.TLSKey(id)
	cert, err := SelfSigned(ec, d.cfg.Now())
	if err != nil {
		return nil, err
	}
	d.cert, d.certID = &cert, id
	return d.cert, nil
}

// maxIDLocked returns the highest key_id that the ring or the cache has seen for a kind and cluster, retired keys included.
func (d *Daemon) maxIDLocked(kind, cluster string) string {
	max := d.ring.MaxKeyID(cluster)
	if kind == KindTLS {
		max = d.ring.MaxTLSKeyID()
	}
	for _, e := range d.cache {
		if e.Kind == kind && e.Cluster == cluster && e.KeyID > max {
			max = e.KeyID
		}
	}
	return max
}

func (d *Daemon) newKeyID(max string) string {
	t := d.cfg.Now().UTC().Truncate(time.Second)
	id := t.Format(keyIDLayout)
	if id > max {
		return id
	}
	m, err := time.Parse(keyIDLayout, max)
	if err != nil {
		m = t
	}
	return m.Add(time.Second).Format(keyIDLayout)
}

func pin(b bool) *bool { return &b }

func fail(format string, args ...any) CtlResponse {
	return CtlResponse{Error: fmt.Sprintf(format, args...)}
}

// Handle runs one control command. The answer holds public data only. A command that changes keys runs alone, and none of them
// holds the state lock while a secret command runs, so status and the TLS handshakes of the nodes never wait for one.
func (d *Daemon) Handle(ctx context.Context, req CtlRequest) CtlResponse {
	switch req.Cmd {
	case "status":
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.statusLocked(req)
	case "bind":
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.bindLocked(req)
	case "create-kek", "new-kek", "create-tls", "promote", "retire", "retire-tls", "activate-tls":
	default:
		return fail("unknown command")
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	switch req.Cmd {
	case "create-kek":
		return d.createKEK(ctx, req, false)
	case "new-kek":
		return d.createKEK(ctx, req, true)
	case "create-tls":
		return d.createTLS(ctx)
	case "promote":
		return d.promote(req)
	case "retire":
		return d.retire(req)
	case "activate-tls":
		return d.activateTLS(req)
	default:
		return d.retireTLS(req)
	}
}

func (d *Daemon) statusLocked(req CtlRequest) CtlResponse {
	resp := CtlResponse{OK: true, Clusters: map[string]ClusterStatus{}, Listen: d.cfg.Listen}
	counts := d.ring.Counts()
	bound := d.bindings.Clusters()
	names := append(append(d.ring.Clusters(), bound...), req.Clusters...)
	for _, name := range names {
		if !ValidCluster(name) {
			continue
		}
		st := ClusterStatus{State: "no_kek", Bound: slices.Contains(bound, name), CASHA256: d.bindings.Fingerprint(name)}
		if id := d.ring.Active(name); id != "" {
			st.State, st.KeyID = StateActive, id
		}
		st.Held, st.Retired = counts[name].Held, counts[name].Retired
		for _, e := range d.cache {
			if e.Kind == KindKEK && e.Cluster == name && e.State == StateRetiring {
				st.Retiring = append(st.Retiring, e.KeyID)
			}
		}
		slices.Sort(st.Retiring)
		resp.Clusters[name] = st
	}
	resp.Serving = pin(d.listener != nil)
	resp.CanWrite = pin(d.cfg.Secrets != nil)
	if id, key, ok := d.ring.TLS(); ok {
		resp.TLSPin, _ = Pin(key.Public())
		resp.TLSKeyID = id
	}
	ids, active := d.ring.TLSKeys()
	if len(ids) > 0 && ids[len(ids)-1] != active {
		if k, ok := d.ring.TLSKey(ids[len(ids)-1]); ok {
			resp.TLSPinNext, _ = Pin(&k.PublicKey)
			resp.TLSKeyIDNext = ids[len(ids)-1]
		}
	}
	for _, id := range ids {
		if id != active && id != resp.TLSKeyIDNext {
			resp.TLSStale = append(resp.TLSStale, id)
		}
	}
	return resp
}

func (d *Daemon) bindLocked(req CtlRequest) CtlResponse {
	old := d.bindings.Fingerprint(req.Cluster)
	if err := d.bindings.Bind(req.Cluster, req.CA); err != nil {
		return fail("bind: %v", err)
	}
	if d.cfg.BindingsPath != "" {
		if err := d.bindings.Save(d.cfg.BindingsPath); err != nil {
			return fail("bind: %v", err)
		}
	}
	d.cfg.Log.Info("kmsd bound a cluster", "cluster", req.Cluster, "ca_sha256", d.bindings.Fingerprint(req.Cluster), "replaced_ca_sha256", old)
	return CtlResponse{OK: true}
}

func (d *Daemon) cacheLocked() error {
	if d.cfg.CachePath == "" {
		return nil
	}
	return SaveCache(d.cfg.CachePath, d.cache)
}

func (d *Daemon) addCacheLocked(e CacheEntry) error {
	d.cache = append(d.cache, e)
	if err := d.cacheLocked(); err != nil {
		d.cache = d.cache[:len(d.cache)-1]
		return err
	}
	return nil
}

// setStateLocked sets the state of a cache entry and saves the cache. It reports whether the entry exists.
func (d *Daemon) setStateLocked(kind, cluster, keyID, state string) (bool, error) {
	for i := range d.cache {
		e := &d.cache[i]
		if e.Kind == kind && e.Cluster == cluster && e.KeyID == keyID {
			old := e.State
			e.State = state
			if err := d.cacheLocked(); err != nil {
				e.State = old
				return true, err
			}
			return true, nil
		}
	}
	return false, nil
}

func (d *Daemon) needSecrets() error {
	if d.cfg.Secrets == nil || d.cfg.Item == "" {
		return errors.New("POC_KMS_ITEM or the secret commands are not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	return nil
}

// createTLS makes a TLS key and stores it. The first key is active. Each later key is pending in the cache and waits in the ring for
// the next start, and activate-tls makes it active after the nodes hold its pin. Pending keys that an earlier run left are retired.
func (d *Daemon) createTLS(ctx context.Context) CtlResponse {
	d.mu.Lock()
	if err := d.needSecrets(); err != nil {
		d.mu.Unlock()
		return fail("%v", err)
	}
	_, _, first := d.ring.TLS()
	first = !first
	id := d.newKeyID(d.maxIDLocked(KindTLS, "-"))
	name, err := RemoteName(d.cfg.Item, TLSSection, id)
	d.mu.Unlock()
	if err != nil {
		return fail("create-tls: %v", err)
	}
	key, err := GenerateTLS()
	if err != nil {
		return fail("create-tls: %v", err)
	}
	line, err := FormatTLSLine(id, key)
	if err != nil {
		return fail("create-tls: %v", err)
	}
	defer clear(line)
	if err := storeAndCheck(ctx, d.cfg.Secrets, name, line); err != nil {
		return fail("create-tls: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ring.AddTLS(id, key); err != nil {
		return fail("create-tls: %v", err)
	}
	for i := range d.cache {
		if e := &d.cache[i]; e.Kind == KindTLS && e.State == StatePending {
			e.State = StateRetired
		}
	}
	state := StatePending
	if first {
		state = StateActive
	}
	if err := d.addCacheLocked(CacheEntry{Kind: KindTLS, Cluster: "-", KeyID: id, State: state, Name: name}); err != nil {
		return fail("create-tls: the key is stored at %s, but the cache did not save: %v", name, err)
	}
	d.cfg.Log.Info("kmsd made a TLS key", "key_id", id, "name", name, "state", state)
	return CtlResponse{OK: true, KeyID: id, Name: name}
}

func (d *Daemon) activateTLS(req CtlRequest) CtlResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.ring.TLSKey(req.KeyID); !ok {
		return fail("activate-tls: kmsd holds no TLS key %s", req.KeyID)
	}
	for _, e := range d.cache {
		if e.Kind == KindTLS && e.KeyID == req.KeyID && e.State == StatePending {
			if _, err := d.setStateLocked(KindTLS, "-", req.KeyID, StateActive); err != nil {
				return fail("activate-tls: the cache did not save: %v", err)
			}
			d.cfg.Log.Info("kmsd activated a TLS key", "key_id", req.KeyID)
			return CtlResponse{OK: true, KeyID: req.KeyID}
		}
	}
	return fail("activate-tls: TLS key %s is not pending", req.KeyID)
}

func (d *Daemon) createKEK(ctx context.Context, req CtlRequest, rotate bool) CtlResponse {
	if !ValidCluster(req.Cluster) {
		return fail("invalid cluster name")
	}
	d.mu.Lock()
	if err := d.needSecrets(); err != nil {
		d.mu.Unlock()
		return fail("%v", err)
	}
	known := d.ring.MaxKeyID(req.Cluster) != ""
	for _, e := range d.cache {
		if e.Kind == KindKEK && e.Cluster == req.Cluster && e.State != StateRetired {
			known = true
		}
	}
	active, newest := d.ring.Active(req.Cluster), d.ring.Newest(req.Cluster)
	_, _, haveTLS := d.ring.TLS()
	d.mu.Unlock()
	switch {
	case !rotate && known:
		return fail("cluster %s has a KEK already. Rotate it with: mise run kms:rotate-kek -- --cluster %s", req.Cluster, req.Cluster)
	case rotate && active == "":
		return fail("cluster %s has no active KEK. Make one with: mise run kms:create-kek -- --cluster %s", req.Cluster, req.Cluster)
	case rotate && newest != active:
		return fail("cluster %s holds a KEK that no promote made active. Run: mise run kmsd -- ctl promote --cluster %s --key-id %s", req.Cluster, req.Cluster, newest)
	}
	if !haveTLS {
		if resp := d.createTLS(ctx); !resp.OK {
			return resp
		}
	}
	d.mu.Lock()
	id := d.newKeyID(d.maxIDLocked(KindKEK, req.Cluster))
	name, err := RemoteName(d.cfg.Item, KEKSection(req.Cluster), id)
	d.mu.Unlock()
	if err != nil {
		return fail("create-kek: %v", err)
	}
	key, err := GenerateKEK()
	if err != nil {
		return fail("create-kek: %v", err)
	}
	defer clear(key)
	line := FormatKEKLine(req.Cluster, id, key)
	defer clear(line)
	if err := storeAndCheck(ctx, d.cfg.Secrets, name, line); err != nil {
		return fail("create-kek: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ring.AddKEK(req.Cluster, id, key); err != nil {
		return fail("create-kek: %v", err)
	}
	if err := d.addCacheLocked(CacheEntry{Kind: KindKEK, Cluster: req.Cluster, KeyID: id, State: StateActive, Name: name}); err != nil {
		return fail("create-kek: the key is stored at %s, but the cache did not save: %v", name, err)
	}
	isActive := d.ring.Active(req.Cluster) == id
	d.cfg.Log.Info("kmsd made a KEK", "cluster", req.Cluster, "key_id", id, "name", name, "active", isActive)
	if err := d.ensureListenerLocked(); err != nil {
		return CtlResponse{OK: false, KeyID: id, Name: name, Active: &isActive, Error: fmt.Sprintf("the KEK is made, but the listener did not open: %v", err)}
	}
	return CtlResponse{OK: true, KeyID: id, Name: name, Active: &isActive}
}

// promote makes keyID active. The key that it replaces is retiring in the cache until retire, so a restart or a later rotation finishes it.
func (d *Daemon) promote(req CtlRequest) CtlResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.ring.Active(req.Cluster)
	if err := d.ring.Promote(req.Cluster, req.KeyID); err != nil {
		return fail("promote: %v", err)
	}
	if old != "" {
		if _, err := d.setStateLocked(KindKEK, req.Cluster, old, StateRetiring); err != nil {
			if rerr := d.ring.Restore(req.Cluster, old); rerr != nil {
				return fail("promote: the cache did not save (%v) and the old key did not return: %v", err, rerr)
			}
			return fail("promote: the cache did not save, so key %s stays active: %v", old, err)
		}
	}
	d.cfg.Log.Info("kmsd promoted a key", "cluster", req.Cluster, "key_id", req.KeyID, "retiring", old)
	return CtlResponse{OK: true, KeyID: req.KeyID}
}

func (d *Daemon) retire(req CtlRequest) CtlResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	err := d.ring.Retire(req.Cluster, req.KeyID)
	if errors.Is(err, ErrUnknownKey) {
		for _, e := range d.cache {
			if e.Kind == KindKEK && e.Cluster == req.Cluster && e.KeyID == req.KeyID && e.State == StateRetiring {
				err = nil
			}
		}
	}
	if err != nil {
		return fail("retire: %v", err)
	}
	if _, err := d.setStateLocked(KindKEK, req.Cluster, req.KeyID, StateRetired); err != nil {
		return fail("retire: the key is retired in memory, but the cache did not save: %v", err)
	}
	d.cfg.Log.Info("kmsd retired a key", "cluster", req.Cluster, "key_id", req.KeyID)
	return CtlResponse{OK: true, KeyID: req.KeyID}
}

func (d *Daemon) retireTLS(req CtlRequest) CtlResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ring.RetireTLS(req.KeyID); err != nil {
		return fail("retire-tls: %v", err)
	}
	if _, err := d.setStateLocked(KindTLS, "-", req.KeyID, StateRetired); err != nil {
		return fail("retire-tls: the key is retired in memory, but the cache did not save: %v", err)
	}
	return CtlResponse{OK: true, KeyID: req.KeyID}
}

// ensureListenerLocked opens the mTLS listener when a TLS key exists and none listens yet.
func (d *Daemon) ensureListenerLocked() error {
	if d.listener != nil || d.cfg.Listen == "" {
		return nil
	}
	if _, _, ok := d.ring.TLS(); !ok {
		return nil
	}
	ln, err := net.Listen("tcp", d.cfg.Listen)
	if err != nil {
		return errors.New("listen failed: " + d.cfg.Listen + " is not free")
	}
	d.listener = tls.NewListener(ln, d.server.TLSConfig())
	d.httpSrv = d.server.Serve()
	go func(l net.Listener, s *http.Server) { _ = s.Serve(l) }(d.listener, d.httpSrv)
	d.cfg.Log.Info("kmsd serving", "addr", ln.Addr().String())
	return nil
}

// Addr returns the address of the mTLS listener, and "" while none listens.
func (d *Daemon) Addr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listener == nil {
		return ""
	}
	return d.listener.Addr().String()
}

// Run opens the control socket, opens the mTLS listener when a TLS key exists, and serves until ctx ends. It then zeroes the keys.
func (d *Daemon) Run(ctx context.Context) error {
	ln, err := listenSocket(d.cfg.Socket)
	if err != nil {
		return err
	}
	d.mu.Lock()
	err = d.ensureListenerLocked()
	d.mu.Unlock()
	if err != nil {
		_ = ln.Close()
		return err
	}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		close(done)
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			<-done
			break
		}
		go d.serveConn(ctx, conn)
	}
	d.mu.Lock()
	if d.httpSrv != nil {
		_ = d.httpSrv.Close()
	}
	d.mu.Unlock()
	_ = os.Remove(d.cfg.Socket)
	d.ring.Zero()
	return nil
}

func (d *Daemon) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ctlTimeout))
	line, err := bufio.NewReaderSize(io.LimitReader(conn, ctlLimit), 4096).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req CtlRequest
	dec := json.NewDecoder(bytesReader(line))
	dec.DisallowUnknownFields()
	resp := fail("invalid request")
	if dec.Decode(&req) == nil {
		resp = d.Handle(ctx, req)
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func listenSocket(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create the socket directory: %w", err)
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return nil, errors.New("another kmsd answers on the control socket " + path)
	}
	_ = os.Remove(path)
	// The socket is made in a private directory, set to mode 0600, and then moved into place, so no other user can connect in between.
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".sock")
	if err != nil {
		return nil, fmt.Errorf("create the socket directory: %w", err)
	}
	defer os.Remove(tmp)
	tmpSock := filepath.Join(tmp, "s")
	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		return nil, fmt.Errorf("listen on the control socket: %w", err)
	}
	if err := os.Chmod(tmpSock, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("set the mode of the control socket: %w", err)
	}
	if err := os.Rename(tmpSock, path); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("move the control socket into place: %w", err)
	}
	return ln, nil
}

// Ctl sends one command to a control socket and returns the answer.
func Ctl(ctx context.Context, socket string, req CtlRequest) (CtlResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return CtlResponse{}, fmt.Errorf("kmsd does not answer on %s", socket)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ctlTimeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return CtlResponse{}, errors.New("send the command failed")
	}
	var resp CtlResponse
	if err := json.NewDecoder(io.LimitReader(conn, ctlLimit)).Decode(&resp); err != nil {
		return CtlResponse{}, errors.New("read the answer failed")
	}
	return resp, nil
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
