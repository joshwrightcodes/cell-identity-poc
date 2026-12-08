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
	ctlTimeout  = 90 * time.Second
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

	mu       sync.Mutex
	cache    []CacheEntry
	listener net.Listener
	httpSrv  *http.Server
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
	State   string `json:"state"` // active or no_kek
	KeyID   string `json:"key_id,omitempty"`
	Held    int    `json:"held"`
	Retired int    `json:"retired"`
	Bound   bool   `json:"bound"`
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
	d := &Daemon{cfg: cfg, ring: ring, bindings: b, cache: cache}
	d.server = &Server{Ring: ring, Bindings: b, Metrics: cfg.Metrics, Log: cfg.Log, Now: cfg.Now, ServerCert: d.serverCert}
	return d, nil
}

// Server returns the mTLS server of the daemon.
func (d *Daemon) Server() *Server { return d.server }

// Ring returns the key ring.
func (d *Daemon) Ring() KeyRing { return d.ring }

func (d *Daemon) serverCert() (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.certLocked()
}

func (d *Daemon) certLocked() (*tls.Certificate, error) {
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

func (d *Daemon) newKeyID(max string) string {
	t := d.cfg.Now().UTC().Truncate(time.Second)
	id := t.Format(keyIDLayout)
	for id <= max {
		t = t.Add(time.Second)
		id = t.Format(keyIDLayout)
	}
	return id
}

func pin(b bool) *bool { return &b }

func fail(format string, args ...any) CtlResponse {
	return CtlResponse{Error: fmt.Sprintf(format, args...)}
}

// Handle runs one control command. The answer holds public data only.
func (d *Daemon) Handle(ctx context.Context, req CtlRequest) CtlResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch req.Cmd {
	case "status":
		return d.statusLocked(req)
	case "bind":
		return d.bindLocked(req)
	case "create-kek":
		return d.createKEKLocked(ctx, req, false)
	case "new-kek":
		return d.createKEKLocked(ctx, req, true)
	case "create-tls":
		return d.createTLSLocked(ctx)
	case "promote":
		if err := d.ring.Promote(req.Cluster, req.KeyID); err != nil {
			return fail("promote: %v", err)
		}
		d.cfg.Log.Info("kmsd promoted a key", "cluster", req.Cluster, "key_id", req.KeyID)
		return CtlResponse{OK: true, KeyID: req.KeyID}
	case "retire":
		return d.retireLocked(req)
	case "retire-tls":
		return d.retireTLSLocked(req)
	default:
		return fail("unknown command")
	}
}

func (d *Daemon) statusLocked(req CtlRequest) CtlResponse {
	resp := CtlResponse{OK: true, Clusters: map[string]ClusterStatus{}, Listen: d.cfg.Listen}
	counts := d.ring.Counts()
	names := append(append(d.ring.Clusters(), d.bindings.Clusters()...), req.Clusters...)
	for _, name := range names {
		if !ValidCluster(name) {
			continue
		}
		st := ClusterStatus{State: "no_kek", Bound: slices.Contains(d.bindings.Clusters(), name)}
		if id := d.ring.Active(name); id != "" {
			st.State, st.KeyID = StateActive, id
		}
		st.Held, st.Retired = counts[name][0], counts[name][1]
		resp.Clusters[name] = st
	}
	resp.Serving = pin(d.listener != nil)
	resp.CanWrite = pin(d.cfg.Secrets != nil)
	if id, key, ok := d.ring.TLS(); ok {
		resp.TLSPin, _ = Pin(key.Public())
		resp.TLSKeyID = id
	}
	if ids, active := d.ring.TLSKeys(); len(ids) > 0 && ids[len(ids)-1] != active {
		if k, ok := d.ring.TLSKey(ids[len(ids)-1]); ok {
			resp.TLSPinNext, _ = Pin(&k.PublicKey)
			resp.TLSKeyIDNext = ids[len(ids)-1]
		}
	}
	return resp
}

func (d *Daemon) bindLocked(req CtlRequest) CtlResponse {
	if err := d.bindings.Bind(req.Cluster, req.CA); err != nil {
		return fail("bind: %v", err)
	}
	if d.cfg.BindingsPath != "" {
		if err := d.bindings.Save(d.cfg.BindingsPath); err != nil {
			return fail("bind: %v", err)
		}
	}
	d.cfg.Log.Info("kmsd bound a cluster", "cluster", req.Cluster)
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

func (d *Daemon) setStateLocked(kind, cluster, keyID, state string) error {
	for i := range d.cache {
		e := &d.cache[i]
		if e.Kind == kind && e.Cluster == cluster && e.KeyID == keyID {
			old := e.State
			e.State = state
			if err := d.cacheLocked(); err != nil {
				e.State = old
				return err
			}
			return nil
		}
	}
	return nil
}

func (d *Daemon) needSecrets() error {
	if d.cfg.Secrets == nil || d.cfg.Item == "" {
		return errors.New("POC_KMS_ITEM or the secret commands are not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	return nil
}

func (d *Daemon) createTLSLocked(ctx context.Context) CtlResponse {
	if err := d.needSecrets(); err != nil {
		return fail("%v", err)
	}
	id := d.newKeyID(d.ring.MaxTLSKeyID())
	name, err := RemoteName(d.cfg.Item, TLSSection, id)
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
	if err := d.ring.AddTLS(id, key); err != nil {
		return fail("create-tls: %v", err)
	}
	if err := d.addCacheLocked(CacheEntry{Kind: KindTLS, Cluster: "-", KeyID: id, State: StateActive, Name: name}); err != nil {
		return fail("create-tls: the key is stored at %s, but the cache did not save: %v", name, err)
	}
	d.cfg.Log.Info("kmsd made a TLS key", "key_id", id, "name", name)
	return CtlResponse{OK: true, KeyID: id, Name: name}
}

func (d *Daemon) createKEKLocked(ctx context.Context, req CtlRequest, rotate bool) CtlResponse {
	if !ValidCluster(req.Cluster) {
		return fail("invalid cluster name")
	}
	if err := d.needSecrets(); err != nil {
		return fail("%v", err)
	}
	known := d.ring.MaxKeyID(req.Cluster) != ""
	for _, e := range d.cache {
		if e.Kind == KindKEK && e.Cluster == req.Cluster {
			known = true
		}
	}
	switch {
	case !rotate && known:
		return fail("cluster %s has a KEK already. Rotate it with: CELL=%s mise run kms:rotate-kek", req.Cluster, req.Cluster)
	case rotate && d.ring.Active(req.Cluster) == "":
		return fail("cluster %s has no active KEK. Make one with: mise run kms:create-kek -- --cluster %s", req.Cluster, req.Cluster)
	case rotate && d.ring.Newest(req.Cluster) != d.ring.Active(req.Cluster):
		return fail("cluster %s holds a KEK that no promote made active. Run promote, or restart kmsd", req.Cluster)
	}
	if _, _, ok := d.ring.TLS(); !ok {
		if resp := d.createTLSLocked(ctx); !resp.OK {
			return resp
		}
	}
	id := d.newKeyID(d.ring.MaxKeyID(req.Cluster))
	name, err := RemoteName(d.cfg.Item, KEKSection(req.Cluster), id)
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
	if err := d.ring.AddKEK(req.Cluster, id, key); err != nil {
		return fail("create-kek: %v", err)
	}
	if err := d.addCacheLocked(CacheEntry{Kind: KindKEK, Cluster: req.Cluster, KeyID: id, State: StateActive, Name: name}); err != nil {
		return fail("create-kek: the key is stored at %s, but the cache did not save: %v", name, err)
	}
	active := d.ring.Active(req.Cluster) == id
	d.cfg.Log.Info("kmsd made a KEK", "cluster", req.Cluster, "key_id", id, "name", name, "active", active)
	if err := d.ensureListenerLocked(); err != nil {
		return CtlResponse{OK: false, KeyID: id, Name: name, Active: &active, Error: fmt.Sprintf("the KEK is made, but the listener did not open: %v", err)}
	}
	return CtlResponse{OK: true, KeyID: id, Name: name, Active: &active}
}

func (d *Daemon) retireLocked(req CtlRequest) CtlResponse {
	if err := d.ring.Retire(req.Cluster, req.KeyID); err != nil {
		return fail("retire: %v", err)
	}
	if err := d.setStateLocked(KindKEK, req.Cluster, req.KeyID, StateRetired); err != nil {
		return fail("retire: the key is retired in memory, but the cache did not save: %v", err)
	}
	d.cfg.Log.Info("kmsd retired a key", "cluster", req.Cluster, "key_id", req.KeyID)
	return CtlResponse{OK: true, KeyID: req.KeyID}
}

func (d *Daemon) retireTLSLocked(req CtlRequest) CtlResponse {
	if err := d.ring.RetireTLS(req.KeyID); err != nil {
		return fail("retire-tls: %v", err)
	}
	if err := d.setStateLocked(KindTLS, "-", req.KeyID, StateRetired); err != nil {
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
