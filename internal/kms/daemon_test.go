package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSecrets is a secret manager in memory. Its values are key lines.
type fakeSecrets struct {
	mu         sync.Mutex
	values     map[string][]byte
	writeErr   error
	readBack   func(name string, stored []byte) []byte
	writeOrder []string
	// block, when set, makes Write wait until it is closed. entered gets one value when a Write starts to wait.
	block   chan struct{}
	entered chan struct{}
}

func (f *fakeSecrets) Write(_ context.Context, name string, line []byte) error {
	if f.block != nil {
		f.entered <- struct{}{}
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if f.values == nil {
		f.values = map[string][]byte{}
	}
	f.values[name] = bytes.Clone(line)
	f.writeOrder = append(f.writeOrder, name)
	return nil
}

func (f *fakeSecrets) Read(_ context.Context, name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.values[name]
	if !ok {
		return nil, errors.New("read command failed: exit status 1")
	}
	if f.readBack != nil {
		v = f.readBack(name, v)
	}
	return append(bytes.Clone(v), '\n'), nil
}

type testDaemon struct {
	*Daemon
	dir     string
	secrets *fakeSecrets
	now     *time.Time
}

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newDaemon(t *testing.T, ring KeyRing) *testDaemon {
	t.Helper()
	dir := shortDir(t)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	td := &testDaemon{dir: dir, secrets: &fakeSecrets{}, now: &now}
	d, err := NewDaemon(Config{
		Listen: "127.0.0.1:0", Socket: filepath.Join(dir, "kms", "ctl.sock"),
		BindingsPath: filepath.Join(dir, "kms", "bindings.json"), CachePath: filepath.Join(dir, "kms", "keys.env"),
		Item: "poc-kms", Secrets: td.secrets, Now: func() time.Time { return now },
	}, ring)
	if err != nil {
		t.Fatal(err)
	}
	td.Daemon = d
	return td
}

func (td *testDaemon) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- td.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	sock := filepath.Join(td.dir, "kms", "ctl.sock")
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the control socket did not appear")
}

func TestDaemonCreateKEKWritesRemoteAndCache(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	resp := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "dev-cp"})
	if !resp.OK || resp.KeyID != "20261208T100000Z" || resp.Name != "poc-kms/dev-cp-kek/20261208T100000Z" || resp.Active == nil || !*resp.Active {
		t.Fatalf("create-kek: %+v", resp)
	}
	line := td.secrets.values[resp.Name]
	if !strings.HasPrefix(string(line), KEKPrefix+":dev-cp:20261208T100000Z:") {
		t.Fatalf("the stored value is no key line: %d bytes", len(line))
	}
	tlsNames := 0
	for name := range td.secrets.values {
		if strings.HasPrefix(name, "poc-kms/kmsd-tls/") {
			tlsNames++
		}
	}
	if tlsNames != 1 {
		t.Fatalf("the first create-kek made %d TLS keys, want 1", tlsNames)
	}
	cache, err := LoadCache(filepath.Join(td.dir, "kms", "keys.env"))
	if err != nil || len(cache) != 2 {
		t.Fatalf("cache: %+v %v", cache, err)
	}
	raw, _ := os.ReadFile(filepath.Join(td.dir, "kms", "keys.env"))
	if strings.Contains(string(raw), "KMS-") || len(raw) > 400 {
		t.Fatalf("the cache looks like it holds key text:\n%s", raw)
	}
	if td.Addr() == "" {
		t.Fatal("the listener did not open after the first KEK")
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "dev-cp"}); got.OK || !strings.Contains(got.Error, "rotate-kek") {
		t.Fatalf("create-kek for a known cluster: %+v", got)
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "Bad_Name"}); got.OK {
		t.Fatal("create-kek took an invalid name")
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "dev-cell-1"}); !got.OK || got.KeyID != "20261208T100000Z" {
		t.Fatalf("a second cluster in the same second takes the same key_id: %+v", got)
	}
	_ = td.Daemon.httpSrv.Close()
}

func TestDaemonRotateOrder(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	first := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "a"})
	if !first.OK {
		t.Fatalf("create-kek: %+v", first)
	}
	_, wrapped, _ := td.Ring().Wrap("a", []byte("dek"))
	*td.now = td.now.Add(time.Hour)
	next := td.Handle(ctx, CtlRequest{Cmd: "new-kek", Cluster: "a"})
	if !next.OK || *next.Active || td.Ring().Active("a") != first.KeyID {
		t.Fatalf("new-kek: %+v, active %s", next, td.Ring().Active("a"))
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "new-kek", Cluster: "a"}); got.OK {
		t.Fatal("a second new-kek before promote")
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "retire", Cluster: "a", KeyID: first.KeyID}); got.OK {
		t.Fatal("retire of the active key")
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "promote", Cluster: "a", KeyID: next.KeyID}); !got.OK {
		t.Fatalf("promote: %+v", got)
	}
	if id, _, _ := td.Ring().Wrap("a", []byte("dek")); id != next.KeyID {
		t.Fatalf("wrap after promote uses %s", id)
	}
	if _, err := td.Ring().Unwrap("a", first.KeyID, wrapped); err != nil {
		t.Fatalf("the old key must unwrap before retire: %v", err)
	}
	if st := td.Handle(ctx, CtlRequest{Cmd: "status"}).Clusters["a"]; len(st.Retiring) != 1 || st.Retiring[0] != first.KeyID {
		t.Fatalf("after promote the old key is retiring: %+v", st)
	}
	mid, _ := LoadCache(filepath.Join(td.dir, "kms", "keys.env"))
	for _, e := range mid {
		if e.Kind == KindKEK && e.KeyID == first.KeyID && e.State != StateRetiring {
			t.Fatalf("the cache state of the promoted-over key is %s, want retiring", e.State)
		}
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "retire", Cluster: "a", KeyID: first.KeyID}); !got.OK {
		t.Fatalf("retire: %+v", got)
	}
	if _, err := td.Ring().Unwrap("a", first.KeyID, wrapped); !errors.Is(err, ErrRetired) {
		t.Fatalf("after retire: %v", err)
	}
	cache, _ := LoadCache(filepath.Join(td.dir, "kms", "keys.env"))
	states := map[string]string{}
	for _, e := range cache {
		if e.Kind == KindKEK {
			states[e.KeyID] = e.State
		}
	}
	if states[first.KeyID] != StateRetired || states[next.KeyID] != StateActive {
		t.Fatalf("cache states: %v", states)
	}
	_ = td.Daemon.httpSrv.Close()
}

func TestDaemonRefusesAWriteThatReadsBackDifferent(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	td.secrets.readBack = func(_ string, v []byte) []byte { return append(bytes.Clone(v[:len(v)-1]), 'X') }
	if got := td.Handle(context.Background(), CtlRequest{Cmd: "create-kek", Cluster: "a"}); got.OK {
		t.Fatalf("create-kek took a bad read back: %+v", got)
	}
	if td.Ring().Active("a") != "" {
		t.Fatal("a key that did not verify entered the ring")
	}
	if cache, _ := LoadCache(filepath.Join(td.dir, "kms", "keys.env")); len(cache) != 0 {
		t.Fatalf("the cache names a key that did not verify: %+v", cache)
	}
	td.secrets.readBack = nil
	td.secrets.writeErr = errors.New("write command for x failed: exit status 3")
	if got := td.Handle(context.Background(), CtlRequest{Cmd: "create-kek", Cluster: "a"}); got.OK || !strings.Contains(got.Error, "exit status 3") {
		t.Fatalf("a failed write: %+v", got)
	}
}

func TestDaemonCreateNeedsSecretSettings(t *testing.T) {
	t.Parallel()
	d, err := NewDaemon(Config{Listen: "127.0.0.1:0"}, NewKeyRing())
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Handle(context.Background(), CtlRequest{Cmd: "create-kek", Cluster: "a"}); got.OK || !strings.Contains(got.Error, "restart") {
		t.Fatalf("%+v", got)
	}
}

func TestDaemonStatusReportsNoKEKForBoundClusters(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ca := newCA(t, "kubernetes-a")
	if got := td.Handle(context.Background(), CtlRequest{Cmd: "bind", Cluster: "a", CA: ca.pem}); !got.OK {
		t.Fatalf("bind: %+v", got)
	}
	st := td.Handle(context.Background(), CtlRequest{Cmd: "status", Clusters: []string{"b", "Bad_Name"}})
	if !st.OK || st.Clusters["a"].State != "no_kek" || !st.Clusters["a"].Bound || st.Clusters["b"].State != "no_kek" || st.Clusters["b"].Bound {
		t.Fatalf("status: %+v", st)
	}
	if _, bad := st.Clusters["Bad_Name"]; bad || *st.Serving {
		t.Fatalf("status: %+v", st)
	}
	loaded := NewBindings()
	if err := loaded.Load(filepath.Join(td.dir, "kms", "bindings.json")); err != nil || len(loaded.Clusters()) != 1 {
		t.Fatalf("the binding did not persist: %v", err)
	}
	if got := td.Handle(context.Background(), CtlRequest{Cmd: "bind", Cluster: "a", CA: "junk"}); got.OK {
		t.Fatal("bind took junk")
	}
	if got := td.Handle(context.Background(), CtlRequest{Cmd: "frobnicate"}); got.OK {
		t.Fatal("an unknown command")
	}
}

func TestDaemonControlSocketModeAndAnswer(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	td.run(t)
	sock := filepath.Join(td.dir, "kms", "ctl.sock")
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&fs.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, want a socket with 0600", fi.Mode())
	}
	resp, err := Ctl(context.Background(), sock, CtlRequest{Cmd: "create-kek", Cluster: "a"})
	if err != nil || !resp.OK {
		t.Fatalf("%+v %v", resp, err)
	}
	st, err := Ctl(context.Background(), sock, CtlRequest{Cmd: "status"})
	if err != nil || st.TLSPin == "" || !*st.Serving || st.Clusters["a"].KeyID != resp.KeyID {
		t.Fatalf("%+v %v", st, err)
	}
	conn, _ := net.Dial("unix", sock)
	_, _ = conn.Write([]byte("{\"cmd\":\"status\",\"x\":1}\n"))
	buf := make([]byte, 200)
	n, _ := conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "invalid request") {
		t.Fatalf("an unknown field: %s", buf[:n])
	}
}

func TestDaemonRefusesASecondInstanceOnTheSocket(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	td.run(t)
	other := newDaemon(t, NewKeyRing())
	other.cfg.Socket = filepath.Join(td.dir, "kms", "ctl.sock")
	if err := other.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "another kmsd") {
		t.Fatalf("second Run: %v", err)
	}
}

func TestDaemonListenerServesAfterFirstKEK(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	td := newDaemon(t, ring)
	*td.now = time.Now()
	td.run(t)
	if td.Addr() != "" {
		t.Fatal("the listener is open before any TLS key")
	}
	ca := newCA(t, "kubernetes-a")
	sock := filepath.Join(td.dir, "kms", "ctl.sock")
	if r, err := Ctl(context.Background(), sock, CtlRequest{Cmd: "bind", Cluster: "a", CA: ca.pem}); err != nil || !r.OK {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := Ctl(context.Background(), sock, CtlRequest{Cmd: "create-kek", Cluster: "a"}); err != nil || !r.OK {
		t.Fatalf("%+v %v", r, err)
	}
	st, _ := Ctl(context.Background(), sock, CtlRequest{Cmd: "status"})
	cert := ca.node(t, "a")
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}}, Timeout: 5 * time.Second}
	resp, err := hc.Post("https://"+td.Addr()+PathStatus, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	pin, _ := Pin(resp.TLS.PeerCertificates[0].PublicKey)
	if pin != st.TLSPin {
		t.Fatalf("the served key has the pin %s, status says %s", pin, st.TLSPin)
	}
}

func TestDaemonRotateTLSKeepsTheActivePinUntilRestart(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	first := td.Handle(ctx, CtlRequest{Cmd: "create-tls"})
	if !first.OK {
		t.Fatalf("%+v", first)
	}
	before := td.Handle(ctx, CtlRequest{Cmd: "status"})
	*td.now = td.now.Add(time.Hour)
	second := td.Handle(ctx, CtlRequest{Cmd: "create-tls"})
	if !second.OK {
		t.Fatalf("%+v", second)
	}
	after := td.Handle(ctx, CtlRequest{Cmd: "status"})
	if after.TLSPin != before.TLSPin || after.TLSPinNext == "" || after.TLSPinNext == after.TLSPin {
		t.Fatalf("before %+v after %+v", before, after)
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "retire-tls", KeyID: first.KeyID}); got.OK {
		t.Fatal("retire-tls of the serving key")
	}
	if got := td.cacheState(KindTLS, "-", second.KeyID); got != StatePending {
		t.Fatalf("the new TLS key is %s in the cache, want pending", got)
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "retire-tls", KeyID: second.KeyID}); !got.OK {
		t.Fatalf("retire-tls of the pending key: %+v", got)
	}
	if got := td.cacheState(KindTLS, "-", second.KeyID); got != StateRetired {
		t.Fatalf("the rolled-back TLS key is %s, want retired", got)
	}
	*td.now = td.now.Add(time.Hour)
	third := td.Handle(ctx, CtlRequest{Cmd: "create-tls"})
	if got := td.Handle(ctx, CtlRequest{Cmd: "activate-tls", KeyID: third.KeyID}); !got.OK || td.cacheState(KindTLS, "-", third.KeyID) != StateActive {
		t.Fatalf("activate-tls: %+v", got)
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "activate-tls", KeyID: third.KeyID}); got.OK {
		t.Fatal("activate-tls of a key that is active")
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "activate-tls", KeyID: "20990101T000000Z"}); got.OK {
		t.Fatal("activate-tls of an unknown key")
	}
	if now := td.Handle(ctx, CtlRequest{Cmd: "status"}); now.TLSPin != before.TLSPin {
		t.Fatal("activate-tls changed the serving key before a restart")
	}
}

func TestExitTextHoldsNoOutput(t *testing.T) {
	t.Parallel()
	c := CmdSecrets{WriteCmd: `cat >&2; echo "$1" >&2; exit 3`, ReadCmd: `echo "KMS-KEK:leak"; exit 4`}
	err := c.Write(context.Background(), "item/sec/20261201T000000Z", FormatKEKLine("a", idA, key(1)))
	if err == nil || strings.Contains(err.Error(), "KMS-KEK") || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("write error: %v", err)
	}
	_, err = c.Read(context.Background(), "x")
	if err == nil || strings.Contains(err.Error(), "leak") || !strings.Contains(err.Error(), "exit status 4") {
		t.Fatalf("read error: %v", err)
	}
}

func (td *testDaemon) cacheState(kind, cluster, id string) string {
	cache, _ := LoadCache(filepath.Join(td.dir, "kms", "keys.env"))
	for _, e := range cache {
		if e.Kind == kind && e.Cluster == cluster && e.KeyID == id {
			return e.State
		}
	}
	return ""
}

// A write command that blocks does not delay a TLS handshake, a request of a node or a status answer.
func TestDaemonBlockedWriteDelaysNothing(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	*td.now = time.Now()
	ctx := context.Background()
	ca := newCA(t, "kubernetes-a")
	td.Handle(ctx, CtlRequest{Cmd: "bind", Cluster: "a", CA: ca.pem})
	if got := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "a"}); !got.OK {
		t.Fatalf("%+v", got)
	}
	td.secrets.block, td.secrets.entered = make(chan struct{}), make(chan struct{}, 4)
	done := make(chan CtlResponse, 1)
	go func() { done <- td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "b"}) }()
	select {
	case <-td.secrets.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the write command did not start")
	}
	cert := ca.node(t, "a")
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, DisableKeepAlives: true}, Timeout: 1 * time.Second}
	start := time.Now()
	resp, err := hc.Post("https://"+td.Addr()+PathStatus, "application/json", nil)
	if err != nil {
		t.Fatalf("a request during a blocked write: %v", err)
	}
	resp.Body.Close()
	st := make(chan CtlResponse, 1)
	go func() { st <- td.Handle(ctx, CtlRequest{Cmd: "status"}) }()
	select {
	case got := <-st:
		if !got.OK {
			t.Fatalf("%+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("status waited for the blocked write")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the handshake and status took %v", time.Since(start))
	}
	select {
	case <-done:
		t.Fatal("the create finished while its write was blocked")
	default:
	}
	// A second key command waits its turn and does not interleave.
	close(td.secrets.block)
	if got := <-done; !got.OK {
		t.Fatalf("%+v", got)
	}
}

func TestDaemonRefusesCacheKeyThatDidNotArrive(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	cache := filepath.Join(dir, "keys.env")
	if err := SaveCache(cache, []CacheEntry{{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateActive, Name: "poc/a-kek/" + idA}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDaemon(Config{CachePath: cache}, NewKeyRing()); err == nil || !strings.Contains(err.Error(), idA) || strings.Contains(err.Error(), "poc/a-kek") {
		t.Fatalf("a cache key that did not arrive: %v", err)
	}
	ring := NewKeyRing()
	_ = ring.AddKEK("a", idA, key(1))
	if _, err := NewDaemon(Config{CachePath: cache}, ring); err != nil {
		t.Fatal(err)
	}
	if err := SaveCache(cache, []CacheEntry{
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateRetired, Name: "poc/a-kek/" + idA},
		{Kind: KindTLS, Cluster: "-", KeyID: idB, State: StatePending, Name: "poc/kmsd-tls/" + idB},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDaemon(Config{CachePath: cache}, NewKeyRing()); err != nil {
		t.Fatalf("retired and pending keys need not arrive: %v", err)
	}
}

// A new key_id rises above the retired key_ids of the cache too, after a restart that did not load them.
func TestDaemonKeyIDRisesAboveCacheAfterRestart(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	cache := filepath.Join(dir, "keys.env")
	future := "20301231T235959Z"
	if err := SaveCache(cache, []CacheEntry{{Kind: KindKEK, Cluster: "a", KeyID: future, State: StateRetired, Name: "poc-kms/a-kek/" + future}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	d, err := NewDaemon(Config{CachePath: cache, Item: "poc-kms", Secrets: &fakeSecrets{}, Listen: "127.0.0.1:0", Now: func() time.Time { return now }}, NewKeyRing())
	if err != nil {
		t.Fatal(err)
	}
	resp := d.Handle(context.Background(), CtlRequest{Cmd: "create-kek", Cluster: "a"})
	if !resp.OK || resp.KeyID <= future {
		t.Fatalf("create-kek: %+v", resp)
	}
	_ = d.httpSrv.Close()
}

func TestDaemonStatusReportsCAFingerprintAndRebindLogs(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	one, two := newCA(t, "one"), newCA(t, "two")
	td.Handle(ctx, CtlRequest{Cmd: "bind", Cluster: "a", CA: one.pem})
	first := td.Handle(ctx, CtlRequest{Cmd: "status"}).Clusters["a"].CASHA256
	td.Handle(ctx, CtlRequest{Cmd: "bind", Cluster: "a", CA: two.pem})
	second := td.Handle(ctx, CtlRequest{Cmd: "status"}).Clusters["a"].CASHA256
	sum := sha256.Sum256(two.cert.Raw)
	if first == "" || second == "" || first == second || second != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprints %q %q", first, second)
	}
}

func TestCmdSecretsKillTheProcessGroup(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]CmdSecrets{
		"a read that outlives its timeout":         {ReadCmd: "sleep 31.71 & sleep 31.71", Timeout: 300 * time.Millisecond},
		"a read whose child holds the output":      {ReadCmd: "sleep 31.72 & echo x", Timeout: 5 * time.Second},
		"a write that outlives its timeout":        {WriteCmd: "sleep 31.73 & sleep 31.73", Timeout: 300 * time.Millisecond},
		"a write that closes early and leaves one": {WriteCmd: "sleep 31.74 &", Timeout: 5 * time.Second},
	} {
		start := time.Now()
		var err error
		if c.ReadCmd != "" {
			_, err = c.Read(context.Background(), "n")
		} else {
			err = c.Write(context.Background(), "n", []byte("x"))
		}
		if time.Since(start) > 6*time.Second {
			t.Errorf("%s: the call took %v", name, time.Since(start))
		}
		if name != "a write that closes early and leaves one" && err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	time.Sleep(200 * time.Millisecond)
	for _, n := range []string{"31.71", "31.72", "31.73", "31.74"} {
		if out, _ := exec.Command("pgrep", "-f", "sleep "+n).Output(); len(strings.TrimSpace(string(out))) > 0 {
			t.Errorf("a sleep %s outlives its command", n)
		}
	}
}

// ringFromSecrets loads every key line that the fake secret manager holds, as a start does.
func ringFromSecrets(t *testing.T, f *fakeSecrets) KeyRing {
	t.Helper()
	var in bytes.Buffer
	for _, v := range f.values {
		in.Write(v)
		in.WriteByte('\n')
	}
	in.WriteString(EndMarker + "\n")
	ring, err := ReadKeysComplete(&in)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// A restart between new-kek and promote leaves the first key retiring, so the next rotation finishes it.
func TestDaemonRestartBetweenNewKEKAndPromoteLeavesRetiring(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	first := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "a"})
	*td.now = td.now.Add(time.Hour)
	next := td.Handle(ctx, CtlRequest{Cmd: "new-kek", Cluster: "a"})
	if !first.OK || !next.OK {
		t.Fatalf("%+v %+v", first, next)
	}
	_ = td.Daemon.httpSrv.Close()
	cache := filepath.Join(td.dir, "kms", "keys.env")
	d, err := NewDaemon(Config{CachePath: cache, Item: "poc-kms", Secrets: td.secrets, Listen: "127.0.0.1:0", Now: func() time.Time { return *td.now }}, ringFromSecrets(t, td.secrets))
	if err != nil {
		t.Fatal(err)
	}
	st := d.Handle(ctx, CtlRequest{Cmd: "status"}).Clusters["a"]
	if st.KeyID != next.KeyID || len(st.Retiring) != 1 || st.Retiring[0] != first.KeyID {
		t.Fatalf("after the restart: %+v", st)
	}
	saved, _ := LoadCache(cache)
	states := map[string]string{}
	for _, e := range saved {
		if e.Kind == KindKEK {
			states[e.KeyID] = e.State
		}
	}
	if states[first.KeyID] != StateRetiring || states[next.KeyID] != StateActive {
		t.Fatalf("saved cache states: %v", states)
	}
	if got := d.Handle(ctx, CtlRequest{Cmd: "retire", Cluster: "a", KeyID: first.KeyID}); !got.OK {
		t.Fatalf("retire of the stranded key: %+v", got)
	}
}

// A promote whose cache save fails leaves the old key active in memory and in the cache.
func TestDaemonPromoteCacheFailureKeepsOldKey(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	first := td.Handle(ctx, CtlRequest{Cmd: "create-kek", Cluster: "a"})
	*td.now = td.now.Add(time.Hour)
	next := td.Handle(ctx, CtlRequest{Cmd: "new-kek", Cluster: "a"})
	if !first.OK || !next.OK {
		t.Fatalf("%+v %+v", first, next)
	}
	dir := filepath.Join(td.dir, "kms")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	got := td.Handle(ctx, CtlRequest{Cmd: "promote", Cluster: "a", KeyID: next.KeyID})
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got.OK || !strings.Contains(got.Error, "stays active") {
		t.Fatalf("promote with a failed save: %+v", got)
	}
	if id, _, _ := td.Ring().Wrap("a", []byte("dek")); id != first.KeyID || td.Ring().Active("a") != first.KeyID {
		t.Fatalf("the ring did not return to %s", first.KeyID)
	}
	if td.cacheState(KindKEK, "a", first.KeyID) != StateActive {
		t.Fatal("the cache changed the old key")
	}
	if again := td.Handle(ctx, CtlRequest{Cmd: "promote", Cluster: "a", KeyID: next.KeyID}); !again.OK {
		t.Fatalf("promote after the save works again: %+v", again)
	}
}

// After a restart that feeds two active TLS keys, status lists the older one as stale.
func TestDaemonStatusListsStaleTLSKeys(t *testing.T) {
	t.Parallel()
	td := newDaemon(t, NewKeyRing())
	ctx := context.Background()
	a := td.Handle(ctx, CtlRequest{Cmd: "create-tls"})
	*td.now = td.now.Add(time.Hour)
	b := td.Handle(ctx, CtlRequest{Cmd: "create-tls"})
	if st := td.Handle(ctx, CtlRequest{Cmd: "status"}); len(st.TLSStale) != 0 || st.TLSKeyIDNext != b.KeyID {
		t.Fatalf("a pending key is not stale: %+v", st)
	}
	if got := td.Handle(ctx, CtlRequest{Cmd: "activate-tls", KeyID: b.KeyID}); !got.OK {
		t.Fatal(got.Error)
	}
	d, err := NewDaemon(Config{CachePath: filepath.Join(td.dir, "kms", "keys.env"), Listen: "127.0.0.1:0"}, ringFromSecrets(t, td.secrets))
	if err != nil {
		t.Fatal(err)
	}
	st := d.Handle(ctx, CtlRequest{Cmd: "status"})
	if st.TLSKeyID != b.KeyID || len(st.TLSStale) != 1 || st.TLSStale[0] != a.KeyID {
		t.Fatalf("after the restart: %+v", st)
	}
	if got := d.Handle(ctx, CtlRequest{Cmd: "retire-tls", KeyID: a.KeyID}); !got.OK {
		t.Fatalf("retire-tls of the stale key: %+v", got)
	}
}

func TestDaemonLogsNoItemName(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	d, err := NewDaemon(Config{
		Listen: "127.0.0.1:0", Socket: filepath.Join(dir, "kms", "ctl.sock"),
		BindingsPath: filepath.Join(dir, "kms", "bindings.json"), CachePath: filepath.Join(dir, "kms", "keys.env"),
		Item: "poc-kms", Secrets: &fakeSecrets{}, Now: func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	}, NewKeyRing())
	if err != nil {
		t.Fatal(err)
	}
	if resp := d.Handle(context.Background(), CtlRequest{Cmd: "create-kek", Cluster: "dev-cp"}); !resp.OK {
		t.Fatalf("create-kek: %+v", resp)
	}
	out := logs.String()
	if !strings.Contains(out, "kmsd made a KEK") || !strings.Contains(out, "kmsd made a TLS key") || !strings.Contains(out, "key_id=20261208T100000Z") {
		t.Fatalf("the log lacks the key lines:\n%s", out)
	}
	for _, bad := range []string{"poc-kms", "-kek/", "kmsd-tls/", "name="} {
		if strings.Contains(out, bad) {
			t.Errorf("the log holds %q:\n%s", bad, out)
		}
	}
}

type mismatchSecrets struct{}

func (mismatchSecrets) Write(context.Context, string, []byte) error { return nil }
func (mismatchSecrets) Read(context.Context, string) ([]byte, error) {
	return []byte("other\n"), nil
}

func TestSecretErrorsHoldNoItemName(t *testing.T) {
	t.Parallel()
	const item = "sample-item/sec/20261201T000000Z"
	line := FormatKEKLine("a", idA, key(1))
	fail := CmdSecrets{WriteCmd: "cat >/dev/null; exit 3", ReadCmd: "exit 4"}
	errs := map[string]error{
		"write":    fail.Write(context.Background(), item, line),
		"mismatch": storeAndCheck(context.Background(), mismatchSecrets{}, item, line),
		"unset":    CmdSecrets{}.Write(context.Background(), item, line),
	}
	_, errs["read"] = fail.Read(context.Background(), item)
	for k, err := range errs {
		if err == nil {
			t.Fatalf("%s: no error", k)
		}
		if strings.Contains(err.Error(), item) || strings.Contains(err.Error(), "sample-item") {
			t.Fatalf("%s error holds the item name: %v", k, err)
		}
	}
}
