package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"

	"log/slog"

	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
)

const (
	idA = "20261201T000000Z"
	idB = "20261202T000000Z"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

var serialMu sync.Mutex
var serial int64 = 1000

func nextSerial() *big.Int {
	serialMu.Lock()
	defer serialMu.Unlock()
	serial++
	return big.NewInt(serial)
}

// node returns the kubelet client certificate of the control plane node of a cluster, as PEM of the certificate and the key.
func (ca testCA) node(t *testing.T, cluster string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "system:node:" + cluster + "-control-plane", Organization: []string{"system:nodes"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})...)
}

type fakeKmsd struct {
	addr string
	pin  string
	ring kms.KeyRing
	ca   testCA

	mu      sync.Mutex
	serials []string
}

func (f *fakeKmsd) lastSerial() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.serials) == 0 {
		return ""
	}
	return f.serials[len(f.serials)-1]
}

func startKmsd(t *testing.T, cluster string, tlsKey *ecdsa.PrivateKey) *fakeKmsd {
	t.Helper()
	f := &fakeKmsd{ring: kms.NewKeyRing(), ca: newCA(t, "kubernetes-"+cluster)}
	bind := kms.NewBindings()
	if err := bind.Bind(cluster, f.ca.pem); err != nil {
		t.Fatal(err)
	}
	if err := f.ring.AddKEK(cluster, idA, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	if tlsKey == nil {
		var err error
		if tlsKey, err = kms.GenerateTLS(); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := kms.SelfSigned(tlsKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.pin, _ = kms.Pin(&tlsKey.PublicKey)
	srv := &kms.Server{Ring: f.ring, Bindings: bind, ServerCert: func() (*tls.Certificate, error) { return &cert, nil }}
	hs := srv.Serve()
	inner := hs.Handler
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			f.mu.Lock()
			f.serials = append(f.serials, r.TLS.PeerCertificates[0].SerialNumber.String())
			f.mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	f.addr = ln.Addr().String()
	return f
}

// writeCert writes a PEM bundle as kubelet-client-<name>.pem and points the current link at it, as the kubelet does.
func writeCert(t *testing.T, dir, name string, bundle []byte) {
	t.Helper()
	file := "kubelet-client-" + name + ".pem"
	if err := os.WriteFile(filepath.Join(dir, file), bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, currentCert)
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(file, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, link); err != nil {
		t.Fatal(err)
	}
}

func writeConfig(t *testing.T, path, cluster, addr string, pins ...string) {
	t.Helper()
	b, _ := json.Marshal(config{Cluster: cluster, Kmsd: addr, Pins: pins})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

type plugRig struct {
	k    *fakeKmsd
	b    *backend
	dir  string
	cfg  string
	logs *bytes.Buffer
}

func newRig(t *testing.T) *plugRig {
	t.Helper()
	k := startKmsd(t, "a", nil)
	dir := t.TempDir()
	pki := filepath.Join(dir, "pki")
	if err := os.Mkdir(pki, 0o700); err != nil {
		t.Fatal(err)
	}
	writeCert(t, pki, "one", k.ca.node(t, "a"))
	cfg := filepath.Join(dir, "plugin.json")
	writeConfig(t, cfg, "a", k.addr, k.pin)
	logs := &bytes.Buffer{}
	b := &backend{configPath: cfg, pkiDir: pki, log: slog.New(slog.NewJSONHandler(logs, nil))}
	return &plugRig{k: k, b: b, dir: dir, cfg: cfg, logs: logs}
}

func TestStatusAndEncryptAgree(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	st, err := r.b.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.KeyID != idA || st.Healthz != "ok" || st.Version != "v2" {
		t.Fatalf("status: %+v", st)
	}
	dek := []byte("a data encryption key of 32 byte")
	enc, err := r.b.Encrypt(ctx, "uid", bytes.Clone(dek))
	if err != nil {
		t.Fatal(err)
	}
	if enc.KeyID != st.KeyID {
		t.Fatalf("Encrypt key_id %q differs from Status key_id %q", enc.KeyID, st.KeyID)
	}
	got, err := r.b.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID})
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("decrypt: %q, %v", got, err)
	}
}

func TestPluginHoldsNoKEK(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	marker := []byte("MARKED-DEK-BYTES-0123456789-ABCD")
	_, wrapped, err := r.k.ring.Wrap("a", marker)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.b.Decrypt(context.Background(), "uid", &service.DecryptRequest{Ciphertext: wrapped, KeyID: idA})
	if err != nil || !bytes.Equal(got, marker) {
		t.Fatalf("decrypt: %q, %v", got, err)
	}
	clear(got)

	// The backend holds two paths and a logger, so no field can keep a result.
	typ := reflect.TypeOf(*r.b)
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.String && f.Type != reflect.TypeOf((*slog.Logger)(nil)) {
			t.Errorf("field %s has type %s, and only a path or the logger may live in the plugin", f.Name, f.Type)
		}
		if f.Type.Kind() == reflect.String && strings.Contains(reflect.ValueOf(*r.b).Field(i).String(), string(marker)) {
			t.Errorf("field %s holds the unwrapped key", f.Name)
		}
	}
	for _, enc := range [][]byte{marker, []byte(base64.StdEncoding.EncodeToString(marker))} {
		if bytes.Contains(r.logs.Bytes(), enc) {
			t.Fatalf("the log holds the unwrapped key: %s", r.logs)
		}
	}
	if r.logs.Len() == 0 {
		t.Fatal("the plugin logs no call, so the log check proves nothing")
	}
	err = filepath.WalkDir(r.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, marker) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(marker))) {
			t.Errorf("file %s holds the unwrapped key", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	serveFlags(fs)
	fs.VisitAll(func(f *flag.Flag) {
		n := strings.ToLower(f.Name)
		for _, bad := range []string{"key", "kek", "secret", "token", "password"} {
			if strings.Contains(n, bad) {
				t.Errorf("flag --%s names a key or a secret", f.Name)
			}
		}
	})
	if _, err := loadConfig(r.cfg); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(r.cfg)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for k := range fields {
		if k != "cluster" && k != "kmsd" && k != "pins" {
			t.Errorf("plugin.json field %q", k)
		}
	}
	bad := filepath.Join(r.dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"cluster":"a","kmsd":"h:1","pins":["`+strings.Repeat("a", 64)+`"],"kek":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(bad); err == nil {
		t.Fatal("a config with an unknown field loads")
	}
}

func TestPluginPinsKmsd(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	other, err := kms.GenerateTLS()
	if err != nil {
		t.Fatal(err)
	}
	otherPin, _ := kms.Pin(&other.PublicKey)

	t.Run("wrong pin", func(t *testing.T) {
		writeConfig(t, r.cfg, "a", r.k.addr, otherPin)
		if _, err := r.b.Status(ctx); err == nil {
			t.Fatal("a kmsd with another public key was accepted")
		}
	})
	t.Run("any listed pin", func(t *testing.T) {
		writeConfig(t, r.cfg, "a", r.k.addr, otherPin, r.k.pin)
		if _, err := r.b.Status(ctx); err != nil {
			t.Fatalf("the second pin does not match: %v", err)
		}
	})
	t.Run("the config change needs no restart", func(t *testing.T) {
		writeConfig(t, r.cfg, "a", r.k.addr, otherPin)
		if _, err := r.b.Status(ctx); err == nil {
			t.Fatal("a pin change did not apply")
		}
		writeConfig(t, r.cfg, "a", r.k.addr, r.k.pin)
		if _, err := r.b.Status(ctx); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("resumed session", func(t *testing.T) {
		cache := tls.NewLRUClientSessionCache(4)
		dial := func(pins []string) (resumed bool, err error) {
			cfg := r.b.tlsConfig(pins)
			cfg.ClientSessionCache = cache
			cfg.ServerName = "kmsd.test"
			cfg.MaxVersion = tls.VersionTLS13
			conn, err := tls.Dial("tcp", r.k.addr, cfg)
			if err != nil {
				return false, err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req, _ := http.NewRequest(http.MethodPost, "https://"+r.k.addr+kms.PathStatus, nil)
			req.Header.Set("Connection", "close")
			if err := req.Write(conn); err != nil {
				return false, err
			}
			buf := make([]byte, 64)
			if _, err := conn.Read(buf); err != nil {
				return false, err
			}
			return conn.ConnectionState().DidResume, nil
		}
		if _, err := dial([]string{r.k.pin}); err != nil {
			t.Fatal(err)
		}
		if resumed, err := dial([]string{r.k.pin}); err != nil || !resumed {
			t.Fatalf("the second dial must resume the session: resumed %v, %v", resumed, err)
		}
		if resumed, err := dial([]string{otherPin}); err == nil {
			t.Fatalf("a resumed session skipped the pin check (resumed %v)", resumed)
		}
	})
	t.Run("a server with no certificate", func(t *testing.T) {
		if err := r.b.tlsConfig([]string{r.k.pin}).VerifyConnection(tls.ConnectionState{}); err == nil {
			t.Fatal("a connection with no peer certificate passed")
		}
	})
}

func TestPluginReloadsClientCert(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	pki := r.b.pkiDir
	if _, err := r.b.Status(ctx); err != nil {
		t.Fatal(err)
	}
	first := r.k.lastSerial()
	second := r.k.ca.node(t, "a")
	writeCert(t, pki, "two", second)
	if _, err := r.b.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if now := r.k.lastSerial(); now == first || now == "" {
		t.Fatalf("after the symlink moved, kmsd saw serial %s again (first %s)", now, first)
	}
	if err := os.Remove(filepath.Join(pki, currentCert)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Status(ctx); err == nil {
		t.Fatal("a call with no client certificate succeeded")
	}
}

func TestPluginCallsStayBelowKmsTimeout(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c
		}
	}()
	writeConfig(t, r.cfg, "a", ln.Addr().String(), r.k.pin)
	start := time.Now()
	if _, err := r.b.Status(context.Background()); err == nil {
		t.Fatal("a silent kmsd answered")
	}
	if d := time.Since(start); d >= 3*time.Second {
		t.Fatalf("the call took %s, and the API server gives 3 s", d)
	}
}

func TestPluginUnlinksStaleSocket(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	sock := filepath.Join(t.TempDir(), "kms.sock")
	stale, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()
	if fi, err := os.Lstat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("the stale socket is not there: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, r.b, sock) }()
	var id string
	for range 100 {
		if id, err = probe(ctx, sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || id != idA {
		t.Fatalf("probe: %q, %v", id, err)
	}
	if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v, %v", fi, err)
	}

	conn, err := grpc.NewClient("passthrough:///"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := kmsapi.NewKeyManagementServiceClient(conn)
	enc, err := c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: []byte("a data key through gRPC"), Uid: "u"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil || st.KeyId != idA {
		t.Fatalf("status through gRPC: %v, %v", st, err)
	}
	dec, err := c.Decrypt(ctx, &kmsapi.DecryptRequest{Ciphertext: enc.Ciphertext, KeyId: st.KeyId, Uid: "u"})
	if err != nil || string(dec.Plaintext) != "a data key through gRPC" {
		t.Fatalf("decrypt through gRPC: %v", err)
	}

	if err := (func() error { _, err := listen(sock); return err })(); err == nil {
		t.Fatal("a second plugin took a live socket")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	reg := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(reg); err == nil {
		t.Fatal("the plugin replaced a regular file")
	}
}

func appendVarint(b []byte, v uint64) []byte { return binary.AppendUvarint(b, v) }

// encryptedObject builds the value that the API server stores for a KMS v2 provider: the prefix, then the protobuf message.
func encryptedObject(keyID string, payload []byte) []byte {
	var m []byte
	m = appendVarint(m, 1<<3|2)
	m = appendVarint(m, uint64(len(payload)))
	m = append(m, payload...)
	m = appendVarint(m, 2<<3|2)
	m = appendVarint(m, uint64(len(keyID)))
	m = append(m, keyID...)
	m = appendVarint(m, 3<<3|2)
	m = appendVarint(m, 3)
	m = append(m, "dek"...)
	return append([]byte(kmsPrefix), m...)
}

func TestScanCountsWithoutValues(t *testing.T) {
	t.Parallel()
	marker := "MARKED-VALUE-0123456789"
	keyMarker := "/registry/secrets/ns/MARKED-NAME"
	type kv struct {
		Key   []byte `json:"key"`
		Value []byte `json:"value"`
	}
	in := map[string]any{
		"header": map[string]any{"cluster_id": 1},
		"kvs": []kv{
			{[]byte(keyMarker + "1"), encryptedObject(idA, []byte(marker))},
			{[]byte(keyMarker + "2"), encryptedObject(idA, []byte(marker))},
			{[]byte(keyMarker + "3"), encryptedObject(idB, []byte(marker))},
			{[]byte(keyMarker + "4"), []byte(`{"kind":"Secret","data":"` + marker + `"}`)},
			{[]byte(keyMarker + "5"), []byte("k8s:enc:aescbc:v1:other:" + marker)},
			{[]byte(keyMarker + "6"), encryptedObject("", nil)},
			{[]byte(keyMarker + "7"), encryptedObject("not a key id", nil)},
		},
		"count": 7,
	}
	raw, _ := json.Marshal(in)
	var out bytes.Buffer
	code := execute(context.Background(), []string{"scan"}, bytes.NewReader(raw), &out, &bytes.Buffer{})
	if code != 0 {
		t.Fatalf("scan exit %d: %s", code, out.String())
	}
	if strings.Contains(out.String(), marker) || strings.Contains(out.String(), "MARKED-NAME") || strings.Contains(out.String(), base64.StdEncoding.EncodeToString([]byte(marker))) {
		t.Fatalf("the output holds a value or a key: %s", out.String())
	}
	var res scanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	want := scanResult{ByKeyID: map[string]int{idA: 2, idB: 1, "unknown": 2}, Plain: 1, Other: 1}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("scan: %+v, want %+v", res, want)
	}
	var empty bytes.Buffer
	if code := execute(context.Background(), []string{"scan"}, strings.NewReader(`{"header":{},"count":0}`), &empty, &bytes.Buffer{}); code != 0 {
		t.Fatalf("an empty prefix: exit %d: %s", code, empty.String())
	}
	if code := execute(context.Background(), []string{"scan"}, strings.NewReader(`not json`), &empty, &bytes.Buffer{}); code == 0 {
		t.Fatal("scan accepted input that is not JSON")
	}
}

func TestPluginConfigIsStrict(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pin := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"no pins":      `{"cluster":"a","kmsd":"host.docker.internal:17447","pins":[]}`,
		"three pins":   fmt.Sprintf(`{"cluster":"a","kmsd":"h:1","pins":["%s","%s","%s"]}`, pin, pin, pin),
		"upper pin":    `{"cluster":"a","kmsd":"h:1","pins":["` + strings.Repeat("A", 64) + `"]}`,
		"bad cluster":  `{"cluster":"A_b","kmsd":"h:1","pins":["` + pin + `"]}`,
		"bad address":  `{"cluster":"a","kmsd":"https://h:1/x","pins":["` + pin + `"]}`,
		"trailing doc": `{"cluster":"a","kmsd":"h:1","pins":["` + pin + `"]} {}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(p); err == nil {
			t.Errorf("%s: the config loads", name)
		}
	}
	ok := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(ok, []byte(`{"cluster":"dev-cp","kmsd":"host.docker.internal:17447","pins":["`+pin+`","`+strings.Repeat("b", 64)+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(ok); err != nil {
		t.Fatal(err)
	}
}

// leakRig runs the plugin through its socket with a kmsd that holds a marked DEK, and captures the log.
func TestPluginEncryptHoldsNoDEK(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	dek := []byte("MARKED-DEK-FOR-ENCRYPT-0123456789")
	b64 := []byte(base64.StdEncoding.EncodeToString(dek))
	if _, err := r.b.Encrypt(context.Background(), "uid", bytes.Clone(dek)); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "kms.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, r.b, sock) }()
	var err error
	for range 100 {
		if _, err = probe(ctx, sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient("passthrough:///"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := kmsapi.NewKeyManagementServiceClient(conn)
	if _, err := c.Encrypt(ctx, &kmsapi.EncryptRequest{Plaintext: bytes.Clone(dek), Uid: "u"}); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	for _, enc := range [][]byte{dek, b64} {
		if bytes.Contains(r.logs.Bytes(), enc) {
			t.Fatalf("the log holds the DEK of Encrypt: %s", r.logs)
		}
	}
	if r.logs.Len() == 0 {
		t.Fatal("no call was logged")
	}
}

// A kmsd that answers with an error body that holds a marker must not reach the error that the API server logs.
func TestPluginErrorsHoldNoKmsdBody(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	marker := "MARKED-KMSD-BODY-0123456789"
	key, err := kms.GenerateTLS()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := kms.SelfSigned(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := kms.Pin(&key.PublicKey)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"` + marker + `"}`))
	})}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	writeConfig(t, r.cfg, "a", ln.Addr().String(), pin)
	ctx := context.Background()
	_, e1 := r.b.Status(ctx)
	_, e2 := r.b.Encrypt(ctx, "u", []byte("a data key"))
	_, e3 := r.b.Decrypt(ctx, "u", &service.DecryptRequest{KeyID: idA, Ciphertext: []byte("x")})
	for _, e := range []error{e1, e2, e3} {
		if e == nil || strings.Contains(e.Error(), marker) {
			t.Fatalf("error %v", e)
		}
	}
	if bytes.Contains(r.logs.Bytes(), []byte(marker)) {
		t.Fatalf("the log holds the body: %s", r.logs)
	}
}

// packageVars lists the package-level variables of the non-test files of dir that are not in allowed.
func packageVars(t *testing.T, dir string, allowed map[string]bool) []string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok || g.Tok != token.VAR {
					continue
				}
				for _, sp := range g.Specs {
					for _, n := range sp.(*ast.ValueSpec).Names {
						if !allowed[n.Name] {
							out = append(out, n.Name)
						}
					}
				}
			}
		}
	}
	return out
}

// The package keeps no state between calls: no package-level variable other than the compiled patterns and one fixed error.
func TestPluginHasNoPackageState(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{"clusterRE": true, "pinRE": true, "kmsdRE": true, "codeRE": true, "errScanInput": true, "_": true}
	if got := packageVars(t, ".", allowed); len(got) != 0 {
		t.Fatalf("package-level variables that a result could outlive a call in: %v", got)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte("package main\n\nvar lastResult []byte\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := packageVars(t, dir, allowed); len(got) != 1 || got[0] != "lastResult" {
		t.Fatalf("the check does not see a package variable: %v", got)
	}
}

// bigRange streams an etcdctl range of n values of size bytes, with a few under each of two key_ids and some plain.
type bigRange struct {
	n, size, i int
	buf        []byte
	stage      int
}

func (r *bigRange) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		switch {
		case r.stage == 0:
			r.buf, r.stage = []byte(`{"header":{},"kvs":[`), 1
		case r.stage == 1 && r.i < r.n:
			var v []byte
			switch r.i % 3 {
			case 0:
				v = encryptedObject(idA, bytes.Repeat([]byte{'x'}, r.size))
			case 1:
				v = encryptedObject(idB, bytes.Repeat([]byte{'y'}, r.size))
			default:
				v = bytes.Repeat([]byte{'z'}, r.size)
			}
			kv, _ := json.Marshal(map[string]any{"key": []byte(fmt.Sprintf("/registry/secrets/ns/s%d", r.i)), "value": v})
			if r.i > 0 {
				kv = append([]byte(","), kv...)
			}
			r.buf, r.i = kv, r.i+1
		case r.stage == 1:
			r.buf, r.stage = []byte(fmt.Sprintf(`],"count":%d}`, r.n)), 2
		default:
			return 0, io.EOF
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func TestScanMemoryStaysBounded(t *testing.T) {
	// Not parallel: the measure reads the heap of the whole process. The limit comes from execute, never from the test.
	t.Cleanup(func() { debug.SetMemoryLimit(math.MaxInt64) })
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc)
				time.Sleep(time.Millisecond)
			}
		}
	}()
	var out bytes.Buffer
	code := execute(context.Background(), []string{"scan"}, &bigRange{n: 20000, size: 2000}, &out, &bytes.Buffer{})
	close(stop)
	<-done
	if got := debug.SetMemoryLimit(-1); got != scanMemoryLimit {
		t.Fatalf("scan did not set its own memory limit: %d", got)
	}
	if code != 0 {
		t.Fatalf("scan exit %d: %s", code, out.String())
	}
	var res scanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.ByKeyID[idA] != 6667 || res.ByKeyID[idB] != 6667 || res.Plain != 6666 {
		t.Fatalf("counts: %+v", res)
	}
	if out.Len() > 200 || strings.Contains(out.String(), "xxxx") {
		t.Fatalf("the output is not counts only (%d bytes)", out.Len())
	}
	grown := int64(peak) - int64(base.HeapAlloc)
	if grown > scanMemoryLimit {
		t.Fatalf("the heap grew by %d bytes for a range of about 40 MB, and the limit is %d", grown, scanMemoryLimit)
	}
}
