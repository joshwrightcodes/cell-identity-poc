package kms

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rig struct {
	t    *testing.T
	ring KeyRing
	bind *Bindings
	addr string
	pin  string
	cas  map[string]testCA
}

func newRig(t *testing.T, clusters ...string) *rig {
	t.Helper()
	r := &rig{t: t, ring: NewKeyRing(), bind: NewBindings(), cas: map[string]testCA{}}
	for i, c := range clusters {
		r.cas[c] = newCA(t, "kubernetes-"+c)
		if err := r.bind.Bind(c, r.cas[c].pem); err != nil {
			t.Fatal(err)
		}
		if err := r.ring.AddKEK(c, idA, key(byte(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	tlsKey, err := GenerateTLS()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SelfSigned(tlsKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.pin, _ = Pin(&tlsKey.PublicKey)
	srv := &Server{Ring: r.ring, Bindings: r.bind, ServerCert: func() (*tls.Certificate, error) { return &cert, nil }}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	hs := srv.Serve()
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	r.addr = ln.Addr().String()
	return r
}

// client returns an HTTP client that pins the key of the server, as the plugin does, and presents cert when it has one.
func (r *rig) client(cert *tls.Certificate, min, max uint16) *http.Client {
	cfg := &tls.Config{
		InsecureSkipVerify: true, MinVersion: min, MaxVersion: max,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if PinOfCertificate(c) != r.pin {
				return errors.New("pin mismatch")
			}
			return nil
		},
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}, Timeout: 5 * time.Second}
}

// call posts body to path. The query names claimCluster: a client may claim any cluster, and the server must ignore it.
func (r *rig) call(c *http.Client, path, claimCluster string, body any) (int, string) {
	r.t.Helper()
	data, _ := json.Marshal(body)
	resp, err := c.Post("https://"+r.addr+path+"?cluster="+claimCluster, "application/json", bytes.NewReader(data))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (r *rig) ok(c *http.Client, path, claimCluster string, body any, into any) {
	r.t.Helper()
	status, out := r.call(c, path, claimCluster, body)
	if status != http.StatusOK {
		r.t.Fatalf("%s: status %d: %s", path, status, out)
	}
	if into != nil {
		if err := json.Unmarshal([]byte(out), into); err != nil {
			r.t.Fatal(err)
		}
	}
}

func TestKmsdServesWrapUnwrapStatus(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a")
	cert := r.cas["a"].node(t, "a")
	c := r.client(&cert, tls.VersionTLS13, tls.VersionTLS13)
	var st StatusResponse
	r.ok(c, PathStatus, "a", nil, &st)
	if st.KeyID != idA || !st.Healthy {
		t.Fatalf("status: %+v", st)
	}
	var w WrapResponse
	r.ok(c, PathWrap, "a", WrapRequest{Plaintext: []byte("a data key")}, &w)
	if w.KeyID != idA {
		t.Fatalf("wrap key_id: %s", w.KeyID)
	}
	var u UnwrapResponse
	r.ok(c, PathUnwrap, "a", UnwrapRequest{KeyID: w.KeyID, Ciphertext: w.Ciphertext}, &u)
	if string(u.Plaintext) != "a data key" {
		t.Fatalf("unwrap: %q", u.Plaintext)
	}
	if status, _ := r.call(c, PathUnwrap, "a", map[string]any{"key_id": idA, "ciphertext": "AAAA", "cluster": "a"}); status != http.StatusBadRequest {
		t.Fatalf("an unknown body field: status %d", status)
	}
	if status, _ := r.call(c, PathWrap, "a", WrapRequest{}); status != http.StatusBadRequest {
		t.Fatalf("an empty wrap: status %d", status)
	}
	if status, _ := r.call(c, PathUnwrap, "a", UnwrapRequest{KeyID: idC, Ciphertext: w.Ciphertext}); status != http.StatusBadRequest {
		t.Fatalf("an unknown key_id: status %d", status)
	}
	resp, err := c.Get("https://" + r.addr + PathWrap)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET wrap: status %d", resp.StatusCode)
	}
}

func TestKmsdBindsClientToItsCluster(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a", "b")
	ca, cb := r.cas["a"].node(t, "a"), r.cas["b"].node(t, "b")
	clientA := r.client(&ca, tls.VersionTLS13, tls.VersionTLS13)
	clientB := r.client(&cb, tls.VersionTLS13, tls.VersionTLS13)

	var wa WrapResponse
	r.ok(clientA, PathWrap, "a", WrapRequest{Plaintext: []byte("secret of a")}, &wa)
	// The client of b names cluster a in the request. The server answers for b.
	status, out := r.call(clientB, PathUnwrap, "a", UnwrapRequest{KeyID: wa.KeyID, Ciphertext: wa.Ciphertext})
	if status == http.StatusOK || strings.Contains(out, "plaintext") {
		t.Fatalf("the client of b unwrapped a wrap of a: %d %s", status, out)
	}
	var wb WrapResponse
	r.ok(clientB, PathWrap, "a", WrapRequest{Plaintext: []byte("secret of b")}, &wb)
	var u UnwrapResponse
	r.ok(clientB, PathUnwrap, "b", UnwrapRequest{KeyID: wb.KeyID, Ciphertext: wb.Ciphertext}, &u)
	if string(u.Plaintext) != "secret of b" {
		t.Fatalf("b under b: %q", u.Plaintext)
	}
	if status, _ := r.call(clientA, PathUnwrap, "b", UnwrapRequest{KeyID: wb.KeyID, Ciphertext: wb.Ciphertext}); status == http.StatusOK {
		t.Fatal("the client of a unwrapped a wrap of b")
	}
	var st StatusResponse
	r.ok(clientB, PathStatus, "a", nil, &st)
	if st.KeyID != idA {
		t.Fatalf("status: %+v", st)
	}
}

func TestKmsdRefusesForeignNode(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a", "b")
	foreignCA := newCA(t, "kubernetes-a")
	okCert := r.cas["a"].node(t, "a")
	var w WrapResponse
	r.ok(r.client(&okCert, tls.VersionTLS13, tls.VersionTLS13), PathWrap, "a", WrapRequest{Plaintext: []byte("dek")}, &w)

	foreign := foreignCA.node(t, "a")
	wrongSubject := r.cas["a"].client(t, "system:node:evil", "system:nodes")
	user := r.cas["a"].client(t, "kubernetes-admin", "kubeadm:cluster-admins")
	nodeOfB := r.cas["a"].node(t, "b")
	for name, cert := range map[string]*tls.Certificate{
		"a certificate of another cluster CA": &foreign,
		"a bound CA with another subject":     &wrongSubject,
		"a bound CA with a user subject":      &user,
		"the CA of a with the subject of b":   &nodeOfB,
		"no client certificate":               nil,
	} {
		c := r.client(cert, tls.VersionTLS13, tls.VersionTLS13)
		for _, claim := range []string{"a", "b"} {
			for path, body := range map[string]any{
				PathStatus: nil, PathWrap: WrapRequest{Plaintext: []byte("x")}, PathUnwrap: UnwrapRequest{KeyID: w.KeyID, Ciphertext: w.Ciphertext},
			} {
				status, out := r.call(c, path, claim, body)
				if status != http.StatusUnauthorized || strings.Contains(out, "plaintext") || strings.Contains(out, "key_id") {
					t.Errorf("%s, %s as %s: status %d %s, want 401 and no data", name, path, claim, status, out)
				}
			}
		}
	}
}

func TestKmsdTLS13Only(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a")
	cert := r.cas["a"].node(t, "a")
	if status, out := r.call(r.client(&cert, tls.VersionTLS12, tls.VersionTLS12), PathStatus, "a", nil); status != 0 {
		t.Fatalf("a TLS 1.2 client got an answer: %d %s", status, out)
	}
	conn, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("version %x", conn.ConnectionState().Version)
	}
	cfg := (&Server{}).TLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion %x", cfg.MinVersion)
	}
}

func TestKmsdClientPinsTheServerKey(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a")
	cert := r.cas["a"].node(t, "a")
	c := r.client(&cert, tls.VersionTLS13, tls.VersionTLS13)
	r.ok(c, PathStatus, "a", nil, nil)
	r.pin = strings.Repeat("0", 64)
	if status, _ := r.call(r.client(&cert, tls.VersionTLS13, tls.VersionTLS13), PathStatus, "a", nil); status != 0 {
		t.Fatalf("a client with a wrong pin got an answer: %d", status)
	}
}

func TestKmsdRefusesWrapWithNoKEK(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a")
	ca := r.cas["a"]
	if err := r.bind.Bind("c", ca.pem); err != nil {
		t.Fatal(err)
	}
	cert := ca.node(t, "c")
	c := r.client(&cert, tls.VersionTLS13, tls.VersionTLS13)
	for path, body := range map[string]any{PathStatus: nil, PathWrap: WrapRequest{Plaintext: []byte("x")}} {
		if status, out := r.call(c, path, "c", body); status != http.StatusServiceUnavailable || !strings.Contains(out, "no_kek") {
			t.Fatalf("%s: %d %s", path, status, out)
		}
	}
}

func TestKmsdRetiredKeyAnswersGone(t *testing.T) {
	t.Parallel()
	r := newRig(t, "a")
	cert := r.cas["a"].node(t, "a")
	c := r.client(&cert, tls.VersionTLS13, tls.VersionTLS13)
	var w WrapResponse
	r.ok(c, PathWrap, "a", WrapRequest{Plaintext: []byte("dek")}, &w)
	_ = r.ring.AddKEK("a", idB, key(9))
	_ = r.ring.Promote("a", idB)
	_ = r.ring.Retire("a", idA)
	if status, out := r.call(c, PathUnwrap, "a", UnwrapRequest{KeyID: w.KeyID, Ciphertext: w.Ciphertext}); status != http.StatusGone || !strings.Contains(out, "key_retired") {
		t.Fatalf("%d %s", status, out)
	}
	var st StatusResponse
	r.ok(c, PathStatus, "a", nil, &st)
	if st.KeyID != idB {
		t.Fatalf("status key_id %s", st.KeyID)
	}
}
