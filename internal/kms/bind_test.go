package kms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// client signs a client certificate with subject cn in the organisations orgs.
func (ca testCA) client(t *testing.T, cn string, orgs ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn, Organization: orgs},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca testCA) node(t *testing.T, cluster string) tls.Certificate {
	return ca.client(t, "system:node:"+cluster+"-control-plane", "system:nodes")
}

func leafOf(t *testing.T, c tls.Certificate) []*x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{cert}
}

func TestBindingsAuthenticate(t *testing.T) {
	t.Parallel()
	caA, caB := newCA(t, "kubernetes-a"), newCA(t, "kubernetes-b")
	b := NewBindings()
	if err := b.Bind("a", caA.pem); err != nil {
		t.Fatal(err)
	}
	if err := b.Bind("b", caB.pem); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got, err := b.Authenticate(leafOf(t, caA.node(t, "a")), now); err != nil || got != "a" {
		t.Fatalf("a node of a: %q %v", got, err)
	}
	denied := map[string][]*x509.Certificate{
		"a node of b under the CA of a":       leafOf(t, caA.node(t, "b")),
		"a node of c, which is not bound":     leafOf(t, caA.node(t, "c")),
		"a worker node":                       leafOf(t, caA.client(t, "system:node:a-worker", "system:nodes")),
		"a user":                              leafOf(t, caA.client(t, "kubernetes-admin", "kubeadm:cluster-admins")),
		"no group":                            leafOf(t, caA.client(t, "system:node:a-control-plane")),
		"another group":                       leafOf(t, caA.client(t, "system:node:a-control-plane", "system:masters")),
		"a foreign CA":                        leafOf(t, newCA(t, "kubernetes-a").node(t, "a")),
		"no certificate":                      nil,
		"an empty subject":                    leafOf(t, caA.client(t, "", "system:nodes")),
		"the prefix with no cluster":          leafOf(t, caA.client(t, "system:node:-control-plane", "system:nodes")),
		"a double suffix":                     leafOf(t, caA.client(t, "system:node:a-control-plane-control-plane", "system:nodes")),
		"an expired certificate checked late": leafOf(t, caA.node(t, "a")),
	}
	for name, chain := range denied {
		at := now
		if strings.Contains(name, "late") {
			at = now.Add(48 * time.Hour)
		}
		if got, err := b.Authenticate(chain, at); err == nil {
			t.Errorf("%s: authenticated as %q", name, got)
		}
	}
}

func TestBindingsHoldPublicDataOnly(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "kubernetes-a")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(ca.key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	b := NewBindings()
	for name, in := range map[string]string{
		"a private key beside the CA": ca.pem + keyPEM,
		"a private key alone":         keyPEM,
		"trailing text":               ca.pem + "KMS-KEK:a:" + idA + ":AAAA",
		"leading text":                "note\n" + ca.pem,
		"empty":                       "",
		"a header":                    strings.Replace(ca.pem, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1),
		"a leaf certificate":          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caLeaf(t, ca)})),
	} {
		if err := b.Bind("a", in); err == nil {
			t.Errorf("%s: Bind took it", name)
		}
	}
	if err := b.Bind("A_", ca.pem); err == nil {
		t.Error("Bind took an invalid cluster name")
	}
	if err := b.Bind("a", ca.pem); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kms", "bindings.json")
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "PRIVATE") || strings.Contains(string(data), "KMS-") {
		t.Fatalf("the bindings file holds private data:\n%s", data)
	}
	loaded := NewBindings()
	if err := loaded.Load(path); err != nil {
		t.Fatal(err)
	}
	if got, err := loaded.Authenticate(leafOf(t, ca.node(t, "a")), time.Now()); err != nil || got != "a" {
		t.Fatalf("after Load: %q %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"clusters":{"a":{"ca":"x"}},"extra":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewBindings().Load(path); err == nil {
		t.Fatal("Load took an unknown field")
	}
	if err := NewBindings().Load(filepath.Join(t.TempDir(), "absent.json")); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
}

func caLeaf(t *testing.T, ca testCA) []byte {
	return ca.node(t, "a").Certificate[0]
}

func TestRebindReplacesTheCA(t *testing.T) {
	t.Parallel()
	old, fresh := newCA(t, "old"), newCA(t, "fresh")
	b := NewBindings()
	_ = b.Bind("a", old.pem)
	_ = b.Bind("a", fresh.pem)
	if _, err := b.Authenticate(leafOf(t, old.node(t, "a")), time.Now()); err == nil {
		t.Fatal("the old CA still authenticates after a rebind")
	}
	if _, err := b.Authenticate(leafOf(t, fresh.node(t, "a")), time.Now()); err != nil {
		t.Fatal(err)
	}
}
