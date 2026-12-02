package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

func ksSeed(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

// ksFiles writes an op key dir that holds the key of seed 60, a trust bundle file, and the three pin
// files. The mgmt-keys pin holds the op key unless other is set. It returns the args and the pin dir.
func ksFiles(t *testing.T, other bool) (args []string, pins string) {
	t.Helper()
	opDir := t.TempDir()
	opKey := ksSeed(60)
	if other {
		opKey = ksSeed(61)
	}
	if err := os.WriteFile(filepath.Join(opDir, "op.pub"), []byte(base64.StdEncoding.EncodeToString(ksSeed(60).Public().(ed25519.PublicKey))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := rootBundleFile(t)
	roots, err := loadPEM(bundle)
	if err != nil {
		t.Fatal(err)
	}
	rec := keyset.Set{Class: keyset.ClassRecovery, Env: "dev", Version: keyset.Version{Epoch: 1, Counter: 1}}
	for i := range 5 {
		rec.Keys = append(rec.Keys, keyset.Key{ID: fmt.Sprintf("recovery-%d", i+1), Kind: keyset.KindEd25519,
			Data: base64.StdEncoding.EncodeToString(ksSeed(byte(11 + i)).Public().(ed25519.PublicKey))})
	}
	pub := opKey.Public().(ed25519.PublicKey)
	mgmt := keyset.Set{Class: keyset.ClassMgmtKeys, Env: "dev", Version: keyset.Version{Epoch: 1, Counter: 1},
		Keys: []keyset.Key{{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}}}
	rootSet := keyset.Set{Class: keyset.ClassEnvRoots, Env: "dev", Version: keyset.Version{Epoch: 1, Counter: 1}}
	for _, c := range roots {
		rootSet.Keys = append(rootSet.Keys, keyset.Key{ID: rootID(c), Kind: keyset.KindX509, Data: base64.StdEncoding.EncodeToString(c.Raw)})
	}
	pins = t.TempDir()
	for _, s := range []keyset.Set{rec, mgmt, rootSet} {
		env, err := keyset.Sign(s, "recovery-1", ksSeed(11))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pins, s.Class+".json"), append(env, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return gatewayArgs(gwAddr, "127.0.0.1:2", gwID, bundle, opDir), pins
}

// rootBundleFile writes a trust bundle with one root that carries the URI SAN of the trust domain
// of the env, which a root of an env-roots set needs.
func rootBundleFile(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://dev.env.poc.internal")
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tmpl := &x509.Certificate{
		SerialNumber: n, Subject: pkix.Name{CommonName: "root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func rootID(c *x509.Certificate) string {
	return fmt.Sprintf("%x", sha256.Sum256(c.Raw))[:16]
}

func TestCelldKeysetFlags(t *testing.T) {
	state := []string{"--keyset-state-configmap", "cell-ops-system/keyset-state"}
	t.Run("pins seed the state", func(t *testing.T) {
		args, pins := ksFiles(t, false)
		client := fake.NewClientset()
		st, _ := statusWith(t, client, append(args, append(state, "--keysets-pin-dir", pins)...))
		if len(st.KeySets) != 3 || st.Epoch != 0 {
			t.Fatalf("status key sets %v epoch %d, want three classes and epoch 0", st.KeySets, st.Epoch)
		}
		cm, err := client.CoreV1().ConfigMaps("cell-ops-system").Get(t.Context(), "keyset-state", metav1.GetOptions{})
		if err != nil || cm.Data[keyset.KeysetsKey] == "" {
			t.Fatalf("key set state %+v, %v", cm, err)
		}
	})
	t.Run("a pin file that is absent is no pin", func(t *testing.T) {
		args, pins := ksFiles(t, false)
		if err := os.Remove(filepath.Join(pins, "env-roots.json")); err != nil {
			t.Fatal(err)
		}
		st, out := statusWith(t, fake.NewClientset(), append(args, append(state, "--keysets-pin-dir", pins)...))
		if len(st.KeySets) != 2 || !strings.Contains(out, "no key set pin") {
			t.Fatalf("status key sets %v, log %s", st.KeySets, out)
		}
	})
	t.Run("a mgmt-keys pin with no operation key is refused", func(t *testing.T) {
		args, pins := ksFiles(t, true)
		st, out := statusWith(t, fake.NewClientset(), append(args, append(state, "--keysets-pin-dir", pins)...))
		if _, held := st.KeySets[keyset.ClassMgmtKeys]; held || !strings.Contains(out, "keyset_refused") {
			t.Fatalf("status key sets %v, log %s", st.KeySets, out)
		}
	})
	t.Run("a pin file of another class is refused", func(t *testing.T) {
		args, pins := ksFiles(t, false)
		raw, _ := os.ReadFile(filepath.Join(pins, "mgmt-keys.json"))
		if err := os.WriteFile(filepath.Join(pins, "recovery.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		st, _ := statusWith(t, fake.NewClientset(), append(args, append(state, "--keysets-pin-dir", pins)...))
		if _, held := st.KeySets[keyset.ClassRecovery]; held {
			t.Fatalf("status key sets %v", st.KeySets)
		}
	})
	t.Run("without the flags there is no key set state", func(t *testing.T) {
		client := fake.NewClientset()
		st, _ := statusWith(t, client, validArgs(t))
		if st.KeySets != nil || st.Epoch != 0 {
			t.Fatalf("status %+v", st)
		}
		if _, err := client.CoreV1().ConfigMaps("cell-ops-system").Get(t.Context(), "keyset-state", metav1.GetOptions{}); err == nil {
			t.Fatal("celld wrote a key set state without the flags")
		}
	})
	t.Run("bad flags", func(t *testing.T) {
		for name, extra := range map[string][]string{
			"pin dir without a state":     {"--keysets-pin-dir", t.TempDir()},
			"targets without a state":     {"--trust-bundle-targets", "a/b=c"},
			"state without a slash":       {"--keyset-state-configmap", "keyset-state"},
			"state with an empty name":    {"--keyset-state-configmap", "cell-ops-system/"},
			"target without a deployment": append([]string{"--trust-bundle-targets", "a/b"}, state...),
			"target without a namespace":  append([]string{"--trust-bundle-targets", "b=c"}, state...),
			"the same target twice":       append([]string{"--trust-bundle-targets", "a/b=c,a/b=d"}, state...),
		} {
			t.Run(name, func(t *testing.T) {
				var out bytes.Buffer
				if code := execute(t.Context(), append(validArgs(t), extra...), &out, testDeps(testTelemetry(discard()))); code != 1 {
					t.Fatalf("exit code %d, want 1; output %s", code, out.String())
				}
			})
		}
	})
	t.Run("targets parse", func(t *testing.T) {
		o, err := parseOptions(append(validArgs(t), append(state, "--trust-bundle-targets",
			"cell-identity-system/spire-trust-bundle=celld,argocd/spire-trust-bundle-argocd-agent=argocd-agent")...), testEnv)
		if err != nil || len(o.bundleTargets) != 2 || o.bundleTargets[0].Deployment != "celld" {
			t.Fatalf("%+v, %v", o.bundleTargets, err)
		}
	})
}
