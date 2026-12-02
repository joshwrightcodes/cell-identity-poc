package executor

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/approvestore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const ksEnv = "dev"

var recoveryPriv = []ed25519.PrivateKey{seedKey(11), seedKey(12), seedKey(13), seedKey(14), seedKey(15)}

type signer struct {
	id  string
	key ed25519.PrivateKey
}

func recSigner(i int) signer { return signer{fmt.Sprintf("recovery-%d", i+1), recoveryPriv[i]} }

func pubB64(k ed25519.PrivateKey) string { return base64.StdEncoding.EncodeToString(apprPub(k)) }

func recoverySet(v keyset.Version, prev string) keyset.Set {
	s := keyset.Set{Class: keyset.ClassRecovery, Env: ksEnv, Version: v, PreviousSHA256: prev}
	for i, k := range recoveryPriv {
		s.Keys = append(s.Keys, keyset.Key{ID: fmt.Sprintf("recovery-%d", i+1), Kind: keyset.KindEd25519, Data: pubB64(k)})
	}
	return s
}

func mgmtSet(v keyset.Version, prev string, keys ...ed25519.PrivateKey) keyset.Set {
	s := keyset.Set{Class: keyset.ClassMgmtKeys, Env: ksEnv, Version: v, PreviousSHA256: prev}
	for _, k := range keys {
		s.Keys = append(s.Keys, keyset.Key{ID: keyset.MgmtKeyID(apprPub(k)), Kind: keyset.KindEd25519, Data: pubB64(k)})
	}
	if len(s.Keys) == 2 && s.Keys[0].ID > s.Keys[1].ID {
		s.Keys[0], s.Keys[1] = s.Keys[1], s.Keys[0]
	}
	return s
}

func newRootCert(t *testing.T) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://" + ksEnv + ".env.poc.internal")
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tmpl := &x509.Certificate{
		SerialNumber: n, Subject: pkix.Name{CommonName: "root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func rootsSet(v keyset.Version, prev string, certs ...*x509.Certificate) keyset.Set {
	s := keyset.Set{Class: keyset.ClassEnvRoots, Env: ksEnv, Version: v, PreviousSHA256: prev}
	for _, c := range certs {
		s.Keys = append(s.Keys, keyset.Key{ID: fmt.Sprintf("%x", sha256.Sum256(c.Raw))[:16], Kind: keyset.KindX509, Data: base64.StdEncoding.EncodeToString(c.Raw)})
	}
	if len(s.Keys) == 2 && s.Keys[0].ID > s.Keys[1].ID {
		s.Keys[0], s.Keys[1] = s.Keys[1], s.Keys[0]
	}
	return s
}

func signSet(t *testing.T, s keyset.Set, by ...signer) []byte {
	t.Helper()
	env, err := keyset.Sign(s, by[0].id, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, keyset.PayloadType, g.id, g.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func quorum() []signer { return []signer{recSigner(0), recSigner(1), recSigner(2)} }

func statementOf(t *testing.T, epoch uint64, by ...signer) []byte {
	t.Helper()
	body, _ := json.Marshal(keyset.Statement{Env: ksEnv, Epoch: epoch, IssuedAt: time.Now().UTC()})
	env, err := record.SignEnvelopeAs(keyset.EpochPayloadType, by[0].id, body, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, keyset.EpochPayloadType, g.id, g.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// ksRecord signs a record of the cell that carries key sets, an epoch statement and approvers.
func ksRecord(t *testing.T, key ed25519.PrivateKey, cell, env string, sets [][]byte, proof []byte, approvers json.RawMessage) []byte {
	t.Helper()
	x := base64.RawURLEncoding.EncodeToString(apprPub(key))
	c := record.Cell{
		Name: cell, Env: env, Issuer: "https://issuer.test", Epoch: 1, Counter: 1, Approvers: approvers, EpochProof: proof,
		JWKS: json.RawMessage(fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, x)),
	}
	for _, s := range sets {
		c.KeySets = append(c.KeySets, s)
	}
	out, err := record.Sign(c, key)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var bundleTargets = []keyset.BundleTarget{
	{ConfigMap: types.NamespacedName{Namespace: "argocd", Name: "spire-trust-bundle-argocd-agent"}, Deployment: "argocd-agent"},
	{ConfigMap: types.NamespacedName{Namespace: DefaultNamespace, Name: "spire-trust-bundle"}, Deployment: "celld"},
}

// ksFix is an executor that holds the three genesis sets of the pins.
type ksFix struct {
	r        *rig
	e        *Executor
	ks       *keyset.Store
	ap       *approvestore.Store
	root1    *x509.Certificate
	recovery keyset.Held
	mgmt     keyset.Held
	roots    keyset.Held
	dir      []byte
}

type ksOpt struct {
	noApprovals bool
	bundles     bool
	meter       *sdkmetric.ManualReader
	mod         func(*Config)
}

func newKS(t *testing.T, o ksOpt) *ksFix { return newKSOn(t, newRig(t), o) }

func newKSOn(t *testing.T, r *rig, o ksOpt) *ksFix {
	t.Helper()
	f := &ksFix{r: r, root1: newRootCert(t)}
	f.ks = &keyset.Store{Client: r.client, Namespace: DefaultNamespace, Name: "keyset-state", Env: ksEnv}
	var mods []func(*Config)
	mods = append(mods, func(c *Config) { c.Keysets, c.PinRoots = f.ks, []*x509.Certificate{f.root1} })
	if !o.noApprovals {
		f.ap = r.approvals()
		f.ks.Directory = f.ap
		mods = append(mods, func(c *Config) { c.Approvals = f.ap })
	}
	if o.bundles {
		for _, tg := range bundleTargets {
			for _, obj := range []any{
				&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: tg.ConfigMap.Namespace, Name: tg.ConfigMap.Name}, Data: map[string]string{"bundle.crt": "old"}},
				&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: tg.ConfigMap.Namespace, Name: tg.Deployment}},
			} {
				switch x := obj.(type) {
				case *corev1.ConfigMap:
					_, _ = r.client.CoreV1().ConfigMaps(x.Namespace).Create(t.Context(), x, metav1.CreateOptions{})
				case *appsv1.Deployment:
					_, _ = r.client.AppsV1().Deployments(x.Namespace).Create(t.Context(), x, metav1.CreateOptions{})
				}
			}
		}
		mods = append(mods, func(c *Config) { c.Bundles = &keyset.BundleWriter{Client: r.client, Targets: bundleTargets} })
	}
	if o.meter != nil {
		mods = append(mods, func(c *Config) {
			c.Meter = sdkmetric.NewMeterProvider(sdkmetric.WithReader(o.meter)).Meter("test")
		})
	}
	if o.mod != nil {
		mods = append(mods, o.mod)
	}
	f.e = r.executor("uid-1", mods...)
	f.recovery = parsed(t, signSet(t, recoverySet(keyset.Version{Epoch: 1, Counter: 1}, ""), recSigner(0)))
	f.mgmt = parsed(t, signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 1}, "", r.priv), recSigner(0)))
	f.roots = parsed(t, signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 1}, "", f.root1), recSigner(0)))
	for _, h := range []keyset.Held{f.recovery, f.mgmt, f.roots} {
		if err := f.e.TakeKeysetPin(t.Context(), h.Set.Class, h.Envelope); err != nil {
			t.Fatal(err)
		}
	}
	if f.ap != nil {
		f.dir = genesisEnv(t, r.priv)
		if err := f.e.TakePin(t.Context(), f.dir); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func parsed(t *testing.T, env []byte) keyset.Held {
	t.Helper()
	h, _, err := keyset.Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f *ksFix) version(class string) keyset.Version {
	v, _ := f.ks.Current(class)
	return v
}

// mgmt2 is the quorum-signed set that adds key to the held mgmt-keys set.
func (f *ksFix) mgmt2(t *testing.T, add ed25519.PrivateKey, by ...signer) []byte {
	t.Helper()
	return signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 2}, f.mgmt.PayloadSHA256, f.r.priv, add), by...)
}

func counterBy(t *testing.T, reader *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					c, _ := dp.Attributes.Value("class")
					de, _ := dp.Attributes.Value("detail")
					out[c.AsString()+"/"+de.AsString()] += dp.Value
				}
			case metricdata.Gauge[int64]:
				for _, dp := range d.DataPoints {
					c, _ := dp.Attributes.Value("class")
					out[c.AsString()] = dp.Value
				}
			}
		}
	}
	return out
}

func TestFrameKeysetsBeforeRecord(t *testing.T) {
	f := newKS(t, ksOpt{})
	newKey := seedKey(40)
	d2 := nextEnv(t, f.dir, newKey)
	set2 := f.mgmt2(t, newKey, quorum()...)
	t.Run("without_the_set_the_new_key_is_refused", func(t *testing.T) {
		f.e.TakeRecord(t.Context(), ksRecord(t, newKey, "cell-1", ksEnv, nil, nil, chainJSON(d2)))
		if got := heldVersion(t, f.ap); got != v(1) {
			t.Fatalf("directory %+v: a record under an unheld key applied", got)
		}
	})
	t.Run("set_then_record", func(t *testing.T) {
		f.e.TakeRecord(t.Context(), ksRecord(t, newKey, "cell-1", ksEnv, [][]byte{set2}, nil, chainJSON(d2)))
		if got := f.version(keyset.ClassMgmtKeys); got.Counter != 2 {
			t.Fatalf("mgmt-keys %+v, want 1.2", got)
		}
		if got := heldVersion(t, f.ap); got != v(2) {
			t.Fatalf("directory %+v, want 1.2: the record under the new key did not verify after its set applied", got)
		}
	})
	t.Run("a_key_outside_the_held_set_is_refused", func(t *testing.T) {
		rogue := seedKey(77)
		d3 := nextEnv(t, d2, rogue)
		f.e.TakeRecord(t.Context(), ksRecord(t, rogue, "cell-1", ksEnv, nil, nil, chainJSON(d3)))
		if got := heldVersion(t, f.ap); got != v(2) {
			t.Fatalf("directory %+v, want 1.2", got)
		}
	})
}

func TestFrameLowerKeysetRefused(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	newKey := seedKey(40)
	set2 := f.mgmt2(t, newKey, quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 2 {
		t.Fatalf("mgmt-keys %+v, want 1.2", got)
	}
	t.Run("chain_below_the_held_version_is_no_refusal", func(t *testing.T) {
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{f.mgmt.Envelope, set2}, nil, nil))
		if n := counterBy(t, reader, "celld.keysets.refused"); len(n) != 0 {
			t.Fatalf("refusals %v", n)
		}
	})
	t.Run("latest_below_the_held_version", func(t *testing.T) {
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{f.mgmt.Envelope}, nil, nil))
		if got := f.version(keyset.ClassMgmtKeys); got.Counter != 2 {
			t.Fatalf("mgmt-keys %+v, want 1.2", got)
		}
		if n := counterBy(t, reader, "celld.keysets.refused"); n["mgmt-keys/version"] != 1 {
			t.Fatalf("refusals %v, want one mgmt-keys/version", n)
		}
	})
}

func TestFrameTwoRecoverySignaturesRefused(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	set2 := f.mgmt2(t, seedKey(40), recSigner(0), recSigner(1))
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 1 {
		t.Fatalf("mgmt-keys %+v, want 1.1", got)
	}
	if n := counterBy(t, reader, "celld.keysets.refused"); n["mgmt-keys/signers"] != 1 {
		t.Fatalf("refusals %v, want one mgmt-keys/signers", n)
	}
}

func TestFrameStatementAdopted(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	proof := statementOf(t, 2, quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, proof, nil))
	if got := f.ks.Epoch(); got != 2 {
		t.Fatalf("epoch %d, want 2", got)
	}
	if got := counterBy(t, reader, "celld.epoch"); got[""] != 2 {
		t.Fatalf("epoch gauge %v", got)
	}
	bad := statementOf(t, 3, recSigner(0), recSigner(1))
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, bad, nil))
	if got := f.ks.Epoch(); got != 2 {
		t.Fatalf("epoch %d after a statement with two signatures, want 2", got)
	}
	if n := counterBy(t, reader, "celld.keysets.refused"); n["epoch/quorum"] != 1 {
		t.Fatalf("refusals %v", n)
	}
	t.Run("the_set_of_a_higher_epoch_follows_its_statement", func(t *testing.T) {
		up := signSet(t, mgmtSet(keyset.Version{Epoch: 2, Counter: 1}, f.mgmt.PayloadSHA256, f.r.priv, seedKey(40)), quorum()...)
		f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{up}, proof, nil))
		if got := f.version(keyset.ClassMgmtKeys); got != (keyset.Version{Epoch: 2, Counter: 1}) {
			t.Fatalf("mgmt-keys %+v, want 2.1", got)
		}
	})
}

func TestFrameOtherCellIgnored(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	set2 := f.mgmt2(t, seedKey(40), quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-2", ksEnv, [][]byte{set2}, statementOf(t, 2, quorum()...), nil))
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", "prod", [][]byte{set2}, nil, nil))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 1 || f.ks.Epoch() != 0 {
		t.Fatalf("mgmt-keys %+v epoch %d: a record of another cell applied", got, f.ks.Epoch())
	}
	if n := counterBy(t, reader, "celld.keysets.refused"); len(n) != 0 {
		t.Fatalf("refusals %v", n)
	}
}

func TestFrameChainOverMaxRefused(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	prev := f.mgmt.PayloadSHA256
	var chain [][]byte
	for c := uint64(2); c <= 2+keyset.MaxChain; c++ {
		env := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: c}, prev, f.r.priv, seedKey(byte(40+c))), quorum()...)
		chain = append(chain, env)
		prev = parsed(t, env).PayloadSHA256
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, chain, nil, nil))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 1 {
		t.Fatalf("mgmt-keys %+v: a chain of %d applied", got, len(chain))
	}
	if n := counterBy(t, reader, "celld.keysets.refused"); n["mgmt-keys/decode"] != 1 {
		t.Fatalf("refusals %v, want one mgmt-keys/decode", n)
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, chain[:keyset.MaxChain], nil, nil))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 1+keyset.MaxChain {
		t.Fatalf("mgmt-keys %+v, want a chain of %d to apply", got, keyset.MaxChain)
	}
}

func TestTakeRecordWithoutApprovals(t *testing.T) {
	f := newKS(t, ksOpt{noApprovals: true})
	newKey := seedKey(40)
	set2 := f.mgmt2(t, newKey, quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, newKey, "cell-1", ksEnv, [][]byte{set2}, statementOf(t, 2, quorum()...), chainJSON(genesisEnv(t, newKey))))
	if got := f.version(keyset.ClassMgmtKeys); got.Counter != 2 || f.ks.Epoch() != 2 {
		t.Fatalf("mgmt-keys %+v epoch %d: the key sets did not apply without an approval store", got, f.ks.Epoch())
	}
}

func TestFrameDirectoryByQuorum(t *testing.T) {
	f := newKS(t, ksOpt{})
	h, _, _ := approve.ParseDirectory(f.dir)
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	signBy := func(by ...signer) []byte {
		env, err := approve.SignDirectory(d, by[0].id, by[0].key)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range by[1:] {
			env = addDirSig(t, env, g)
		}
		return env
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, nil, chainJSON(signBy(recSigner(0), recSigner(1)))))
	if got := heldVersion(t, f.ap); got != v(1) {
		t.Fatalf("directory %+v: two recovery signatures applied", got)
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, nil, chainJSON(signBy(quorum()...))))
	if got := heldVersion(t, f.ap); got != v(2) {
		t.Fatalf("directory %+v, want 1.2 by the quorum with no mgmtd", got)
	}
}

func addDirSig(t *testing.T, env []byte, g signer) []byte {
	t.Helper()
	out, err := record.AddSignature(env, approve.DirectoryPayloadType, g.id, g.key)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKeysetPinGenesisWhenNoneHeld(t *testing.T) {
	f := newKS(t, ksOpt{})
	for class, want := range map[string]uint64{keyset.ClassRecovery: 1, keyset.ClassMgmtKeys: 1, keyset.ClassEnvRoots: 1} {
		if got := f.version(class); got.Counter != want {
			t.Errorf("%s: %+v", class, got)
		}
	}
	st := NewStatus("cell-1", "p", "u", "v", func() time.Time { return f.r.clock.Now() }, f.e)()
	if len(st.KeySets) != 3 {
		t.Fatalf("status key sets %v", st.KeySets)
	}
}

func TestKeysetPinCannotReplaceHeldSet(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	set2 := f.mgmt2(t, seedKey(40), quorum()...)
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
	other := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 1}, "", f.r.priv, seedKey(41)), recSigner(0))
	above := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 3}, parsed(t, set2).PayloadSHA256, f.r.priv), quorum()...)
	for name, pin := range map[string][]byte{"genesis": f.mgmt.Envelope, "other_genesis": other, "above": above} {
		if err := f.e.TakeKeysetPin(t.Context(), keyset.ClassMgmtKeys, pin); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		held, _ := f.ks.Set(t.Context(), keyset.ClassMgmtKeys)
		if held.PayloadSHA256 != parsed(t, set2).PayloadSHA256 {
			t.Fatalf("%s: the pin took the place of the held set", name)
		}
	}
}

func TestKeysetPinGenesisMustMatchFiles(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	r := newRig(t)
	ks := &keyset.Store{Client: r.client, Namespace: DefaultNamespace, Name: "keyset-state", Env: ksEnv}
	root := newRootCert(t)
	e := r.executor("uid-1", func(c *Config) {
		c.Keysets, c.PinRoots = ks, []*x509.Certificate{root}
		c.Meter = sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	})
	otherRoot := newRootCert(t)
	rows := []struct {
		name, class string
		env         []byte
		held        bool
		refused     string
	}{
		{"mgmt_keys_with_no_op_key", keyset.ClassMgmtKeys, signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 1}, "", seedKey(50)), recSigner(0)), false, "mgmt-keys/signers"},
		{"roots_unlike_the_bundle_file", keyset.ClassEnvRoots, signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 1}, "", otherRoot), recSigner(0)), false, "env-roots/signers"},
		{"roots_with_an_extra_root", keyset.ClassEnvRoots, signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 1}, "", root, otherRoot), recSigner(0)), false, "env-roots/signers"},
		{"file_of_another_class", keyset.ClassRecovery, signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 1}, "", r.priv), recSigner(0)), false, "recovery/class"},
		{"mgmt_keys_with_the_op_key", keyset.ClassMgmtKeys, signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 1}, "", r.priv, seedKey(50)), recSigner(0)), true, ""},
		{"roots_equal_to_the_bundle_file", keyset.ClassEnvRoots, signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 1}, "", root), recSigner(0)), true, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			before := counterBy(t, reader, "celld.keysets.refused")[row.refused]
			if err := e.TakeKeysetPin(t.Context(), row.class, row.env); err != nil {
				t.Fatal(err)
			}
			_, held := ks.Current(parsed(t, row.env).Set.Class)
			if row.held != held {
				t.Fatalf("held %v, want %v", held, row.held)
			}
			if row.refused != "" && counterBy(t, reader, "celld.keysets.refused")[row.refused] != before+1 {
				t.Fatalf("no refusal %s: %v", row.refused, counterBy(t, reader, "celld.keysets.refused"))
			}
		})
	}
}

func TestTrustBundleOnlyAfterVerify(t *testing.T) {
	f := newKS(t, ksOpt{bundles: true})
	root2 := newRootCert(t)
	set2 := signSet(t, rootsSet(keyset.Version{Epoch: 1, Counter: 2}, f.roots.PayloadSHA256, f.root1, root2), quorum()...)
	base := len(f.r.client.Actions())
	written := func() bool {
		for _, a := range f.r.client.Actions()[base:] {
			if a.GetResource().Resource == "configmaps" && a.GetVerb() == "update" {
				if cm := a.(clienttesting.UpdateAction).GetObject().(*corev1.ConfigMap); cm.Name == "spire-trust-bundle" {
					return true
				}
			}
			if a.GetResource().Resource == "deployments" {
				return true
			}
		}
		return false
	}
	// The set is right and the record is signed by a key that mgmtd does not hold.
	f.e.TakeRecord(t.Context(), ksRecord(t, seedKey(77), "cell-1", ksEnv, [][]byte{set2}, nil, nil))
	if got := f.version(keyset.ClassEnvRoots); got.Counter != 2 {
		t.Fatalf("env-roots %+v: the set verifies on its own signers", got)
	}
	if written() {
		t.Fatal("a trust bundle was written for a record that does not verify")
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{set2}, nil, nil))
	if !written() {
		t.Fatal("no trust bundle after a record that verifies")
	}
	for _, tg := range bundleTargets {
		cm, _ := f.r.client.CoreV1().ConfigMaps(tg.ConfigMap.Namespace).Get(t.Context(), tg.ConfigMap.Name, metav1.GetOptions{})
		want := string(keyset.PEM([]*x509.Certificate{f.root1, root2}))
		if cm.Data["bundle.crt"] != want && cm.Data["bundle.crt"] != string(keyset.PEM([]*x509.Certificate{root2, f.root1})) {
			t.Fatalf("%s holds %q", tg.ConfigMap, cm.Data["bundle.crt"])
		}
	}
}

func TestTrustBundleNoWriteWithoutChange(t *testing.T) {
	f := newKS(t, ksOpt{bundles: true})
	rec := ksRecord(t, f.r.priv, "cell-1", ksEnv, nil, nil, nil)
	f.e.TakeRecord(t.Context(), rec)
	base := len(f.r.client.Actions())
	f.e.TakeRecord(t.Context(), rec)
	f.e.TakeRecord(t.Context(), rec)
	for _, a := range f.r.client.Actions()[base:] {
		if a.GetResource().Resource == "deployments" || a.GetVerb() == "update" || a.GetVerb() == "create" {
			t.Fatalf("a repeated record wrote: %v", a)
		}
	}
}

func TestStatusCarriesKeysets(t *testing.T) {
	f := newKS(t, ksOpt{})
	status := NewStatus("cell-1", "p", "u", "v", func() time.Time { return f.r.clock.Now() }, f.e)
	st := status()
	if st.KeySets[keyset.ClassRecovery] != (keyset.Version{Epoch: 1, Counter: 1}) || st.Epoch != 0 {
		t.Fatalf("status %+v epoch %d: epoch 0 at genesis", st.KeySets, st.Epoch)
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{f.mgmt2(t, seedKey(40), quorum()...)}, statementOf(t, 2, quorum()...), nil))
	st = status()
	if st.KeySets[keyset.ClassMgmtKeys].Counter != 2 || st.Epoch != 2 {
		t.Fatalf("status %+v epoch %d", st.KeySets, st.Epoch)
	}
	plain := newRig(t).executor("uid-2")
	if s := NewStatus("cell-1", "p", "u", "v", func() time.Time { return time.Time{} }, plain)(); s.KeySets != nil || s.Epoch != 0 {
		t.Fatalf("status of a cell with no key sets: %+v", s)
	}
}

func TestKeysetsMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	f := newKS(t, ksOpt{meter: reader})
	got := counterBy(t, reader, "celld.keysets.version")
	if got["recovery"] != 1 || got["mgmt-keys"] != 1 || got["env-roots"] != 1 {
		t.Fatalf("gauge %v", got)
	}
	f.e.TakeRecord(t.Context(), ksRecord(t, f.r.priv, "cell-1", ksEnv, [][]byte{f.mgmt2(t, seedKey(40), quorum()...)}, nil, nil))
	if got := counterBy(t, reader, "celld.keysets.version"); got["mgmt-keys"] != 2 {
		t.Fatalf("gauge %v", got)
	}
}

func TestKeysetsBeforeWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.stop()
		var seen atomic.Uint64
		kinds := f.rig.kinds()
		kinds[testKind] = func(ctx context.Context, e *Executor, _ op.Operation) error {
			h, err := e.cfg.Keysets.Set(ctx, keyset.ClassMgmtKeys)
			if err != nil || h == nil {
				return fmt.Errorf("no mgmt-keys set: %v", err)
			}
			seen.Store(h.Set.Version.Counter)
			return nil
		}
		k := newKSOn(t, f.rig, ksOpt{mod: func(c *Config) { c.Kinds = kinds }})
		f.exec = k.e
		f.cfg.Exec = k.e
		rec := ksRecord(t, k.r.priv, "cell-1", ksEnv, [][]byte{k.mgmt2(t, seedKey(40), quorum()...)}, nil, nil)
		lease, opID := f.lease("l1", fence(1, 1))
		f.g.handler = func(s *gwStream) {
			s.loop(func(fr gwapi.Frame) bool {
				if fr.Type != gwapi.TypeClaim {
					return false
				}
				_ = s.send(gwapi.Frame{Type: gwapi.TypeRecord, Envelope: rec})
				_ = s.send(lease)
				return true
			})
		}
		f.start()
		waitFor(t, 10*time.Second, "the result", func() bool { return len(resultsFor(t, f, opID)) > 0 })
		if got := seen.Load(); got != 2 {
			t.Fatalf("the work saw mgmt-keys counter %d, want 2: the record frame must come first", got)
		}
	})
}
