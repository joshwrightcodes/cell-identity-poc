package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

type ctlRec struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func ctlRecKeys(t *testing.T) []ctlRec {
	t.Helper()
	var out []ctlRec
	for _, id := range []string{"recovery-1", "recovery-2", "recovery-3", "recovery-4", "recovery-5"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		out = append(out, ctlRec{id, pub, priv})
	}
	return out
}

func ctlRecSet(keys []ctlRec, v keyset.Version, prev string) keyset.Set {
	s := keyset.Set{Class: keyset.ClassRecovery, Env: "dev", Version: v, PreviousSHA256: prev}
	for _, k := range keys {
		s.Keys = append(s.Keys, keyset.Key{ID: k.id, Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(k.pub)})
	}
	return s
}

func ctlSignedBy(t *testing.T, s keyset.Set, signers ...ctlRec) []byte {
	t.Helper()
	env, err := keyset.Sign(s, signers[0].id, signers[0].priv)
	must(t, err)
	for _, k := range signers[1:] {
		env, err = record.AddSignature(env, keyset.PayloadType, k.id, k.priv)
		must(t, err)
	}
	return env
}

// ctlSig returns the signature of the key over the payload of env as standard base64.
func ctlSig(t *testing.T, env []byte, k ctlRec) string {
	t.Helper()
	body, _, err := record.Signatures(env, keyset.PayloadType)
	must(t, err)
	one, err := record.SignEnvelopeAs(keyset.PayloadType, k.id, body, k.priv)
	must(t, err)
	_, sigs, err := record.Signatures(one, keyset.PayloadType)
	must(t, err)
	return base64.StdEncoding.EncodeToString(sigs[0].Sig)
}

func TestCtlKeysets(t *testing.T) {
	ctl, plane := bundleCtl(t)
	rec := ctlRecKeys(t)
	genR := ctlSignedBy(t, ctlRecSet(rec, keyset.Version{Epoch: 1, Counter: 1}, ""), rec[0])
	var pop []json.RawMessage
	body, _, err := record.Signatures(genR, keyset.PayloadType)
	must(t, err)
	for _, k := range rec {
		p, err := record.SignEnvelopeAs(keyset.PayloadType, k.id, body, k.priv)
		must(t, err)
		pop = append(pop, p)
	}
	initBody, err := json.Marshal(mgmtapi.KeysetsInit{Genesis: map[string]json.RawMessage{keyset.ClassRecovery: genR}, Pop: pop})
	must(t, err)
	one := func(stdin string, args ...string) map[string]any {
		t.Helper()
		code, out := ctl(stdin, args...)
		if code != 0 {
			t.Fatalf("ctl %v: exit %d output %q", args, code, out)
		}
		return jsonLine(t, out)
	}
	fails := func(stdin, reason string, args ...string) {
		t.Helper()
		if code, out := ctl(stdin, args...); code != 1 || jsonLines(t, out)[0]["reason"] != reason {
			t.Fatalf("ctl %v: exit %d output %q, want reason %s", args, code, out, reason)
		}
	}

	if v := one("", "keysets", "get"); len(v["classes"].(map[string]any)) != 0 {
		t.Fatalf("get with no set: %v", v)
	}
	for name, args := range map[string][]string{
		"no_word": {"keysets"}, "unknown_word": {"keysets", "nope"}, "propose_no_class": {"keysets", "propose"},
		"sign_no_id": {"keysets", "sign", "--class", "recovery"}, "sign_no_class": {"keysets", "sign", "--id", "recovery-1"},
		"serve_no_force": {"keysets", "serve", "--class", "recovery"}, "planned_and_emergency": {"keysets", "propose", "--class", "recovery", "--planned", "--emergency"},
		"force_on_propose": {"keysets", "propose", "--class", "recovery", "--force"}, "class_on_init": {"keysets", "init", "--class", "recovery"},
		"expect_seq": {"--expect-seq", "1", "keysets", "get"}, "planned_on_sign": {"keysets", "sign", "--class", "recovery", "--id", "x", "--planned"},
	} {
		if code, out := ctl("{}", args...); code != 2 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
	if code, _ := ctl("not base64!", "keysets", "sign", "--class", "recovery", "--id", "recovery-1"); code != 2 {
		t.Errorf("a signature that is not base64: exit %d", code)
	}
	if code, _ := ctl(strings.Repeat("x", maxKeysetsInput+1), "keysets", "restore"); code != 2 {
		t.Errorf("large input: exit %d", code)
	}

	fails("{}", mgmtapi.ReasonKeysetInvalid, "keysets", "init")
	v := one(string(initBody), "keysets", "init")
	if got := v["classes"].(map[string]any)["recovery"].(map[string]any)["version"].(map[string]any)["counter"]; got != float64(1) {
		t.Fatalf("init: %v", v)
	}
	fails(string(initBody), mgmtapi.ReasonConflict, "keysets", "init")

	// The bound cell has not acknowledged the genesis, so only the emergency change goes through.
	fresh := ctlRecKeys(t)[4]
	next := ctlRecSet(append(append([]ctlRec(nil), rec[:4]...), fresh), keyset.Version{Epoch: 1, Counter: 2}, mustPayloadSHA(t, genR))
	nextJSON, err := json.Marshal(next)
	must(t, err)
	fails(string(nextJSON), mgmtapi.ReasonNotAcknowledged, "keysets", "propose", "--class", "recovery")
	fails(string(nextJSON), mgmtapi.ReasonKeysetInvalid, "keysets", "propose", "--class", "env-roots", "--emergency")
	v = one(string(nextJSON), "keysets", "propose", "--class", "recovery", "--emergency")
	pend, err := json.Marshal(v["pending"].(map[string]any)["recovery"])
	must(t, err)
	for _, k := range []ctlRec{rec[0], rec[1], rec[2], fresh} {
		v = one(ctlSig(t, pend, k), "keysets", "sign", "--class", "recovery", "--id", k.id)
	}
	if got := v["classes"].(map[string]any)["recovery"].(map[string]any)["version"].(map[string]any)["counter"]; got != float64(2) || v["pending"] != nil {
		t.Fatalf("after the signatures: %v", v)
	}
	fails(ctlSig(t, pend, rec[0]), mgmtapi.ReasonKeysetInvalid, "keysets", "sign", "--class", "recovery", "--id", "recovery-1")

	// restore takes the held set and a list, and serve needs --force.
	held := plane.Keysets().Classes[keyset.ClassRecovery].Envelope
	restoreBody, err := json.Marshal([]json.RawMessage{held})
	must(t, err)
	one(string(restoreBody), "keysets", "restore")
	fails("[]", "body_invalid", "keysets", "restore")
	one(string(genR), "keysets", "serve", "--class", "recovery", "--force")
	if got := plane.Records()["dev-cell-1"]; len(got) == 0 {
		t.Fatal("no record")
	}
	fails("not json", mgmtapi.ReasonKeysetInvalid, "keysets", "serve", "--class", "recovery", "--force")
}

func mustPayloadSHA(t *testing.T, env []byte) string {
	t.Helper()
	h, _, err := keyset.Parse(env)
	must(t, err)
	return h.PayloadSHA256
}

func TestKeysetsConfigMapWritten(t *testing.T) {
	client := fake.NewClientset()
	ctx := t.Context()
	rec := ctlRecKeys(t)
	gen := ctlSignedBy(t, ctlRecSet(rec, keyset.Version{Epoch: 1, Counter: 1}, ""), rec[0])
	other := ctlSignedBy(t, ctlRecSet(rec, keyset.Version{Epoch: 1, Counter: 2}, strings.Repeat("a", 64)), rec[0])
	want := map[string][]byte{"recovery": gen, "mgmt-keys": other}

	must(t, PublishKeysets(ctx, client, "mgmt-system", "keysets", want))
	cm, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "keysets", metav1.GetOptions{})
	must(t, err)
	if len(cm.Data) != 2 || cm.Data["recovery.json"] != string(gen) || cm.Data["mgmt-keys.json"] != string(other) || !hasLabels(cm.Labels) {
		t.Fatalf("ConfigMap %+v", cm)
	}
	// A repair: someone adds a key and changes the text.
	cm.Data["extra"], cm.Data["recovery.json"] = "x", "tampered"
	_, err = client.CoreV1().ConfigMaps("mgmt-system").Update(ctx, cm, metav1.UpdateOptions{})
	must(t, err)
	must(t, PublishKeysets(ctx, client, "mgmt-system", "keysets", want))
	if cm, _ = client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "keysets", metav1.GetOptions{}); len(cm.Data) != 2 || cm.Data["recovery.json"] != string(gen) {
		t.Fatalf("not repaired: %+v", cm.Data)
	}
	if err := PublishKeysets(ctx, client, "mgmt-system", "keysets", nil); err == nil {
		t.Fatal("no envelope was published")
	}
	if err := PublishKeysets(ctx, client, "mgmt-system", "keysets", map[string][]byte{"recovery": nil}); err == nil {
		t.Fatal("an empty envelope was published")
	}
}

func TestKeysetsPublisherWritesOnlyWithASet(t *testing.T) {
	client := fake.NewClientset()
	pub := newKeysetsPublisher()
	var logs lockedBuffer
	// The publisher stops at once, because its context ends. With no key set it has nothing to write.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	pub.run(stopped, client, "mgmt-system", "keysets", jsonLogger(&logs), time.Millisecond, time.Hour)
	if _, err := client.CoreV1().ConfigMaps("mgmt-system").Get(t.Context(), "keysets", metav1.GetOptions{}); err == nil {
		t.Fatal("the publisher wrote before the plane held a key set")
	}
	ctx := t.Context()
	go pub.run(ctx, client, "mgmt-system", "keysets", jsonLogger(&logs), time.Millisecond, time.Hour)
	rec := ctlRecKeys(t)
	gen := ctlSignedBy(t, ctlRecSet(rec, keyset.Version{Epoch: 1, Counter: 1}, ""), rec[0])
	pub.set(map[string][]byte{"recovery": gen})
	waitFor(t, "the ConfigMap", func() bool {
		cm, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "keysets", metav1.GetOptions{})
		return err == nil && cm.Data["recovery.json"] == string(gen)
	})
	if !strings.Contains(logs.String(), "keysets_published") {
		t.Fatalf("log: %s", logs.String())
	}
}

func TestServeKeysetsConfigMapFlag(t *testing.T) {
	f := newFixture(t)
	f.args["keysets-configmap"] = "mgmt-system/keysets"
	cfg, err := parseServe(f.argv()[1:])
	must(t, err)
	if cfg.keysetsNamespace != "mgmt-system" || cfg.keysetsName != "keysets" {
		t.Fatalf("config %+v", cfg)
	}
	for _, bad := range []string{"keysets", "/keysets", "mgmt-system/", "a/b/c"} {
		f.args["keysets-configmap"] = bad
		if _, err := parseServe(f.argv()[1:]); err == nil || !strings.Contains(err.Error(), "--keysets-configmap") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	delete(f.args, "keysets-configmap")
	if cfg, err = parseServe(f.argv()[1:]); err != nil || cfg.keysetsName != "" {
		t.Fatalf("flag absent: %+v %v", cfg, err)
	}
}
