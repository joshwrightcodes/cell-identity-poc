package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

type ctlApprover struct {
	id   string
	role string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func ctlApprovers(t *testing.T) []ctlApprover {
	t.Helper()
	var out []ctlApprover
	for _, a := range []struct{ id, role string }{{"approver-a", approve.RolePlatform}, {"approver-b", approve.RolePlatform}, {"approver-c", approve.RoleApp}} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		out = append(out, ctlApprover{a.id, a.role, pub, priv})
	}
	return out
}

func ctlDirectory(keys []ctlApprover, v approve.Version, prev string) approve.Directory {
	d := approve.Directory{Env: "dev", Version: v, PreviousSHA256: prev}
	for _, k := range keys {
		d.Approvers = append(d.Approvers, approve.Approver{ID: k.id, Roles: []string{k.role}, PublicKey: k.pub})
	}
	return d
}

func ctlGenesis(t *testing.T, keys []ctlApprover) string {
	t.Helper()
	env, err := approve.SignDirectory(ctlDirectory(keys, approve.Version{Epoch: 1, Counter: 1}, ""), keys[0].id, keys[0].priv)
	must(t, err)
	for _, k := range keys[1:] {
		env, err = record.AddSignature(env, approve.DirectoryPayloadType, k.id, k.priv)
		must(t, err)
	}
	return string(env)
}

func TestCtlApprovers(t *testing.T) {
	ctl, _ := bundleCtl(t)
	keys := ctlApprovers(t)
	genesis := ctlGenesis(t, keys)

	// get with no directory is a refusal, and the other words need their input.
	code, out := ctl("", "approvers", "get")
	if lines := jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["reason"] != mgmt.ReasonNoDirectory {
		t.Fatalf("get without a directory: exit %d output %q", code, out)
	}
	for name, args := range map[string][]string{
		"no_word": {"approvers"}, "unknown_word": {"approvers", "nope"}, "approve_no_id": {"approvers", "approve"},
		"force_on_init": {"approvers", "init", "--force"}, "id_on_propose": {"approvers", "propose", "--id", "approver-a"},
		"expect_seq": {"--expect-seq", "1", "approvers", "get"},
	} {
		if code, out := ctl(genesis, args...); code != 2 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}

	if code, out := ctl("{}", "approvers", "init"); code != 1 || jsonLines(t, out)[0]["reason"] != "approvers_invalid" {
		t.Fatalf("init with junk: exit %d output %q", code, out)
	}
}

func TestCtlApproversFlow(t *testing.T) {
	ctl, plane := bundleCtl(t)
	keys := ctlApprovers(t)
	genesis := ctlGenesis(t, keys)
	one := func(stdin string, args ...string) map[string]any {
		t.Helper()
		code, out := ctl(stdin, args...)
		if code != 0 {
			t.Fatalf("ctl %v: exit %d output %q", args, code, out)
		}
		return jsonLine(t, out)
	}
	v := one(genesis, "approvers", "init")
	if v["version"].(map[string]any)["counter"].(float64) != 1 || len(v["approvers"].([]any)) != 3 {
		t.Fatalf("init: %v", v)
	}
	if code, out := ctl(genesis, "approvers", "init"); code != 1 || jsonLines(t, out)[0]["reason"] != "approvers_exist" {
		t.Fatalf("init twice: exit %d output %q", code, out)
	}
	held, _ := plane.Approvers()
	hd, _, err := approve.ParseDirectory(held.Envelope)
	must(t, err)
	next := ctlDirectory(keys[:2], approve.Version{Epoch: 1, Counter: 2}, hd.PayloadSHA256)
	body, err := json.Marshal(next)
	must(t, err)
	v = one(string(body), "approvers", "propose")
	if v["pending"] == nil {
		t.Fatalf("propose: %v", v)
	}
	for i, k := range keys[:2] {
		env, err := approve.SignDirectory(next, k.id, k.priv)
		must(t, err)
		v = one(string(env), "approvers", "approve", "--id", k.id)
		if i == 0 && v["pending"] == nil {
			t.Fatalf("one approval adopted: %v", v)
		}
	}
	if v["version"].(map[string]any)["counter"].(float64) != 2 || v["pending"] != nil || len(v["approvers"].([]any)) != 2 {
		t.Fatalf("after two approvals: %v", v)
	}
	if got := one("", "approvers", "get"); got["version"].(map[string]any)["counter"].(float64) != 2 {
		t.Fatalf("get: %v", got)
	}
	// propose --force adopts at once.
	n3 := ctlDirectory(keys, approve.Version{Epoch: 1, Counter: 3}, "")
	body, err = json.Marshal(n3)
	must(t, err)
	if v = one(string(body), "approvers", "propose", "--force"); v["version"].(map[string]any)["counter"].(float64) != 3 {
		t.Fatalf("force: %v", v)
	}
	// restore at the held version changes nothing, and a lower version is refused.
	if code, out := ctl(genesis, "approvers", "restore"); code != 1 || jsonLines(t, out)[0]["reason"] != "approvers_invalid" {
		t.Fatalf("restore below: exit %d output %q", code, out)
	}
	cur, _ := plane.Approvers()
	one(string(cur.Envelope), "approvers", "restore")
	if code, _ := ctl(strings.Repeat("x", maxApproversInput+1), "approvers", "restore"); code != 2 {
		t.Fatalf("large input: exit %d", code)
	}
}

func TestApproversConfigMapWritten(t *testing.T) {
	keys := ctlApprovers(t)
	env := []byte(ctlGenesis(t, keys))
	client := fake.NewClientset()
	ctx := t.Context()

	if err := PublishApprovers(ctx, client, "mgmt-system", "approvers", env); err != nil {
		t.Fatal(err)
	}
	cm, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "approvers", metav1.GetOptions{})
	must(t, err)
	if len(cm.Data) != 1 || cm.Data["directory.json"] != string(env) || !hasLabels(cm.Labels) {
		t.Fatalf("ConfigMap %+v", cm)
	}
	// A repair: someone adds a key and changes the text.
	cm.Data["extra"], cm.Data["directory.json"] = "x", "tampered"
	_, err = client.CoreV1().ConfigMaps("mgmt-system").Update(ctx, cm, metav1.UpdateOptions{})
	must(t, err)
	must(t, PublishApprovers(ctx, client, "mgmt-system", "approvers", env))
	if cm, _ = client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "approvers", metav1.GetOptions{}); len(cm.Data) != 1 || cm.Data["directory.json"] != string(env) {
		t.Fatalf("not repaired: %+v", cm.Data)
	}
	if err := PublishApprovers(ctx, client, "mgmt-system", "approvers", nil); err == nil {
		t.Fatal("an empty envelope was published")
	}
}

func TestApproversPublisherWritesOnlyWithADirectory(t *testing.T) {
	keys := ctlApprovers(t)
	client := fake.NewClientset()
	pub := newApproversPublisher()
	ctx := t.Context()
	var logs lockedBuffer
	go pub.run(ctx, client, "mgmt-system", "approvers", jsonLogger(&logs), time.Millisecond, time.Hour)

	time.Sleep(50 * time.Millisecond)
	if _, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "approvers", metav1.GetOptions{}); err == nil {
		t.Fatal("the publisher wrote before the plane held a directory")
	}
	first := ctlGenesis(t, keys)
	pub.set([]byte(first))
	waitFor(t, "the ConfigMap", func() bool {
		cm, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "approvers", metav1.GetOptions{})
		return err == nil && cm.Data["directory.json"] == first
	})
	second, err := approve.SignDirectory(ctlDirectory(keys, approve.Version{Epoch: 1, Counter: 2}, strings.Repeat("a", 64)), keys[0].id, keys[0].priv)
	must(t, err)
	pub.set(second)
	waitFor(t, "the ConfigMap", func() bool {
		cm, err := client.CoreV1().ConfigMaps("mgmt-system").Get(ctx, "approvers", metav1.GetOptions{})
		return err == nil && cm.Data["directory.json"] == string(second)
	})
	if !strings.Contains(logs.String(), "approvers_published") {
		t.Fatalf("log: %s", logs.String())
	}
}

func TestServeApproversConfigMapFlag(t *testing.T) {
	f := newFixture(t)
	f.args["approvers-configmap"] = "mgmt-system/approvers"
	cfg, err := parseServe(f.argv()[1:])
	must(t, err)
	if cfg.approversNamespace != "mgmt-system" || cfg.approversName != "approvers" {
		t.Fatalf("config %+v", cfg)
	}
	for _, bad := range []string{"approvers", "/approvers", "mgmt-system/", "a/b/c"} {
		f.args["approvers-configmap"] = bad
		if _, err := parseServe(f.argv()[1:]); err == nil || !strings.Contains(err.Error(), "--approvers-configmap") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	delete(f.args, "approvers-configmap")
	if cfg, err = parseServe(f.argv()[1:]); err != nil || cfg.approversName != "" {
		t.Fatalf("flag absent: %+v %v", cfg, err)
	}
}

func TestCtlHeldKeys(t *testing.T) {
	ctl, _ := bundleCtl(t)
	code, out := ctl("", "keys", "held")
	if code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("held: exit %d output %q", code, out)
	}
	for name, args := range map[string][]string{
		"no_cell": {"keys", "approve", "--id", "approver-a"}, "no_id": {"keys", "approve", "--cell", "c"},
		"held_flag": {"keys", "held", "--cell", "c"}, "held_old": {"held"}, "approve_old": {"approve-keys", "--cell", "c", "--id", "a"},
	} {
		if code, out := ctl("QQ==", args...); code != 2 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
	if code, out := ctl("not base64", "keys", "approve", "--cell", "dev-cell-1", "--id", "approver-a"); code != 2 {
		t.Errorf("bad signature: exit %d output %q", code, out)
	}
	if code, out := ctl("QQ==", "keys", "approve", "--cell", "dev-cell-1", "--id", "approver-a"); code != 1 || jsonLines(t, out)[0]["reason"] != "payload_invalid" {
		t.Errorf("short signature: exit %d output %q", code, out)
	}
}
