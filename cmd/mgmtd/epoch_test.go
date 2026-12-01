package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// ctlEpochSig returns the signature of the key over the payload of an epoch envelope as base64.
func ctlEpochSig(t *testing.T, env []byte, k ctlRec) string {
	t.Helper()
	body, _, err := record.Signatures(env, keyset.EpochPayloadType)
	must(t, err)
	one, err := record.SignEnvelopeAs(keyset.EpochPayloadType, k.id, body, k.priv)
	must(t, err)
	_, sigs, err := record.Signatures(one, keyset.EpochPayloadType)
	must(t, err)
	return base64.StdEncoding.EncodeToString(sigs[0].Sig)
}

func TestCtlEpochBackup(t *testing.T) {
	ctl, plane := bundleCtl(t)
	rec := ctlRecKeys(t)
	genR := ctlSignedBy(t, ctlRecSet(rec, keyset.Version{Epoch: 1, Counter: 1}, ""), rec[0])
	body, _, err := record.Signatures(genR, keyset.PayloadType)
	must(t, err)
	var pop []json.RawMessage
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
	fails := func(stdin string, code int, reason string, args ...string) {
		t.Helper()
		got, out := ctl(stdin, args...)
		if got != code || (reason != "" && jsonLines(t, out)[0]["reason"] != reason) {
			t.Fatalf("ctl %v: exit %d output %q, want exit %d reason %q", args, got, out, code, reason)
		}
	}
	one(string(initBody), "keysets", "init")

	if v := one("", "epoch", "show"); v["epoch"] != float64(0) || v["pending"] != nil {
		t.Fatalf("show: %v", v)
	}
	for name, args := range map[string][]string{
		"no_word": {"epoch"}, "unknown_word": {"epoch", "nope"}, "propose_no_epoch": {"epoch", "propose"},
		"sign_no_id": {"epoch", "sign"}, "serve_no_force": {"epoch", "serve"}, "id_on_propose": {"epoch", "propose", "--epoch", "2", "--id", "x"},
		"epoch_on_sign": {"epoch", "sign", "--id", "x", "--epoch", "2"}, "force_on_sign": {"epoch", "sign", "--id", "x", "--force"},
		"expect_seq": {"--expect-seq", "1", "epoch", "show"}, "epoch_on_status": {"status", "--epoch", "2"}, "backup_flag": {"backup", "--force"},
	} {
		if code, out := ctl("x", args...); code != 2 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
	fails("", 1, mgmtapi.ReasonEpochUnproven, "epoch", "propose", "--epoch", "1")

	v := one("", "epoch", "propose", "--epoch", "2")
	pend, err := json.Marshal(v["pending"])
	must(t, err)
	env := pend
	// Two signatures answer quorum with an error line, and keep each signature.
	for _, k := range rec[:2] {
		fails(ctlEpochSig(t, env, k), 1, mgmtapi.ReasonQuorum, "epoch", "sign", "--id", k.id)
	}
	if v := one("", "epoch", "show"); v["signed"] != float64(2) || v["epoch"] != float64(0) {
		t.Fatalf("show after two signatures: %v", v)
	}
	fails(ctlEpochSig(t, env, rec[4]), 1, mgmtapi.ReasonKeysetInvalid, "epoch", "sign", "--id", rec[3].id)
	fails("not base64!", 2, "", "epoch", "sign", "--id", rec[2].id)
	v = one(ctlEpochSig(t, env, rec[2]), "epoch", "sign", "--id", rec[2].id)
	if v["epoch"] != float64(2) || v["statement"] == nil || v["pending"] != nil {
		t.Fatalf("after the third signature: %v", v)
	}
	if st := one("", "status"); st["behind"] != false || st["marks"] == nil {
		t.Fatalf("status: %v", st)
	}
	fails("not json", 1, mgmtapi.ReasonPayloadInvalid, "epoch", "serve", "--force")
	stmt, err := json.Marshal(v["statement"])
	must(t, err)
	fails(string(stmt), 1, mgmtapi.ReasonEpochUnproven, "epoch", "serve", "--force")

	// backup copies the state, and backups lists the copies.
	b := one("", "backup")
	name, _ := b["name"].(string)
	if !strings.HasPrefix(name, "state.json.backup-") || b["bytes"].(float64) <= 0 {
		t.Fatalf("backup %v", b)
	}
	code, out := ctl("", "backups")
	if code != 0 || !strings.Contains(out, name) {
		t.Fatalf("backups: exit %d %q", code, out)
	}
	if plane.Epoch().Epoch != 2 {
		t.Fatal("the plane did not adopt the statement")
	}
}
