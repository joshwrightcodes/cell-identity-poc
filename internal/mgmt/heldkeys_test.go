package mgmt

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool/kubetoken"
)

const issuer1 = "https://dev-cell-1.test"

// heldRig is a rig with one bound cell, an approver directory and three new cluster keys that a key
// check holds.
type heldRig struct {
	*rig
	approvers []apprKey
	signers   []*kubetoken.Signer
}

func newHeldRig(t *testing.T) *heldRig {
	t.Helper()
	r := newRig(t)
	r.mustBind(cell1, r.signers[cell1], mgmtapi.StatusBound)
	h := &heldRig{rig: r, approvers: newApprKeys(t)}
	r.initApprovers(t, h.approvers)
	h.signers = []*kubetoken.Signer{r.signers[cell1], newSigner(t, "n1"), newSigner(t, "n2"), newSigner(t, "n3")}
	return h
}

func (h *heldRig) hold(t *testing.T) mgmtapi.HeldKeysView {
	t.Helper()
	h.keys.set(cell1, issuer1, h.signers...)
	h.clk.Advance(61 * time.Second)
	if res, err := h.plane.KeyCheck(t.Context(), cell1); err != nil || res != CheckKeysHeld {
		t.Fatalf("check: %v, %v", res, err)
	}
	v := h.plane.HeldKeys()
	if len(v) != 1 {
		t.Fatalf("held views %+v", v)
	}
	return v[0]
}

// sign signs the statement of a held view as the approver.
func signStatement(t *testing.T, v mgmtapi.HeldKeysView, k apprKey) []byte {
	t.Helper()
	var kc approve.KeyChange
	if err := json.Unmarshal(v.Statement, &kc); err != nil {
		t.Fatal(err)
	}
	sig, err := kc.Sign(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (h *heldRig) kids() []string { return cellStatus(h.status(), cell1).Kids }

func TestKeyCheckHoldsManyNewKeys(t *testing.T) {
	h := newHeldRig(t)
	before := h.status().Signed
	v := h.hold(t)
	if v.Cell != cell1 || len(v.JWKSSHA256) != 64 || v.Added.IsZero() || v.FetchedAt.IsZero() {
		t.Fatalf("view %+v", v)
	}
	var kc approve.KeyChange
	if err := json.Unmarshal(v.Statement, &kc); err != nil || kc.Env != "dev" || kc.Cell != cell1 || kc.JWKSSHA256 != v.JWKSSHA256 || !slices.Equal(kc.Added, []string{"n1", "n2", "n3"}) {
		t.Fatalf("statement %s: %v", v.Statement, err)
	}
	if h.status().Signed != before || h.verifySpec().Revision != before {
		t.Fatal("a held check signed a revision")
	}
	if got := h.kids(); !slices.Equal(got, []string{"kid-1"}) {
		t.Fatalf("kids %v", got)
	}
	if got := cellStatus(h.status(), cell1).LastCheck; got != string(CheckKeysHeld) {
		t.Fatalf("last check %q", got)
	}
	// A repeated check keeps the same hold.
	h.clk.Advance(61 * time.Second)
	if res, _ := h.plane.KeyCheck(t.Context(), cell1); res != CheckKeysHeld {
		t.Fatalf("second check %q", res)
	}
	if w := h.plane.HeldKeys(); len(w) != 1 || !w[0].Added.Equal(v.Added) || !w[0].FetchedAt.Equal(v.FetchedAt) {
		t.Fatalf("repeated check changed the hold: %+v", w)
	}
}

func TestKeyCheckTwoNewKeysUpdates(t *testing.T) {
	r := newRig(t)
	r.mustBind(cell1, r.signers[cell1], mgmtapi.StatusBound)
	r.keys.set(cell1, issuer1, r.signers[cell1], newSigner(t, "n1"), newSigner(t, "n2"))
	r.clk.Advance(61 * time.Second)
	if res, err := r.plane.KeyCheck(t.Context(), cell1); err != nil || res != CheckKeysUpdated {
		t.Fatalf("check: %v, %v", res, err)
	}
	if len(r.plane.HeldKeys()) != 0 {
		t.Fatal("two new keys were held")
	}
}

func TestKeyCheckOtherRulesUntrusted(t *testing.T) {
	var nine []*kubetoken.Signer
	for i := range 8 {
		nine = append(nine, newSigner(t, "x"+string(rune('a'+i))))
	}
	for name, mutate := range map[string]func(r *rig){
		"empty":     func(r *rig) { r.keys.set(cell1, issuer1) },
		"nine_keys": func(r *rig) { r.keys.set(cell1, issuer1, append([]*kubetoken.Signer{r.signers[cell1]}, nine...)...) },
		"no_common": func(r *rig) {
			r.keys.set(cell1, issuer1, newSigner(t, "o1"), newSigner(t, "o2"), newSigner(t, "o3"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.mustBind(cell1, r.signers[cell1], mgmtapi.StatusBound)
			signed := r.status().Signed
			mutate(r)
			r.clk.Advance(61 * time.Second)
			if res, err := r.plane.KeyCheck(t.Context(), cell1); err != nil || res != CheckKeysUntrusted {
				t.Fatalf("check: %v, %v", res, err)
			}
			if len(r.plane.HeldKeys()) != 0 || r.status().Signed != signed {
				t.Fatal("an untrusted set was held or signed")
			}
		})
	}
}

func TestApproveKeysUpdates(t *testing.T) {
	h := newHeldRig(t)
	v := h.hold(t)
	before := h.status().Signed
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-b", signStatement(t, v, h.approvers[1])); err != nil {
		t.Fatal(err)
	}
	if got := h.kids(); !slices.Equal(got, []string{"kid-1", "n1", "n2", "n3"}) {
		t.Fatalf("kids %v", got)
	}
	if h.status().Signed == before || h.verifySpec().Revision != h.status().Signed {
		t.Fatal("no new revision")
	}
	if len(h.plane.HeldKeys()) != 0 {
		t.Fatal("the held keys stayed")
	}
	if got := cellStatus(h.status(), cell1).LastCheck; got != string(CheckKeysUpdated) {
		t.Fatalf("last check %q", got)
	}
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-b", signStatement(t, v, h.approvers[1])); ReasonOf(err) != mgmtapi.ReasonConflict {
		t.Fatalf("a second approval: %v", err)
	}
}

func TestApproveKeysAppRoleRefused(t *testing.T) {
	h := newHeldRig(t)
	v := h.hold(t)
	err := h.plane.ApproveKeys(t.Context(), cell1, "approver-c", signStatement(t, v, h.approvers[2]))
	if r, d := reasonDetail(err); r != mgmtapi.ReasonApprovalMissing || d != approve.DetailRole {
		t.Fatalf("app approver: %q %q", r, d)
	}
	if len(h.plane.HeldKeys()) != 1 || len(h.kids()) != 1 {
		t.Fatal("a refused approval changed the cell")
	}
}

func TestApproveKeysRefusals(t *testing.T) {
	h := newHeldRig(t)
	v := h.hold(t)
	good := signStatement(t, v, h.approvers[0])
	var kc approve.KeyChange
	if err := json.Unmarshal(v.Statement, &kc); err != nil {
		t.Fatal(err)
	}
	sign := func(mod func(*approve.KeyChange)) []byte {
		c := kc
		mod(&c)
		sig, err := c.Sign(h.approvers[0].priv)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	cases := []struct {
		name, id string
		sig      []byte
		reason   string
		detail   string
	}{
		{"other_cell", "approver-a", sign(func(c *approve.KeyChange) { c.Cell = cell2 }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"other_digest", "approver-a", sign(func(c *approve.KeyChange) { c.JWKSSHA256 = "00" }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"other_kids", "approver-a", sign(func(c *approve.KeyChange) { c.Added = []string{"n1"} }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"other_env", "approver-a", sign(func(c *approve.KeyChange) { c.Env = "prod" }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"other_held_at", "approver-a", sign(func(c *approve.KeyChange) { c.HeldAt = "2020-01-01T00:00:00Z" }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"other_record", "approver-a", sign(func(c *approve.KeyChange) { c.Record.Counter++ }), mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"wrong_signer", "approver-b", good, mgmtapi.ReasonApprovalMissing, approve.DetailSignature},
		{"unknown", "approver-z", good, mgmtapi.ReasonApprovalMissing, approve.DetailUnknown},
		{"mgmtd", approve.KeyIDMgmt, good, mgmtapi.ReasonApprovalMissing, approve.DetailUnknown},
		{"recovery", "recovery-1", good, mgmtapi.ReasonApprovalMissing, approve.DetailUnknown},
		{"empty_id", "", good, mgmtapi.ReasonApprovalMissing, approve.DetailUnknown},
		{"short_signature", "approver-a", good[:10], mgmtapi.ReasonPayloadInvalid, "signature"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := h.plane.ApproveKeys(t.Context(), cell1, c.id, c.sig)
			if r, d := reasonDetail(err); r != c.reason || d != c.detail {
				t.Fatalf("got %q %q: %v", r, d, err)
			}
			if len(h.kids()) != 1 {
				t.Fatal("a refused approval changed the cell")
			}
		})
	}
	if err := h.plane.ApproveKeys(t.Context(), cell2, "approver-a", good); ReasonOf(err) == "" {
		t.Fatal("an unbound cell was approved")
	}
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", good); err != nil {
		t.Fatalf("the good signature: %v", err)
	}
}

func TestApproveKeysDigestChanged(t *testing.T) {
	h := newHeldRig(t)
	v := h.hold(t)
	sig := signStatement(t, v, h.approvers[0])
	h.keys.set(cell1, issuer1, append(slices.Clone(h.signers), newSigner(t, "n4"))...)
	signed := h.status().Signed
	err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig)
	if r, d := reasonDetail(err); r != mgmtapi.ReasonConflict || d != detailDigestChanged {
		t.Fatalf("got %q %q: %v", r, d, err)
	}
	if h.status().Signed != signed || len(h.kids()) != 1 {
		t.Fatal("a changed set was approved")
	}
	// The next check holds the new set, and the old signature does not release it.
	h.clk.Advance(61 * time.Second)
	if res, _ := h.plane.KeyCheck(t.Context(), cell1); res != CheckKeysHeld {
		t.Fatalf("check %q", res)
	}
	if w := h.plane.HeldKeys(); len(w) != 1 || w[0].JWKSSHA256 == v.JWKSSHA256 {
		t.Fatalf("held %+v", w)
	}
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig); ReasonOf(err) != mgmtapi.ReasonApprovalMissing {
		t.Fatalf("replay: %v", err)
	}
}

func TestHeldKeysExpire(t *testing.T) {
	h := newHeldRig(t)
	v := h.hold(t)
	sig := signStatement(t, v, h.approvers[0])
	h.clk.Advance(heldKeysTTL - time.Minute)
	if len(h.plane.HeldKeys()) != 1 {
		t.Fatal("the hold expired early")
	}
	h.clk.Advance(2 * time.Minute)
	if len(h.plane.HeldKeys()) != 0 {
		t.Fatal("an old hold is still listed")
	}
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig); ReasonOf(err) != mgmtapi.ReasonConflict {
		t.Fatalf("an expired hold was approved: %v", err)
	}
	calls := h.keys.count(cell1)
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig); h.keys.count(cell1) != calls {
		t.Fatalf("a refused approval fetched: %v", err)
	}
	if res, err := h.plane.KeyCheck(t.Context(), cell1); err != nil || res != CheckKeysHeld {
		t.Fatalf("check: %v, %v", res, err)
	}
	if h.keys.count(cell1) != calls+1 {
		t.Fatal("the check after the expiry did not fetch")
	}
	w := h.plane.HeldKeys()
	if len(w) != 1 || !w[0].Added.After(v.Added) || w[0].JWKSSHA256 != v.JWKSSHA256 {
		t.Fatalf("no new hold: %+v", w)
	}
	err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig)
	if r, d := reasonDetail(err); r != mgmtapi.ReasonApprovalMissing || d != approve.DetailSignature {
		t.Fatalf("the old signature released a later hold: %q %q", r, d)
	}
	if err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", signStatement(t, w[0], h.approvers[0])); err != nil {
		t.Fatalf("the new signature: %v", err)
	}
}

func TestApproveKeysChangesBetweenHoldAndApproval(t *testing.T) {
	cases := []struct {
		name         string
		change       func(h *heldRig)
		reason, want string
	}{
		{"issuer_changed", func(h *heldRig) { h.keys.set(cell1, "https://other.test", h.signers...) }, mgmtapi.ReasonIssuerUntrusted, detailIssuerChanged},
		{"keys_invalid", func(h *heldRig) { h.keys.set(cell1, issuer1, newSigner(t, "o1"), newSigner(t, "o2")) }, mgmtapi.ReasonKeysUntrusted, detailKeysInvalid},
		{"keys_empty", func(h *heldRig) { h.keys.set(cell1, issuer1) }, mgmtapi.ReasonKeysUntrusted, detailKeysInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHeldRig(t)
			v := h.hold(t)
			sig := signStatement(t, v, h.approvers[0])
			c.change(h)
			signed := h.status().Signed
			err := h.plane.ApproveKeys(t.Context(), cell1, "approver-a", sig)
			if r, d := reasonDetail(err); r != c.reason || d != c.want {
				t.Fatalf("got %q %q: %v", r, d, err)
			}
			if h.status().Signed != signed || len(h.kids()) != 1 {
				t.Fatal("a refused approval changed the cell")
			}
		})
	}
}

func TestApproveKeysNoDirectory(t *testing.T) {
	r := newRig(t)
	r.mustBind(cell1, r.signers[cell1], mgmtapi.StatusBound)
	h := &heldRig{rig: r, approvers: newApprKeys(t)}
	h.signers = []*kubetoken.Signer{r.signers[cell1], newSigner(t, "n1"), newSigner(t, "n2"), newSigner(t, "n3")}
	h.hold(t)
	calls := r.keys.count(cell1)
	err := r.plane.ApproveKeys(t.Context(), cell1, "approver-a", make([]byte, 64))
	if rs, d := reasonDetail(err); rs != mgmtapi.ReasonApproversInvalid || d != detailNoDirectory {
		t.Fatalf("got %q %q: %v", rs, d, err)
	}
	if r.keys.count(cell1) != calls || len(r.plane.HeldKeys()) != 1 {
		t.Fatal("a refused approval fetched or dropped the hold")
	}
}

func TestBindTooManyNewKeysUnchanged(t *testing.T) {
	r := newRig(t)
	r.mustBind(cell1, r.signers[cell1], mgmtapi.StatusBound)
	r.clk.Advance(61 * time.Second)
	signer := newSigner(t, "n3")
	r.keys.set(cell1, issuer1, r.signers[cell1], newSigner(t, "n1"), newSigner(t, "n2"), signer)
	if _, err := r.bind(cell1, signer); ReasonOf(err) != mgmtapi.ReasonKeysUntrusted {
		t.Fatalf("bind with three new keys: %v", err)
	}
	if len(r.plane.HeldKeys()) != 0 || len(cellStatus(r.status(), cell1).Kids) != 1 {
		t.Fatal("a bind held or took keys")
	}
}

func TestAdminHeldKeys(t *testing.T) {
	h := newHeldRig(t)
	api := NewAdminHandler(h.plane, nil)
	rec := adminDo(api, "GET", "/keys/held", "")
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty: %d %s", rec.Code, rec.Body)
	}
	v := h.hold(t)
	rec = adminDo(api, "GET", "/keys/held", "")
	var views []mgmtapi.HeldKeysView
	if err := json.Unmarshal(rec.Body.Bytes(), &views); err != nil || rec.Code != 200 || len(views) != 1 || views[0].JWKSSHA256 != v.JWKSSHA256 {
		t.Fatalf("held: %d %s", rec.Code, rec.Body)
	}
	good, _ := json.Marshal(mgmtapi.KeysApprove{Signature: signStatement(t, v, h.approvers[0])})
	rec = adminDo(api, "POST", "/keys/"+cell1+"/approve/approver-z", string(good))
	if m := decodeMap(t, rec); rec.Code != http.StatusUnprocessableEntity || m["reason"] != mgmtapi.ReasonApprovalMissing {
		t.Fatalf("unknown approver: %d %v", rec.Code, m)
	}
	rec = adminDo(api, "POST", "/keys/"+cell1+"/approve/approver-a", `{"signature":"AA==","extra":1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %s", rec.Code, rec.Body)
	}
	rec = adminDo(api, "POST", "/keys/"+cell1+"/approve/approver-a", string(good))
	if m := decodeMap(t, rec); rec.Code != 200 || m["result"] != string(CheckKeysUpdated) {
		t.Fatalf("approve: %d %v", rec.Code, m)
	}
	rec = adminDo(api, "POST", "/keys/"+cell1+"/approve/approver-a", string(good))
	if m := decodeMap(t, rec); rec.Code != http.StatusConflict || m["reason"] != mgmtapi.ReasonConflict {
		t.Fatalf("repeat: %d %v", rec.Code, m)
	}
}
