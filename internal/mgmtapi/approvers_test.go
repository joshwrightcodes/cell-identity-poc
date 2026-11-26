package mgmtapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func TestApprovalRequestStrict(t *testing.T) {
	var ok ApprovalRequest
	if err := record.DecodeStrict([]byte(`{"id":"approver-a","signature":"c2ln"}`), &ok); err != nil || string(ok.Signature) != "sig" || ok.NoCheck {
		t.Fatalf("valid request: %v %+v", err, ok)
	}
	for name, body := range map[string]string{
		"unknown_field": `{"id":"a","signature":"c2ln","extra":1}`,
		"duplicate":     `{"id":"a","id":"b","signature":"c2ln"}`,
		"trailing":      `{"id":"a"} {}`,
	} {
		var r ApprovalRequest
		if err := record.DecodeStrict([]byte(body), &r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var s ServeRequest
	if err := record.DecodeStrict([]byte(`{"force":true,"other":1}`), &s); err == nil {
		t.Error("serve request with an unknown field accepted")
	}
	raw, _ := json.Marshal(ServeRequest{})
	if string(raw) != `{}` {
		t.Errorf("empty serve request %s", raw)
	}
	raw, _ = json.Marshal(PendingBundle{Target: "t"})
	if strings.Contains(string(raw), "floor") {
		t.Errorf("zero floor encoded: %s", raw)
	}
	if ReasonApprovalMissing != "approval_missing" || ReasonApproversExist != "approvers_exist" ||
		ReasonApproversInvalid != "approvers_invalid" || ReasonTooManyApprovals != "too_many_approvals" {
		t.Error("reason values")
	}
}
