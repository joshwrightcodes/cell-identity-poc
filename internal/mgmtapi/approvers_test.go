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

func TestStatusReportRevokedStrict(t *testing.T) {
	var r StatusReport
	body := `{"applied":{"epoch":1,"counter":1},"keySets":{"epoch":1,"counter":2},"epoch":3,"revoked":["a","b"]}`
	if err := record.DecodeStrict([]byte(body), &r); err != nil || r.Epoch != 3 || len(r.Revoked) != 2 || r.KeySets.Counter != 2 {
		t.Fatalf("valid report: %v %+v", err, r)
	}
	if err := record.DecodeStrict([]byte(`{"applied":{"epoch":1,"counter":1},"revoked":[],"other":1}`), &r); err == nil {
		t.Error("report with an unknown field accepted")
	}
	raw, _ := json.Marshal(StatusReport{})
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"keySets", "epoch", "revoked"} {
		if _, ok := m[key]; ok {
			t.Errorf("empty report has %s: %s", key, raw)
		}
	}
}

func TestAdminTypesStrict(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		into any
	}{
		"keysets": {`{"classes":{"recovery":{"version":{"epoch":1,"counter":1},"envelope":{},"keys":[],"acked":[],"unacked":[]}},"epoch":1,"quorumOnly":{"mgmt-keys":true}}`, &KeysetsView{}},
		"epoch":   {`{"epoch":1}`, &EpochView{}},
		"marks":   {`{"behind":true,"marks":[{"name":"n","held":"a","reported":"b"}]}`, &MarksView{}},
		"held":    {`{"cell":"c","jwksSHA256":"x","added":"2026-01-01T00:00:00Z","fetchedAt":"2026-01-01T00:00:00Z"}`, &HeldKeysView{}},
		"backup":  {`{"name":"n","bytes":3}`, &BackupResult{}},
		"refusal": {`{"at":"2026-01-01T00:00:00Z","revision":{"epoch":1,"counter":2},"bytes":70000}`, &FrameRefusal{}},
	} {
		if err := record.DecodeStrict([]byte(tc.body), tc.into); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		bad := strings.TrimSuffix(tc.body, "}") + `,"extra":1}`
		if err := record.DecodeStrict([]byte(bad), tc.into); err == nil {
			t.Errorf("%s: unknown field accepted", name)
		}
	}
}

func TestGatewayStatusNoRefusalKey(t *testing.T) {
	raw, _ := json.Marshal(GatewayStatus{Epoch: 1})
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["recordFramesRefused"]; ok {
		t.Errorf("an M10 gateway status has a refusal key: %s", raw)
	}
	raw, _ = json.Marshal(GatewayStatus{RecordFramesRefused: map[string]FrameRefusal{"c": {Bytes: 1}}})
	if !strings.Contains(string(raw), `"recordFramesRefused":{"c":`) {
		t.Errorf("refusal missing: %s", raw)
	}
}
