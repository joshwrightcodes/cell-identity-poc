package keyset

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestStatementRules(t *testing.T) {
	f := newFixture(t)
	st := Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	other := st
	other.Env = "prod"
	lowerHeld := heldOf(t, envelope(t, recoverySet(ver(3, 1), "", recKeys), rec(0)))
	rows := []struct {
		name     string
		env      []byte
		recovery Held
		detail   string
	}{
		{"missing", nil, *f.recovery, DetailMissing},
		{"garbage", []byte("{"), *f.recovery, DetailDecode},
		{"two_signatures", statementEnv(t, st, rec(0), rec(1)), *f.recovery, DetailQuorum},
		{"same_key_twice", statementEnv(t, st, rec(0), rec(0), rec(1)), *f.recovery, DetailQuorum},
		{"keyid_on_other_key", statementEnv(t, st, rec(0), rec(1), signer{recID(2), recKeys[3]}), *f.recovery, DetailQuorum},
		{"other_env", statementEnv(t, other, rec(0), rec(1), rec(2)), *f.recovery, DetailEnv},
		{"lower", statementEnv(t, st, rec(0), rec(1), rec(2)), *lowerHeld, DetailLower},
		{"valid", statementEnv(t, st, rec(0), rec(1), rec(2)), *f.recovery, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, err := ParseStatement(r.env, testEnv, r.recovery)
			if r.detail != "" {
				wantDetail(t, err, r.detail)
				return
			}
			if err != nil || got.Epoch != 2 || got.Env != testEnv || !got.IssuedAt.Equal(st.IssuedAt) {
				t.Fatalf("ParseStatement: %+v, %v", got, err)
			}
		})
	}
	t.Run("envelope_too_large", func(t *testing.T) {
		_, err := ParseStatement(make([]byte, MaxStatementEnvelopeBytes+1), testEnv, *f.recovery)
		wantDetail(t, err, DetailDecode)
		if err == nil || !strings.Contains(err.Error(), "envelope of") {
			t.Errorf("the size check did not run first: %v", err)
		}
	})
	t.Run("unknown_field", func(t *testing.T) {
		env := rawStatement(t, `{"env":"dev","epoch":2,"issuedAt":"2026-12-01T09:00:00Z","x":1}`)
		_, err := ParseStatement(env, testEnv, *f.recovery)
		wantDetail(t, err, DetailDecode)
	})
	t.Run("too_large", func(t *testing.T) {
		pad := make([]byte, maxStatementBytes)
		for i := range pad {
			pad[i] = ' '
		}
		env := rawStatement(t, `{"env":"dev","epoch":2,"issuedAt":"2026-12-01T09:00:00Z"}`+string(pad))
		_, err := ParseStatement(env, testEnv, *f.recovery)
		wantDetail(t, err, DetailDecode)
	})
}

// rawStatement signs the text with three recovery keys.
func rawStatement(t *testing.T, body string) []byte {
	t.Helper()
	env, err := signRaw(body, rec(0), rec(1), rec(2))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestKeysetDetailNames(t *testing.T) {
	names := map[string]string{
		DetailDecode: "decode", DetailEnv: "env", DetailClass: "class", DetailShape: "shape",
		DetailVersion: "version", DetailPrevious: "previous", DetailSigners: "signers",
		DetailConflict: "conflict", DetailEpoch: "epoch", DetailMissing: "missing",
		DetailQuorum: "quorum", DetailLower: "lower",
	}
	for got, want := range names {
		if got != want {
			t.Errorf("detail %q, want %q", got, want)
		}
	}
	if Detail(nil) != "" {
		t.Error("Detail(nil) is not empty")
	}
	if got := Detail(errors.New("plain")); got != DetailDecode {
		t.Errorf("Detail of a plain error: %q", got)
	}
	_, _, err := Parse([]byte("{"))
	if Detail(err) != DetailDecode {
		t.Errorf("Detail of a bad envelope: %q", Detail(err))
	}
	if Detail(refuse(DetailEpoch, "x")) != "epoch" {
		t.Error("Detail of a refusal")
	}
}
