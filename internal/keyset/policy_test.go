package keyset

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
)

// chainFixture holds a held recovery set and a held mgmt-keys set with one key.
type chainFixture struct {
	recovery, mgmt *Held
	trust          Trust
}

func newFixture(t *testing.T) chainFixture {
	t.Helper()
	recovery := heldOf(t, envelope(t, recoverySet(ver(1, 1), "", recKeys), rec(0)))
	mgmt := heldOf(t, envelope(t, mgmtSet(ver(1, 1), "", mgmtA), rec(0)))
	return chainFixture{recovery: recovery, mgmt: mgmt, trust: Trust{Recovery: recovery, Directory: approverDir()}}
}

func (f chainFixture) nextMgmt(counter uint64) Set {
	return mgmtSet(ver(1, counter), f.mgmt.PayloadSHA256, mgmtA, mgmtB)
}

func TestKeysetChainRules(t *testing.T) {
	f := newFixture(t)
	quorum3 := []signer{rec(0), rec(1), rec(2)}
	statement := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	withStatement := f.trust
	withStatement.Epoch, withStatement.Statement = 2, statement

	held2 := heldOf(t, envelope(t, f.nextMgmt(2), quorum3...))
	wrongPrev := mgmtSet(ver(1, 2), f.recovery.PayloadSHA256, mgmtA, mgmtB)
	prod := f.nextMgmt(2)
	prod.Env = "prod"
	up := mgmtSet(ver(2, 1), f.mgmt.PayloadSHA256, mgmtA, mgmtB)
	badStatement := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1))
	lowStatement := withStatement
	lowStatement.Epoch = 1
	badProof := f.trust
	badProof.Epoch, badProof.Statement = 2, badStatement

	rows := []struct {
		name    string
		held    *Held
		env     []byte
		trust   Trust
		detail  string
		changed bool
	}{
		{"counter_skip", f.mgmt, envelope(t, f.nextMgmt(3), quorum3...), f.trust, DetailVersion, false},
		{"lower", held2, envelope(t, mgmtSet(ver(1, 1), "", mgmtA), quorum3...), f.trust, DetailVersion, false},
		{"same_envelope_noop", held2, held2.Envelope, f.trust, "", false},
		{"conflict", f.mgmt, envelope(t, mgmtSet(ver(1, 1), "", mgmtB), quorum3...), f.trust, DetailConflict, false},
		{"previous_mismatch", f.mgmt, envelope(t, wrongPrev, quorum3...), f.trust, DetailPrevious, false},
		{"other_env", f.mgmt, envelope(t, prod, quorum3...), f.trust, DetailEnv, false},
		{"other_class", f.mgmt, envelope(t, recoverySet(ver(1, 2), f.mgmt.PayloadSHA256, recKeys), quorum3...), f.trust, DetailClass, false},
		{"epoch_up_no_statement", f.mgmt, envelope(t, up, quorum3...), f.trust, DetailEpoch, false},
		{"epoch_up_unproven_statement", f.mgmt, envelope(t, up, quorum3...), badProof, DetailEpoch, false},
		{"epoch_up_statement_of_other_epoch", f.mgmt, envelope(t, up, quorum3...), lowStatement, DetailEpoch, false},
		{"epoch_up_counter_two", f.mgmt, envelope(t, mgmtSet(ver(2, 2), f.mgmt.PayloadSHA256, mgmtA, mgmtB), quorum3...), withStatement, DetailVersion, false},
		{"epoch_up_with_statement", f.mgmt, envelope(t, up, quorum3...), withStatement, "", true},
		{"no_held_set", nil, envelope(t, f.nextMgmt(2), quorum3...), f.trust, DetailVersion, false},
		{"valid", f.mgmt, envelope(t, f.nextMgmt(2), quorum3...), f.trust, "", true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, changed, err := Adopt(r.held, r.env, testEnv, r.trust, Quorum)
			if r.detail != "" {
				wantDetail(t, err, r.detail)
				return
			}
			if err != nil || changed != r.changed {
				t.Fatalf("Adopt: changed %v, %v", changed, err)
			}
			if changed && got.Set.Version == r.held.Set.Version {
				t.Error("the version did not change")
			}
			if !changed && got.PayloadSHA256 != r.held.PayloadSHA256 {
				t.Error("a no-op returned another set")
			}
		})
	}
}

func TestKeysetSignerRules(t *testing.T) {
	f := newFixture(t)
	appA := signer{"approver-a", keyA}
	appB := signer{"approver-b", keyB}
	appC := signer{"approver-c", keyC}
	mgmtd := signer{approve.KeyIDMgmt, mgmtA}
	mgmtSets := f.nextMgmt(2)

	newRecovery := func(slot int) Set {
		keys := append([]ed25519.PrivateKey(nil), recKeys...)
		keys[slot] = newRec
		return recoverySet(ver(1, 2), f.recovery.PayloadSHA256, keys)
	}
	newFive := signer{recID(4), newRec}
	rootsHeld := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", goodRoot(t)), rec(0)))
	rootsNext := rootsSet(ver(1, 2), rootsHeld.PayloadSHA256, goodRoot(t), goodRoot(t))
	wrongKey := signer{recID(1), recKeys[2]}

	rows := []struct {
		name   string
		held   *Held
		set    Set
		by     []signer
		mode   Mode
		trust  Trust
		detail string
	}{
		{"mgmtd_only", f.mgmt, mgmtSets, []signer{mgmtd}, Planned, f.trust, DetailSigners},
		{"mgmtd_only_quorum_mode", f.mgmt, mgmtSets, []signer{mgmtd, appA, appB}, Quorum, f.trust, DetailSigners},
		{"two_recovery", f.mgmt, mgmtSets, []signer{rec(0), rec(1)}, Quorum, f.trust, DetailSigners},
		{"three_recovery_valid", f.mgmt, mgmtSets, []signer{rec(0), rec(1), rec(2)}, Quorum, f.trust, ""},
		{"recovery_twice", f.mgmt, mgmtSets, []signer{rec(0), rec(0), rec(1)}, Quorum, f.trust, DetailSigners},
		{"recovery_keyid_on_other_key", f.mgmt, mgmtSets, []signer{rec(0), wrongKey, rec(3)}, Quorum, f.trust, DetailSigners},
		{"quorum_of_new_set", f.recovery, newRecovery(4), []signer{rec(0), rec(1), newFive}, Quorum, f.trust, DetailSigners},
		{"replaced_key_counts", f.recovery, newRecovery(4), []signer{rec(0), rec(1), rec(4), newFive}, Quorum, f.trust, DetailSigners},
		{"new_recovery_key_unsigned", f.recovery, newRecovery(4), []signer{rec(0), rec(1), rec(2)}, Quorum, f.trust, DetailSigners},
		{"new_recovery_key_other_id", f.recovery, newRecovery(4), []signer{rec(0), rec(1), rec(2), {recID(3), newRec}}, Quorum, f.trust, DetailSigners},
		{"recovery_three_others_and_new", f.recovery, newRecovery(4), []signer{rec(0), rec(1), rec(2), newFive}, Planned, f.trust, ""},
		{"planned_one_approver", f.mgmt, mgmtSets, []signer{mgmtd, appA}, Planned, f.trust, DetailSigners},
		{"planned_same_approver_twice", f.mgmt, mgmtSets, []signer{mgmtd, appA, appA}, Planned, f.trust, DetailSigners},
		{"planned_app_role", f.mgmt, mgmtSets, []signer{mgmtd, appA, appC}, Planned, f.trust, DetailSigners},
		{"planned_recovery_prefixed_approver", f.mgmt, mgmtSets, []signer{mgmtd, appA, {"recovery-9", keyZ}}, Planned, f.trust, DetailSigners},
		{"planned_mgmtd_unknown_key", f.mgmt, mgmtSets, []signer{{approve.KeyIDMgmt, keyZ}, appA, appB}, Planned, f.trust, DetailSigners},
		{"planned_no_directory", f.mgmt, mgmtSets, []signer{mgmtd, appA, appB}, Planned, Trust{Recovery: f.recovery}, DetailSigners},
		{"planned_valid", f.mgmt, mgmtSets, []signer{mgmtd, appA, appB}, Planned, f.trust, ""},
		{"roots_planned_refused", rootsHeld, rootsNext, []signer{rec(0), rec(1), rec(2)}, Planned, f.trust, DetailSigners},
		{"roots_quorum_valid", rootsHeld, rootsNext, []signer{rec(0), rec(1), rec(2)}, Quorum, f.trust, ""},
		{"roots_no_recovery", rootsHeld, rootsNext, []signer{rec(0), rec(1), rec(2)}, Quorum, Trust{}, DetailSigners},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, _, err := Adopt(r.held, envelope(t, r.set, r.by...), testEnv, r.trust, r.mode)
			if r.detail == "" {
				if err != nil {
					t.Fatalf("Adopt: %v", err)
				}
				return
			}
			wantDetail(t, err, r.detail)
		})
	}
}

func TestKeysetRootExpiry(t *testing.T) {
	f := newFixture(t)
	q := []signer{rec(0), rec(1), rec(2)}
	now := time.Now()
	old := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))
	fresh := goodRoot(t)
	v1 := heldOf(t, rawBy(t, rootsSet(ver(1, 1), "", old), rec(0)))
	t.Run("chain_through_expired_root", func(t *testing.T) {
		v2env := rawBy(t, rootsSet(ver(1, 2), v1.PayloadSHA256, old, fresh), q...)
		v2, changed, err := Adopt(v1, v2env, testEnv, f.trust, Quorum)
		if err != nil || !changed {
			t.Fatalf("v2: %v", err)
		}
		v3, changed, err := Adopt(&v2, envelope(t, rootsSet(ver(1, 3), v2.PayloadSHA256, fresh), q...), testEnv, f.trust, Quorum)
		if err != nil || !changed || v3.Set.Version != ver(1, 3) {
			t.Fatalf("v3: %v", err)
		}
	})
	t.Run("adopt_adds_expired_root_refused", func(t *testing.T) {
		held := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", fresh), rec(0)))
		env := rawBy(t, rootsSet(ver(1, 2), held.PayloadSHA256, fresh, old), q...)
		_, _, err := Adopt(held, env, testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
	})
	t.Run("adopt_adds_root_valid_only_later", func(t *testing.T) {
		held := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", fresh), rec(0)))
		near := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(4*time.Minute), now.Add(time.Hour))
		if _, changed, err := Adopt(held, rawBy(t, rootsSet(ver(1, 2), held.PayloadSHA256, fresh, near), q...), testEnv, f.trust, Quorum); err != nil || !changed {
			t.Fatalf("a root valid in 4 minutes: %v", err)
		}
		far := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(10*time.Minute), now.Add(time.Hour))
		_, _, err := Adopt(held, rawBy(t, rootsSet(ver(1, 2), held.PayloadSHA256, fresh, far), q...), testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
	})
}

func TestKeysetShortHeldSet(t *testing.T) {
	f := newFixture(t)
	short := *f.recovery
	short.Set.Keys = short.Set.Keys[:2]
	next := recoverySet(ver(1, 2), short.PayloadSHA256, append([]ed25519.PrivateKey{newRec}, recKeys[1:]...))
	_, _, err := Adopt(&short, envelope(t, next, rec(1), rec(2), rec(3), signer{recID(0), newRec}), testEnv, f.trust, Quorum)
	wantDetail(t, err, DetailShape)
}

func TestKeysetRecoveryEpochRise(t *testing.T) {
	f := newFixture(t)
	statement := statementEnv(t, Statement{Env: testEnv, Epoch: 2, IssuedAt: time.Now().UTC()}, rec(0), rec(1), rec(2))
	keys := append([]ed25519.PrivateKey(nil), recKeys...)
	keys[4] = newRec
	next := recoverySet(ver(2, 1), f.recovery.PayloadSHA256, keys)
	env := envelope(t, next, rec(0), rec(1), rec(2), signer{recID(4), newRec})
	_, _, err := Adopt(f.recovery, env, testEnv, f.trust, Quorum)
	wantDetail(t, err, DetailEpoch)
	tr := f.trust
	tr.Epoch, tr.Statement = 2, statement
	got, changed, err := Adopt(f.recovery, env, testEnv, tr, Quorum)
	if err != nil || !changed || got.Set.Version != ver(2, 1) {
		t.Fatalf("Adopt: %v", err)
	}
}

func TestKeysetShapeRules(t *testing.T) {
	f := newFixture(t)
	quorum3 := []signer{rec(0), rec(1), rec(2)}
	t.Run("narrow_to_no_root", func(t *testing.T) {
		_, err := Sign(rootsSet(ver(1, 2), strings64()), "recovery-1", recKeys[0])
		wantDetail(t, err, DetailShape)
	})
	t.Run("narrow_through_parse_and_adopt", func(t *testing.T) {
		held := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", goodRoot(t)), rec(0)))
		empty := rawBy(t, rootsSet(ver(1, 2), held.PayloadSHA256), quorum3...)
		_, _, err := Parse(empty)
		wantDetail(t, err, DetailShape)
		_, _, err = Adopt(held, empty, testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
		noMgmt := rawBy(t, mgmtSet(ver(1, 2), f.mgmt.PayloadSHA256), quorum3...)
		_, _, err = Parse(noMgmt)
		wantDetail(t, err, DetailShape)
		_, _, err = Adopt(f.mgmt, noMgmt, testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
	})
	t.Run("narrow_to_no_mgmtd_key", func(t *testing.T) {
		_, err := Sign(mgmtSet(ver(1, 2), f.mgmt.PayloadSHA256), "recovery-1", recKeys[0])
		wantDetail(t, err, DetailShape)
	})
	t.Run("recovery_change_of_two_keys", func(t *testing.T) {
		keys := append([]ed25519.PrivateKey(nil), recKeys...)
		keys[3], keys[4] = newRec, key(17)
		next := recoverySet(ver(1, 2), f.recovery.PayloadSHA256, keys)
		by := append(quorum3, signer{recID(3), newRec}, signer{recID(4), key(17)})
		_, _, err := Adopt(f.recovery, envelope(t, next, by[:4]...), testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
	})
	t.Run("recovery_change_of_no_key", func(t *testing.T) {
		next := recoverySet(ver(1, 2), f.recovery.PayloadSHA256, recKeys)
		_, _, err := Adopt(f.recovery, envelope(t, next, quorum3...), testEnv, f.trust, Quorum)
		wantDetail(t, err, DetailShape)
	})
}

func TestKeysetOwnQuorum(t *testing.T) {
	s := recoverySet(ver(1, 1), "", recKeys)
	foreign := signer{recID(0), keyZ}
	rows := []struct {
		name string
		by   []signer
		want bool
	}{
		{"three own keys", []signer{rec(0), rec(1), rec(2)}, true},
		{"two own keys", []signer{rec(0), rec(1)}, false},
		{"two own keys and a foreign key under an own id", []signer{rec(0), rec(1), {recID(2), keyZ}}, false},
		{"three foreign keys", []signer{foreign, {recID(1), keyZ}, {recID(2), keyZ}}, false},
		{"one own key signing three times", []signer{rec(0), rec(0), rec(0)}, false},
	}
	for _, row := range rows {
		if got := OwnQuorum(*heldOf(t, envelope(t, s, row.by...))); got != row.want {
			t.Errorf("%s: got %v, want %v", row.name, got, row.want)
		}
	}
}
