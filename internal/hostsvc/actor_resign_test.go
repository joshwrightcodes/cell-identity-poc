package hostsvc

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

// resignedSame signs the step again at the same key epoch under a new key.
func (ae *actorEnv) resignedSame(s step.Step) (ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	ae.t.Helper()
	pub, priv := newKey(ae.t)
	env, err := step.Sign(s, priv)
	if err != nil {
		ae.t.Fatal(err)
	}
	return pub, priv, env
}

func TestSameEpochResign(t *testing.T) {
	t.Run("swaps_when_spec_signer_is_new_key", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.submit(s, env)
		newPub, newPriv, env2 := ae.resignedSame(s)
		ae.setKeys(newPub)
		ae.putSpecKey(newPriv, []spec.StepEntry{ae.indexOf(s, env2)}, nil)
		st, err := ae.a.Submit(env2, s)
		if err != nil || st.State != mgmtapi.StepQueued {
			t.Fatalf("Submit = %+v %v", st, err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env2) || got.KeyEpoch != s.KeyEpoch {
			t.Errorf("entry after the swap: %+v", got)
		}
		if _, err := ae.a.Submit(env, s); !errors.Is(err, ErrConflict) {
			t.Fatalf("old-key replay after the swap = %v, want ErrConflict", err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env2) {
			t.Error("the old-key envelope came back")
		}
	})
	t.Run("conflict_when_both_verify_under_spec_signer", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.submit(s, env)
		again := append(append([]byte(nil), env...), '\n')
		if _, err := ae.a.Submit(again, s); !errors.Is(err, ErrConflict) {
			t.Fatalf("Submit = %v, want ErrConflict", err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env) {
			t.Error("the journal envelope changed")
		}
	})
	t.Run("spec_behind_when_stored_verifies_and_new_is_another_trusted_key", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.submit(s, env)
		newPub, _, env2 := ae.resignedSame(s)
		ae.setKeys(ae.pub, newPub)
		if _, err := ae.a.Submit(env2, s); !errors.Is(err, ErrSpecBehind) {
			t.Fatalf("Submit = %v, want ErrSpecBehind", err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env) {
			t.Error("the journal envelope changed")
		}
	})
	t.Run("spec_behind_when_new_not_signed_by_spec_signer", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.newStep("dev-cell-1", nil)
		ae.submit(s, env)
		pub2, priv2 := newKey(t)
		pub3, _, env3 := ae.resignedSame(s)
		ae.setKeys(ae.pub, pub2, pub3)
		ae.putSpecKey(priv2, []spec.StepEntry{ae.indexOf(s, env)}, nil)
		if _, err := ae.a.Submit(env3, s); !errors.Is(err, ErrSpecBehind) {
			t.Fatalf("Submit = %v, want ErrSpecBehind", err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env) {
			t.Error("the journal envelope changed")
		}
	})
	t.Run("final_step_returns_its_status", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.putEntry(s, env, func(e *JournalEntry) { e.Status.State = mgmtapi.StepFailedFinal })
		newPub, _, env2 := ae.resignedSame(s)
		ae.setKeys(newPub)
		st, err := ae.a.Submit(env2, s)
		if err != nil || st.State != mgmtapi.StepFailedFinal {
			t.Fatalf("Submit = %+v %v, want the final status", st, err)
		}
	})
	t.Run("spec_behind_when_signer_left_the_keys", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.submit(s, env)
		newPub, _, env2 := ae.resignedSame(s)
		ae.setKeys(newPub)
		if _, err := ae.a.Submit(env2, s); !errors.Is(err, ErrSpecBehind) {
			t.Fatalf("Submit = %v, want ErrSpecBehind", err)
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env) {
			t.Error("the journal envelope changed")
		}
	})
	t.Run("put_answers_503_while_spec_lags", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		h := ae.stepHandler()
		s, env := ae.indexed("dev-cell-1", nil)
		if rec := putStep(h, s.ID, env); rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
		newPub, newPriv, env2 := ae.resignedSame(s)
		ae.setKeys(newPub)
		checkDenied(t, putStep(h, s.ID, env2), 503, "30")
		if !strings.Contains(ae.logs.String(), step.DetailSpecBehind) {
			t.Errorf("no %s in the log", step.DetailSpecBehind)
		}
		ae.putSpecKey(newPriv, []spec.StepEntry{ae.indexOf(s, env2)}, nil)
		if rec := putStep(h, s.ID, env2); rec.Code != 200 {
			t.Fatalf("PUT after the spec: %d %s", rec.Code, rec.Body.String())
		}
		if got := mustEntry(t, ae.j, s.ID); got.EnvelopeSHA256 != envelopeDigest(env2) {
			t.Errorf("entry after the swap: %+v", got)
		}
	})
	t.Run("queued_step_holds_then_runs_after_swap", func(t *testing.T) {
		ae := newActorEnv(t, nil)
		s, env := ae.indexed("dev-cell-1", nil)
		ae.submit(s, env)
		newPub, newPriv, env2 := ae.resignedSame(s)
		ae.setKeys(newPub)
		ae.putSpecKey(newPriv, []spec.StepEntry{ae.indexOf(s, env2)}, nil)
		ae.start()
		waitUntil(t, "the hold", 5*time.Second, func() bool { return strings.Contains(ae.logs.String(), "step_resign_wait") })
		if st := ae.status(s.ID); st.State != mgmtapi.StepQueued || len(ae.stagesRun()) != 0 {
			t.Fatalf("while held: %+v, stages run %v, want queued and none", st, ae.stagesRun())
		}
		if _, err := ae.a.Submit(env2, s); err != nil {
			t.Fatal(err)
		}
		ae.waitState(s.ID, mgmtapi.StepDone)
	})
}
