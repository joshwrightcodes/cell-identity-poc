package bundleapply

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

type fakeApprovals struct {
	held                *approve.Held
	floor               bundle.Version
	heldErr, floorErr   error
	raiseErr            error
	raised              []bundle.Version
	heldReads, floorGet int
}

func (f *fakeApprovals) Held(context.Context) (*approve.Held, error) {
	f.heldReads++
	return f.held, f.heldErr
}

func (f *fakeApprovals) Floor(context.Context) (bundle.Version, error) {
	f.floorGet++
	return f.floor, f.floorErr
}

func (f *fakeApprovals) RaiseFloor(_ context.Context, v bundle.Version) error {
	if f.raiseErr != nil {
		return f.raiseErr
	}
	f.raised = append(f.raised, v)
	if v.Compare(f.floor) > 0 {
		f.floor = v
	}
	return nil
}

// approvers holds the keys of the test directory: a and b are platform approvers, c an app approver.
type approvers map[string]ed25519.PrivateKey

func newApprovers(t *testing.T) (approvers, *approve.Held) {
	t.Helper()
	keys := approvers{}
	dir := approve.Directory{Env: tEnv, Version: bundle.Version{Epoch: 1, Counter: 1}}
	for _, id := range []string{"approver-a", "approver-b", "approver-c"} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = priv
		roles := []string{approve.RolePlatform}
		if id == "approver-c" {
			roles = []string{approve.RoleApp}
		}
		dir.Approvers = append(dir.Approvers, approve.Approver{ID: id, Roles: roles, PublicKey: pub})
	}
	return keys, &approve.Held{Directory: dir}
}

// signApproved signs b with the key of mgmtd, the author and floor, then adds one approval for each
// id. A key of other replaces the key of the listed ID, so that the approval does not verify.
func (e *env) signApproved(b built, author string, floor bundle.Version, keys approvers, ids ...string) []byte {
	e.t.Helper()
	st := bundle.NewStatement(tEnv, tTarget, b.set, b.root.Digest)
	st.Predicate.Author, st.Predicate.Floor = author, floor
	att, err := bundle.SignAttestation(st, e.priv)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, id := range ids {
		if att, err = record.AddSignature(att, bundle.PayloadType, id, keys[id]); err != nil {
			e.t.Fatal(err)
		}
	}
	return att
}

// approvalEnv returns an env whose applier holds the fake approvals.
func approvalEnv(t *testing.T) (*env, *fakeApprovals, approvers) {
	t.Helper()
	e := newEnv(t)
	keys, held := newApprovers(t)
	fa := &fakeApprovals{held: held}
	e.cfg.Approvals = fa
	e.a = e.applier(e.cfg)
	return e, fa, keys
}

// appOnly changes only the application component of the bootstrap set.
func appOnly(v string) []spec {
	return []spec{
		{"apps-sample", "apps-sample", cmap("apps-sample", "app", v)},
		{"network-policy", "cell-system", cmap("cell-system", "np", "boot")},
	}
}

func (e *env) setSigned(counter uint64, specs []spec, author string, floor bundle.Version, keys approvers, ids ...string) built {
	e.t.Helper()
	b := e.build(tTarget, bundle.Version{Epoch: 1, Counter: counter}, specs)
	b.att = e.signApproved(b, author, floor, keys, ids...)
	return b
}

// signedBase applies a platform-approved set that holds the bootstrap digests, so that the state
// has a signed base for the class rule. The next counter is 2.
func (e *env) signedBase(t *testing.T, keys approvers) {
	t.Helper()
	b := e.setSigned(1, appOnly("boot"), "alice", bundle.Version{}, keys, "approver-a")
	wantOutcome(t, e.apply("opBase", b), op.OutcomeApplied, "", "")
}

func TestApplyUnapprovedRefused(t *testing.T) {
	e, _, keys := approvalEnv(t)
	b := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys)
	before := e.state()
	writes := len(e.storeWrites())
	wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, "none")
	if len(e.storeWrites()) != writes || e.tagWrites() != 0 {
		t.Fatal("a refused set wrote to the store or moved the tag")
	}
	st := e.state()
	if st.Version != before.Version || st.Root.Digest != before.Root.Digest || st.State != stateHealthy {
		t.Fatalf("a refusal moved the state: %+v", st)
	}
	if st.Result == nil || st.Result.OpID != "op1" || st.Result.Reason != op.ReasonApprovalMissing || st.Result.Detail != "none" {
		t.Fatalf("result = %+v", st.Result)
	}
	// The same operation ID answers from the stored result.
	wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, "none")
}

func TestApplyApprovalDetails(t *testing.T) {
	cases := []struct {
		name   string
		noDir  bool
		author string
		sign   func(keys approvers) (ids []string)
		other  bool
		detail string
	}{
		{name: "no_directory", noDir: true, author: "alice", detail: approve.DetailNoDirectory, sign: func(approvers) []string { return []string{"approver-a"} }},
		{name: "signature", author: "alice", other: true, detail: approve.DetailSignature, sign: func(approvers) []string { return []string{"approver-a"} }},
		{name: "unknown_approver", author: "alice", detail: approve.DetailUnknown, sign: func(approvers) []string { return []string{"approver-z"} }},
		{name: "self", author: "approver-a", detail: approve.DetailSelf, sign: func(approvers) []string { return []string{"approver-a"} }},
		{name: "role", author: "alice", detail: approve.DetailRole, sign: func(approvers) []string { return []string{"approver-c"} }},
		{name: "none", author: "alice", detail: approve.DetailNone, sign: func(approvers) []string { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, fa, keys := approvalEnv(t)
			if tc.noDir {
				fa.held = nil
			}
			keys["approver-z"] = keys["approver-a"]
			if tc.other {
				_, k, _ := ed25519.GenerateKey(nil)
				keys["approver-a"] = k
			}
			b := e.setSigned(1, std("a"), tc.author, bundle.Version{}, keys, tc.sign(keys)...)
			wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, tc.detail)
			if e.tagWrites() != 0 {
				t.Fatal("the tag moved")
			}
		})
	}
}

func TestApplyAppOnlyAnyRole(t *testing.T) {
	for _, id := range []string{"approver-a", "approver-c"} {
		t.Run(id, func(t *testing.T) {
			e, _, keys := approvalEnv(t)
			e.signedBase(t, keys)
			b := e.setSigned(2, appOnly("a"), "alice", bundle.Version{}, keys, id)
			wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
		})
	}
	t.Run("no change", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		e.signedBase(t, keys)
		b := e.setSigned(2, appOnly("boot"), "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
	})
}

func TestApplyPlatformNeedsPlatform(t *testing.T) {
	e, _, keys := approvalEnv(t)
	b := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-c")
	wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
	b = e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-c", "approver-b")
	wantOutcome(t, e.apply("op2", b), op.OutcomeApplied, "", "")
}

// setSpecChanged builds a set of std("a") at counter whose component name carries the change f and
// keeps every content digest, then signs it with the approvals of ids.
func (e *env) setSpecChanged(counter uint64, name string, f func(*bundle.Component), keys approvers, ids ...string) built {
	e.t.Helper()
	b := e.build(tTarget, bundle.Version{Epoch: 1, Counter: counter}, std("a"))
	for i := range b.set.Components {
		if b.set.Components[i].Name == name {
			f(&b.set.Components[i])
		}
	}
	root, err := bundle.ComposeRoot(e.cfg.Role, b.set, e.cfg.Policy)
	if err != nil {
		e.t.Fatal(err)
	}
	b.root = root
	e.roots[root.Digest] = b.digests()
	b.att = e.signApproved(b, "alice", bundle.Version{}, keys, ids...)
	return b
}

func TestApplyClassNeedsWholeComponent(t *testing.T) {
	changes := map[string]func(*bundle.Component){
		"wave": func(c *bundle.Component) { c.Wave = 7 },
		"ignore": func(c *bundle.Component) {
			c.IgnoreDifferences = json.RawMessage(`[{"group":"networking.k8s.io","kind":"NetworkPolicy","name":"x","namespace":"cell-system","jsonPointers":["/spec"]}]`)
		},
	}
	for name, f := range changes {
		t.Run(name, func(t *testing.T) {
			e, _, keys := approvalEnv(t)
			a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
			wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
			b := e.setSpecChanged(2, "network-policy", f, keys, "approver-c")
			if b.digests()["network-policy"] != a.digests()["network-policy"] {
				t.Fatal("the content digest changed")
			}
			wantOutcome(t, e.apply("opB", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
			c := e.setSpecChanged(2, "network-policy", f, keys, "approver-b")
			wantOutcome(t, e.apply("opC", c), op.OutcomeApplied, "", "")
		})
	}
	t.Run("state without spec digests", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
		st := e.state()
		st.Specs = nil
		e.mustWriteState(st)
		app := []spec{{"apps-sample", "apps-sample", cmap("apps-sample", "app", "z")}, std("a")[1]}
		b := e.setSigned(2, app, "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("opB", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
	})
}

func TestApplyClassBaseStates(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
		// The healthy state holds the platform component of a, so a change of the app alone needs no role.
		app := []spec{{"apps-sample", "apps-sample", cmap("apps-sample", "app", "z")}, std("a")[1]}
		b := e.setSigned(2, app, "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("opB", b), op.OutcomeApplied, "", "")
	})
	t.Run("rolled_back", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		st := e.state()
		st.Source, st.State, st.Version = sourceSigned, stateRolledBack, bundle.Version{Epoch: 1, Counter: 5}
		st.Good = []Good{{ContentSHA256: "signed", Root: st.Root, Components: e.boot.digests(), Specs: e.boot.specs()}}
		st.Components = map[string]string{"apps-sample": "sha256:other", "network-policy": "sha256:other"}
		e.mustWriteState(st)
		b := e.setSigned(6, appOnly("a"), "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
	})
	t.Run("applying", func(t *testing.T) {
		// A stale applying state names another set, so the set below is new and good[0] is its base.
		e, _, keys := approvalEnv(t)
		st := e.state()
		st.Source, st.State, st.Version, st.ContentSHA256 = sourceSigned, stateApplying, bundle.Version{Epoch: 1, Counter: 2}, "other"
		st.Good = []Good{{ContentSHA256: "signed", Root: st.Root, Components: e.boot.digests(), Specs: e.boot.specs()}}
		b := e.setSigned(3, std("a"), "alice", bundle.Version{}, keys, "approver-c")
		st.Components = b.digests()
		e.mustWriteState(st)
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
	})
	t.Run("bootstrap", func(t *testing.T) {
		// The state that scripts/lib.sh writes: healthy, with components and no signed set.
		e, _, keys := approvalEnv(t)
		if st := e.state(); st.Source != "bootstrap" || st.State != stateHealthy || len(st.Components) == 0 || len(st.Good) != 0 {
			t.Fatalf("bootstrap state = %+v", st)
		}
		b := e.setSigned(1, appOnly("a"), "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
		b = e.setSigned(1, appOnly("a"), "alice", bundle.Version{}, keys, "approver-b")
		wantOutcome(t, e.apply("op2", b), op.OutcomeApplied, "", "")
	})
	t.Run("rolled_back over the bootstrap root", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		st := e.state()
		st.Source, st.State, st.Version = sourceSigned, stateRolledBack, bundle.Version{Epoch: 1, Counter: 1}
		st.Good = []Good{{Root: st.Root, Components: e.boot.digests()}}
		e.mustWriteState(st)
		b := e.setSigned(2, appOnly("a"), "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
	})
	t.Run("unknown component leaves", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		st := e.state()
		st.Source, st.State, st.Version, st.ContentSHA256 = sourceSigned, stateHealthy, bundle.Version{Epoch: 1, Counter: 1}, "signed"
		st.Components, st.Specs = maps.Clone(e.boot.digests()), maps.Clone(e.boot.specs())
		st.Components["not-in-policy"], st.Specs["not-in-policy"] = "sha256:gone", "gone"
		e.mustWriteState(st)
		b := e.setSigned(2, appOnly("boot"), "alice", bundle.Version{}, keys, "approver-c")
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailRole)
	})
}

func TestApplyBelowFloor(t *testing.T) {
	floor := bundle.Version{Epoch: 1, Counter: 5}
	cases := []struct {
		name  string
		state func(st *State)
	}{
		{"with_approvals", func(*State) {}},
		{"after_key_reset", func(st *State) {
			st.KeySHA256, st.Version = "other-key", bundle.Version{Epoch: 1, Counter: 9}
		}},
		{"mark_lowered", func(st *State) { st.Version = bundle.Version{Epoch: 1, Counter: 1} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, fa, keys := approvalEnv(t)
			fa.floor = floor
			st := e.state()
			tc.state(&st)
			e.mustWriteState(st)
			b := e.setSigned(3, std("a"), "alice", bundle.Version{}, keys, "approver-a")
			wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonVersionOld, approve.DetailFloor)
			if e.tagWrites() != 0 {
				t.Fatal("the tag moved")
			}
			// A set at the floor passes.
			ok := e.setSigned(5, std("a"), "alice", bundle.Version{}, keys, "approver-a")
			wantOutcome(t, e.apply("op2", ok), op.OutcomeApplied, "", "")
		})
	}
	t.Run("below the mark and the floor", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		fa.floor = floor
		st := e.state()
		st.Version = bundle.Version{Epoch: 1, Counter: 8}
		e.mustWriteState(st)
		b := e.setSigned(3, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonVersionOld, approve.DetailFloor)
	})
	t.Run("unapproved below the mark", func(t *testing.T) {
		e, _, keys := approvalEnv(t)
		st := e.state()
		st.Version = bundle.Version{Epoch: 1, Counter: 8}
		e.mustWriteState(st)
		b := e.setSigned(3, std("a"), "alice", bundle.Version{}, keys)
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonApprovalMissing, approve.DetailNone)
	})
	t.Run("floor before approvals", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		fa.floor = floor
		b := e.setSigned(3, std("a"), "alice", bundle.Version{}, keys)
		wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonVersionOld, approve.DetailFloor)
	})
}

func TestFloorAboveVersionRefused(t *testing.T) {
	for _, withApprovals := range []bool{true, false} {
		for name, floor := range map[string]bundle.Version{
			"above":       {Epoch: 1, Counter: 9},
			"other_epoch": {Epoch: 2, Counter: 1},
		} {
			t.Run(fmt.Sprintf("%s/approvals=%v", name, withApprovals), func(t *testing.T) {
				e, fa, _ := approvalEnv(t)
				if !withApprovals {
					e.cfg.Approvals = nil
					e.a = e.applier(e.cfg)
				}
				att := e.signRaw(t, func(st *bundle.Statement) { st.Predicate.Floor = floor })
				out, err := e.a.Apply(t.Context(), "op1", tTarget, att)
				if err != nil {
					t.Fatal(err)
				}
				wantOutcome(t, out, op.OutcomeRefused, op.ReasonPayloadInvalid, approve.DetailFloor)
				if fa.floorGet != 0 || fa.heldReads != 0 {
					t.Fatal("the store was read for a statement that does not parse")
				}
			})
		}
	}
}

func TestFloorRaisedOnHealthyOnly(t *testing.T) {
	t.Run("healthy raises", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(2, std("a"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
		wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
		if fmt.Sprint(fa.raised) != fmt.Sprint([]bundle.Version{{Epoch: 1, Counter: 2}}) {
			t.Fatalf("raised = %v", fa.raised)
		}
	})
	t.Run("admit raises nothing", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(2, std("a"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
		e.hook = func(int) {
			if len(fa.raised) != 0 {
				t.Errorf("floor raised before the set was healthy: %v", fa.raised)
			}
		}
		wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
	})
	t.Run("rolled back raises nothing", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
		b := e.setSigned(2, std("b"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
		e.health = func(root, app string) (string, string) {
			if root == b.root.Digest && app == "apps-sample" {
				return "Synced", "Degraded"
			}
			return "Synced", "Healthy"
		}
		wantOutcome(t, e.apply("opB", b), op.OutcomeRolledBack, op.ReasonUnhealthy, "apps-sample:Synced/Degraded")
		if len(fa.raised) != 0 || fa.floor != (bundle.Version{}) {
			t.Fatalf("a rolled back set raised the floor: %v", fa.raised)
		}
	})
	t.Run("no floor in the statement", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(2, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
		if len(fa.raised) != 0 {
			t.Fatalf("raised = %v", fa.raised)
		}
	})
	t.Run("raise failure retries", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		fa.raiseErr = errors.New("write failed")
		b := e.setSigned(2, std("a"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
		if _, err := e.a.Apply(t.Context(), "op1", tTarget, b.att); err == nil {
			t.Fatal("a failed raise gave no error")
		}
		if st := e.state(); st.State == stateHealthy && st.Version == b.set.Version {
			t.Fatalf("the set is healthy while the floor did not rise: %+v", st)
		}
		fa.raiseErr = nil
		wantOutcome(t, e.apply("op2", b), op.OutcomeApplied, "", "")
		if len(fa.raised) != 1 {
			t.Fatalf("raised = %v", fa.raised)
		}
	})
}

func TestApplyReadErrorRetries(t *testing.T) {
	for _, name := range []string{"held", "floor"} {
		t.Run(name, func(t *testing.T) {
			e, fa, keys := approvalEnv(t)
			b := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
			before := e.state()
			if name == "held" {
				fa.heldErr = errors.New("read failed")
			} else {
				fa.floorErr = errors.New("read failed")
			}
			if _, err := e.a.Apply(t.Context(), "op1", tTarget, b.att); err == nil {
				t.Fatal("a failed read gave no error")
			}
			if st := e.state(); st.Result != before.Result || st.Holder != "" {
				t.Fatalf("a failed read changed the state: %+v", st)
			}
			fa.heldErr, fa.floorErr = nil, nil
			wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
		})
	}
}

func TestApprovalsNilKeepsM8(t *testing.T) {
	e := newEnv(t)
	b := e.build(tTarget, bundle.Version{Epoch: 1, Counter: 3}, std("a"))
	b.att = e.signApproved(b, "alice", bundle.Version{Epoch: 1, Counter: 3}, nil)
	wantOutcome(t, e.apply("op1", b), op.OutcomeApplied, "", "")
}

func TestApprovalChecksMetric(t *testing.T) {
	te := newTelemetryEnv(t)
	keys, held := newApprovers(t)
	fa := &fakeApprovals{held: held}
	te.cfg.Approvals = fa
	cfg := te.cfg
	cfg.Tracer, cfg.Meter = nil, te.meter
	te.a = te.applier(cfg)
	check := func(outcome, detail string) int64 {
		return te.sum(t, "bundle.approval.checks", attribute.NewSet(attribute.String("outcome", outcome), attribute.String("detail", detail)))
	}
	wantOutcome(t, te.apply("op1", te.setSigned(1, std("a"), "alice", bundle.Version{}, keys)), op.OutcomeRefused, op.ReasonApprovalMissing, "none")
	wantOutcome(t, te.apply("op2", te.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-c")), op.OutcomeRefused, op.ReasonApprovalMissing, "role")
	wantOutcome(t, te.apply("op3", te.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")), op.OutcomeApplied, "", "")
	// A repeated operation ID answers from the stored result and counts nothing.
	wantOutcome(t, te.apply("op3", te.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")), op.OutcomeApplied, "", "")
	if n := check("refused", "none"); n != 1 {
		t.Errorf("refused/none = %d", n)
	}
	if n := check("refused", "role"); n != 1 {
		t.Errorf("refused/role = %d", n)
	}
	if n := check("approved", ""); n != 1 {
		t.Errorf("approved = %d", n)
	}
	fa.floor = bundle.Version{Epoch: 1, Counter: 5}
	wantOutcome(t, te.apply("op4", te.setSigned(3, std("a"), "alice", bundle.Version{}, keys, "approver-a")), op.OutcomeRefused, op.ReasonVersionOld, approve.DetailFloor)
	if n := check("refused", approve.DetailFloor); n != 1 {
		t.Errorf("refused/floor = %d", n)
	}
}

// crashed leaves a set in applying, as a pod that died after the tag move would, then returns a
// second applier whose directory no longer holds the approver of the set.
func (e *env) crashedAfterTag(t *testing.T, fa *fakeApprovals, b built, health func(root, app string) (string, string)) *Applier {
	t.Helper()
	e.health = func(string, string) (string, string) { return "Synced", "Progressing" }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.hook = func(n int) {
		if n == 2 {
			e.gate.fail.Store(true)
			cancel()
		}
	}
	if _, err := e.a.Apply(ctx, "op1", tTarget, b.att); err == nil {
		t.Fatal("canceled apply succeeded")
	}
	e.gate.fail.Store(false)
	e.hook, e.health = nil, health
	_, other := newApprovers(t)
	fa.held = other
	cfg := e.cfg
	cfg.Holder = "pod-b"
	e.clk.Advance(time.Hour)
	return e.applier(cfg)
}

func TestApplyResumeIsNotGated(t *testing.T) {
	t.Run("applying", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(1, std("v1"), "alice", bundle.Version{}, keys, "approver-a")
		second := e.crashedAfterTag(t, fa, b, nil)
		if st := e.state(); st.State != stateApplying {
			t.Fatalf("setup: state %s", st.State)
		}
		out, err := second.Apply(t.Context(), "op1", tTarget, b.att)
		if err != nil {
			t.Fatal(err)
		}
		wantOutcome(t, out, op.OutcomeApplied, "", "")
		if st := e.state(); st.State != stateHealthy {
			t.Fatalf("state = %s", st.State)
		}
	})
	t.Run("applying with a statement that raises the floor", func(t *testing.T) {
		// The statement of the resume has the same content, a floor and no approval. The floor that
		// nobody approved must not rise.
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(1, std("v1"), "alice", bundle.Version{}, keys, "approver-a")
		second := e.crashedAfterTag(t, fa, b, nil)
		again := b
		again.att = e.signApproved(b, "alice", bundle.Version{Epoch: 1, Counter: 1}, keys)
		out, err := second.Apply(t.Context(), "op1", tTarget, again.att)
		if err != nil {
			t.Fatal(err)
		}
		wantOutcome(t, out, op.OutcomeApplied, "", "")
		if len(fa.raised) != 0 || fa.floor != (bundle.Version{}) {
			t.Fatalf("raised %v, floor %v", fa.raised, fa.floor)
		}
	})
	t.Run("applying with the floor of the admitted statement", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		floor := bundle.Version{Epoch: 1, Counter: 1}
		b := e.setSigned(1, std("v1"), "alice", floor, keys, "approver-a")
		second := e.crashedAfterTag(t, fa, b, nil)
		wantOutcome(t, mustApply(t, second, "op1", b.att), op.OutcomeApplied, "", "")
		if fa.floor != floor {
			t.Fatalf("floor %v, want %v", fa.floor, floor)
		}
	})
	t.Run("applying then unhealthy", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		b := e.setSigned(1, std("v1"), "alice", bundle.Version{}, keys, "approver-a")
		second := e.crashedAfterTag(t, fa, b, func(root, app string) (string, string) {
			if root == b.root.Digest && app == "apps-sample" {
				return "Synced", "Degraded"
			}
			return "Synced", "Healthy"
		})
		out, err := second.Apply(t.Context(), "op1", tTarget, b.att)
		if err != nil {
			t.Fatal(err)
		}
		wantOutcome(t, out, op.OutcomeRolledBack, op.ReasonUnhealthy, "apps-sample:Synced/Degraded")
	})
	t.Run("rolling_back", func(t *testing.T) {
		e, fa, keys := approvalEnv(t)
		a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
		wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
		b := e.setSigned(2, std("b"), "alice", bundle.Version{}, keys, "approver-a")
		e.health = func(root, app string) (string, string) {
			if root == b.root.Digest && app == "apps-sample" {
				return "Synced", "Degraded"
			}
			return "Synced", "Healthy"
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.hook = func(int) {
			if e.currentRoot() == a.root.Digest {
				e.gate.fail.Store(true)
				cancel()
			}
		}
		if _, err := e.a.Apply(ctx, "opB", tTarget, b.att); err == nil {
			t.Fatal("canceled apply succeeded")
		}
		e.gate.fail.Store(false)
		e.hook = nil
		if st := e.state(); st.State != stateRollingBack {
			t.Fatalf("setup: state %s", st.State)
		}
		e.storeReg.SeedManifest("bundles/root", "current", bundle.MediaTypeManifest, b.root.Manifest)
		_, other := newApprovers(t)
		fa.held = other
		cfg := e.cfg
		cfg.Holder = "pod-b"
		second := e.applier(cfg)
		e.clk.Advance(time.Hour)
		out, err := second.Apply(t.Context(), "opB", tTarget, b.att)
		if err != nil {
			t.Fatal(err)
		}
		wantOutcome(t, out, op.OutcomeRolledBack, op.ReasonUnhealthy, "apps-sample:Synced/Degraded")
		if st := e.state(); st.State != stateRolledBack || e.currentRoot() != a.root.Digest {
			t.Fatalf("state = %s, tag shows a: %v", st.State, e.currentRoot() == a.root.Digest)
		}
	})
}

func mustApply(t *testing.T, a *Applier, id string, att []byte) Outcome {
	t.Helper()
	out, err := a.Apply(t.Context(), id, tTarget, att)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// raiseThenFail raises the floor, then makes the state store refuse writes, as a pod that dies
// between the floor write and the healthy write would.
type raiseThenFail struct {
	*fakeApprovals
	e *env
}

func (r raiseThenFail) RaiseFloor(ctx context.Context, v bundle.Version) error {
	err := r.fakeApprovals.RaiseFloor(ctx, v)
	r.e.gate.fail.Store(true)
	return err
}

func TestRollbackNeverCrossesTheFloor(t *testing.T) {
	e, fa, keys := approvalEnv(t)
	a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
	wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
	e.cfg.Approvals = raiseThenFail{fa, e}
	e.a = e.applier(e.cfg)
	b := e.setSigned(2, std("b"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
	if _, err := e.a.Apply(t.Context(), "opB", tTarget, b.att); err == nil {
		t.Fatal("want an error from the failed healthy write")
	}
	e.gate.fail.Store(false)
	e.cfg.Approvals = fa
	e.a = e.applier(e.cfg)
	e.clk.Advance(time.Hour)
	e.health = func(root, app string) (string, string) {
		if app == "apps-sample" {
			return "Synced", "Degraded"
		}
		return "Synced", "Healthy"
	}
	e.step()
	out := e.apply("opB", b)
	wantOutcome(t, out, op.OutcomeRolledBack, op.ReasonUnhealthy, approve.DetailFloor)
	if st := e.state(); st.Root.Digest == a.root.Digest || e.currentRoot() == a.root.Digest {
		t.Fatalf("the rollback ran a set below the floor %v", fa.floor)
	}
	if st := e.state(); len(st.Good) != 0 && st.Good[0].Version.Compare(fa.floor) < 0 {
		t.Fatalf("good still holds a set below the floor: %+v", st.Good)
	}
	g, err := e.a.GuardRoot(t.Context())
	if err != nil || g.Outcome == "restored" || e.currentRoot() == a.root.Digest {
		t.Fatalf("guard = %+v, %v; the tag shows a set below the floor", g, err)
	}
	if r, err := e.a.Refill(t.Context()); err != nil || e.currentRoot() == a.root.Digest {
		t.Fatalf("refill = %+v, %v; the tag shows a set below the floor", r, err)
	}
}

type floorReadFails struct {
	*fakeApprovals
	fail *bool
}

func (f floorReadFails) Floor(ctx context.Context) (bundle.Version, error) {
	if *f.fail {
		return bundle.Version{}, errors.New("floor read failed")
	}
	return f.fakeApprovals.Floor(ctx)
}

func TestRollbackFloorReadFails(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	keys, held := newApprovers(t)
	fa := &fakeApprovals{held: held}
	e.cfg.Approvals, e.cfg.Meter = fa, te.meter
	e.a = e.applier(e.cfg)
	a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
	wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
	fail := false
	e.cfg.Approvals = floorReadFails{fa, &fail}
	e.a = e.applier(e.cfg)
	b := e.setSigned(2, std("b"), "alice", bundle.Version{}, keys, "approver-a")
	e.health = func(root, app string) (string, string) {
		if root == b.root.Digest && app == "apps-sample" {
			return "Synced", "Degraded"
		}
		return "Synced", "Healthy"
	}
	// The gate reads the floor once; the rollback reads it again and fails.
	reads := 0
	e.hook = func(int) {
		if reads++; e.currentRoot() == b.root.Digest && reads > 1 {
			fail = true
		}
	}
	if _, err := e.a.Apply(t.Context(), "opB", tTarget, b.att); err == nil {
		t.Fatal("a failed floor read gave no error")
	}
	if st := e.state(); st.State != stateRollingBack || e.currentRoot() == a.root.Digest {
		t.Fatalf("state = %s, tag shows a: %v", st.State, e.currentRoot() == a.root.Digest)
	}
	floorRefusals := attribute.NewSet(attribute.String("outcome", "refused"), attribute.String("detail", approve.DetailFloor))
	if n := te.sum(t, "bundle.approval.checks", floorRefusals); n != 0 {
		t.Errorf("refused/floor after a failed floor read = %d, want 0", n)
	}
}

func TestRollbackRefusedByFloorLeavesNoGoodRoot(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	keys, held := newApprovers(t)
	fa := &fakeApprovals{held: held}
	e.cfg.Approvals, e.cfg.Meter = fa, te.meter
	e.a = e.applier(e.cfg)
	a := e.setSigned(1, std("a"), "alice", bundle.Version{}, keys, "approver-a")
	wantOutcome(t, e.apply("opA", a), op.OutcomeApplied, "", "")
	e.cfg.Approvals = raiseThenFail{fa, e}
	e.a = e.applier(e.cfg)
	b := e.setSigned(2, std("b"), "alice", bundle.Version{Epoch: 1, Counter: 2}, keys, "approver-a")
	if _, err := e.a.Apply(t.Context(), "opB", tTarget, b.att); err == nil {
		t.Fatal("want an error from the failed healthy write")
	}
	e.gate.fail.Store(false)
	// An older healthy set with a higher version, as after a key reset, sits behind good[0].
	st := e.state()
	st.Good = append(st.Good, Good{Version: bundle.Version{Epoch: 1, Counter: 10}, ContentSHA256: "old",
		Root: Root{Digest: e.boot.root.Digest, Manifest: e.boot.root.Manifest}, Components: e.boot.digests()})
	e.mustWriteState(st)
	e.cfg.Approvals = fa
	e.a = e.applier(e.cfg)
	e.clk.Advance(time.Hour)
	e.health = func(root, app string) (string, string) {
		if app == "apps-sample" {
			return "Synced", "Degraded"
		}
		return "Synced", "Healthy"
	}
	e.step()
	wantOutcome(t, e.apply("opB", b), op.OutcomeRolledBack, op.ReasonUnhealthy, approve.DetailFloor)
	if n := te.sum(t, "bundle.approval.checks", attribute.NewSet(attribute.String("outcome", "refused"), attribute.String("detail", approve.DetailFloor))); n != 1 {
		t.Errorf("refused/floor after the rollback = %d, want 1", n)
	}
	if st := e.state(); len(st.Good) != 0 {
		t.Fatalf("good = %+v, want none", st.Good)
	}
	e.seed(e.mirrorReg, "bundles/"+tTarget+"/root", e.boot.root)
	e.seen(b.root.Digest)
	if _, err := e.a.GuardRoot(t.Context()); err != nil || e.currentRoot() == e.boot.root.Digest {
		t.Fatalf("the guard put back good[1]: %v", err)
	}
}

func TestStatusReportsTheFloor(t *testing.T) {
	e, fa, _ := approvalEnv(t)
	want := bundle.Version{Epoch: 1, Counter: 5}
	fa.floor = want
	s, err := e.a.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s.Floor != want {
		t.Fatalf("status floor = %v, want %v", s.Floor, want)
	}
	fa.floorErr = errors.New("read failed")
	if _, err := e.a.Status(t.Context()); err == nil {
		t.Fatal("status hid a floor read error")
	}
}
