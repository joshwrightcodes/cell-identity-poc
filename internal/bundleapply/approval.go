package bundleapply

import (
	"context"
	"fmt"
	"maps"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// Approvals gives the applier the approver directory and the floor that its cell holds. A failed
// read is an error, so the caller tries the operation again and no refusal is recorded.
type Approvals interface {
	// Held returns the held directory, or nil while the cell holds none.
	Held(ctx context.Context) (*approve.Held, error)
	// Floor returns the lowest set version that the cell takes.
	Floor(ctx context.Context) (bundle.Version, error)
	// RaiseFloor raises the floor to v. It never lowers it.
	RaiseFloor(ctx context.Context, v bundle.Version) error
}

// The values of the outcome attribute of bundle.approval.checks.
const (
	checkApproved = "approved"
	checkRefused  = "refused"
)

// approvalCheck is the result of one approval check, for bundle.approval.checks.
type approvalCheck struct{ outcome, detail string }

// classBase returns the spec digests of the components that the class rule compares a set with: those
// of a healthy state, else those of good[0], else none. A state that no signed set made has no base,
// and neither has a good[0] entry that records the bootstrap root (it has no content digest). A state
// written before spec digests has none either, so every component of the next set counts as changed.
func classBase(s *State) map[string]string {
	if s.Source != sourceSigned {
		return nil
	}
	switch {
	case s.State == stateHealthy:
		return maps.Clone(s.Specs)
	case len(s.Good) > 0 && s.Good[0].ContentSHA256 != "":
		return maps.Clone(s.Good[0].Specs)
	}
	return nil
}

// belowFloor reports whether good is a set below the held floor, which a rollback must not run, and
// stores the floor in *held. A failed read of the floor goes to *readErr and counts as below, so
// that the caller returns it.
func (a *Applier) belowFloor(ctx context.Context, good *Good, held *bundle.Version, readErr *error) bool {
	if a.cfg.Approvals == nil || good == nil {
		return false
	}
	floor, err := a.cfg.Approvals.Floor(ctx)
	if err != nil {
		*readErr = fmt.Errorf("read the floor: %w", err)
		return true
	}
	*held = floor
	return good.Version.Compare(floor) < 0
}

// classOf returns the class name of a component in the role of the applier. A component that the
// policy does not know has the empty name, which the class rule treats as platform.
func (a *Applier) classOf(component string) string {
	return a.cfg.Policy.Roles[a.cfg.Role].Components[component]
}

// gate applies the floor and the approval policy to the set of r against the state s. It returns
// the refusal, or the zero Outcome when the set may go on. A failed read of the directory or the
// floor is an error.
func (a *Applier) gate(ctx context.Context, r *run, s *State) (Outcome, *approvalCheck, error) {
	ap := a.cfg.Approvals
	if ap == nil {
		return Outcome{}, nil, nil
	}
	floor, err := ap.Floor(ctx)
	if err != nil {
		return Outcome{}, nil, fmt.Errorf("read the floor: %w", err)
	}
	if reason, detail := approve.FloorCheck(r.set.Version, floor, r.st.Predicate.Floor); reason != "" {
		return refused(reason, detail), &approvalCheck{checkRefused, detail}, nil
	}
	held, err := ap.Held(ctx)
	if err != nil {
		return Outcome{}, nil, fmt.Errorf("read the approver directory: %w", err)
	}
	need := approve.ClassNeed(r.set, classBase(s), a.classOf)
	if _, detail := approve.Check(r.att, r.st.Predicate.Author, held, need); detail != "" {
		return refused(op.ReasonApprovalMissing, detail), &approvalCheck{checkRefused, detail}, nil
	}
	return Outcome{}, &approvalCheck{checkApproved, ""}, nil
}

// raiseFloor raises the held floor to the floor of the set of r, once the set is healthy.
func (a *Applier) raiseFloor(ctx context.Context, r *run) error {
	f := r.st.Predicate.Floor
	if a.cfg.Approvals == nil || f == (bundle.Version{}) {
		return nil
	}
	if err := a.cfg.Approvals.RaiseFloor(ctx, f); err != nil {
		return fmt.Errorf("raise the floor: %w", err)
	}
	return nil
}
