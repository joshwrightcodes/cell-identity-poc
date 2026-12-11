package mgmt

import (
	"context"
	"fmt"
	"strconv"

	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// The names of the marks of the behind rule. A mark of one subject, such as a cell or a class,
// has the subject after a slash.
const (
	markFirstReport = "no_report_since_start"
	markApplied     = "envd_applied"
	markEnvdKeysets = "envd_keyset_version"
	markEnvdEpoch   = "envd_epoch"
	markPlaneBundle = "envd_bundle_version"
	markGateway     = "gateway_record"
	markBundle      = "bundle_version"
	markKeyset      = "keyset_version"
	markDirectory   = "directory_version"
	markCellEpoch   = "epoch"
)

// mark is one pair that the behind rule compares. A mark is behind when the reported version is
// above the held one, unless the mark is stale: the marks of the bundle versions ignore a report
// from an epoch below the epoch of the plane.
type mark struct {
	name           string
	held, reported bundle.Version
	// lone marks a value that is one epoch with no counter.
	lone bool
	// floor marks the report mark: held is the count of reports that the plane needs, and the plane
	// is behind while fewer arrived.
	floor bool
	// stale marks a report from an epoch below the epoch of the plane. The next set of the plane is
	// signed above it, so the report holds nothing back. The view still lists the held and the
	// reported value.
	stale bool
}

func (m mark) behind() bool {
	if m.stale {
		return false
	}
	if m.floor {
		return m.reported.Compare(m.held) < 0
	}
	return m.reported.Compare(m.held) > 0
}

// format writes a mark value one way: "epoch.counter" for a version, a decimal for a lone epoch,
// and for the report mark the count of reports since the start, capped at one.
func (m mark) format(v bundle.Version) string {
	if m.lone {
		return strconv.FormatUint(v.Epoch, 10)
	}
	return fmt.Sprintf("%d.%d", v.Epoch, v.Counter)
}

func (m mark) view() mgmtapi.Mark {
	return mgmtapi.Mark{Name: m.name, Held: m.format(m.held), Reported: m.format(m.reported)}
}

// rv returns a revision as a version, so that one comparison covers both.
func rv(r spec.Revision) bundle.Version { return bundle.Version{Epoch: r.Epoch, Counter: r.Counter} }

// heldBundle returns the highest version that the plane signed for a target, whether the set is
// served, unserved or pending. The counter of the target never falls, so a replay of an older set
// does not lower it. After an epoch bump with no new set, the value is {new epoch, Counter}, which
// no set has.
func heldBundle(st *State, target string) bundle.Version {
	bs := st.Bundles[target]
	if bs == nil {
		return bundle.Version{}
	}
	out := bundle.Version{Epoch: st.Last.Epoch, Counter: bs.Counter}
	for _, v := range []bundle.Version{bs.Last.Version, versionOf(bs.Unserved), pendingVersion(bs.Pending)} {
		if v.Compare(out) > 0 {
			out = v
		}
	}
	return out
}

func versionOf(b *mgmtapi.TargetBundle) bundle.Version {
	if b == nil {
		return bundle.Version{}
	}
	return b.Version
}

func pendingVersion(ps *PendingSet) bundle.Version {
	if ps == nil {
		return bundle.Version{}
	}
	return ps.Version
}

// cellCutOff reports whether the state holds the cell as revoked or envd reports a local revocation
// of it. The reports of such a cell hold nothing back. The caller holds p.rmu.
func (p *Plane) cellCutOff(st *State, name string) bool {
	cs := st.Cells[name]
	return (cs != nil && cs.Revoked) || p.rep.overlay[name]
}

// marks lists what the behind rule compares for the state st: each version that envd, the gateway
// and the cells reported, against what the plane holds. It lists the report mark first, and then
// only the values of a component that sent a report. The held epoch is the epoch of the held statement.
func (p *Plane) marks(st *State) []mark {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	reported := !p.rep.lastReportAt.IsZero() || p.cfg.AssumeReport
	first := mark{name: markFirstReport, held: bundle.Version{Epoch: 1}, lone: true, floor: true}
	if reported {
		first.reported = bundle.Version{Epoch: 1}
	}
	out := []mark{first}
	if !reported {
		return out
	}
	tr := st.trust()
	heldEpoch := bundle.Version{Epoch: tr.Epoch}
	out = append(out,
		mark{name: markApplied, held: rv(st.Last), reported: rv(p.rep.applied)},
		mark{name: markEnvdEpoch, held: heldEpoch, reported: bundle.Version{Epoch: p.rep.epoch}, lone: true},
	)
	if h, ok := st.heldKeyset(keyset.ClassRecovery); ok {
		out = append(out, mark{name: markEnvdKeysets, held: h.Set.Version, reported: p.rep.keySets})
	} else {
		out = append(out, mark{name: markEnvdKeysets, reported: p.rep.keySets})
	}
	if b := p.rep.planeBundle; b != nil {
		out = append(out, mark{name: markPlaneBundle, held: heldBundle(st, p.cfg.Intent.ControlPlaneName()), reported: b.Version,
			stale: b.Version.Epoch < st.Last.Epoch})
	}
	if g := p.rep.gateway; g != nil {
		for _, cell := range sortedKeys(g.Records) {
			// A record of a cell that the state does not hold is held at the signed revision: the plane
			// cannot have signed a record above it.
			held := rv(st.Last)
			if cs := st.Cells[cell]; cs != nil {
				held = rv(cs.Record)
			}
			out = append(out, mark{name: markGateway + "/" + cell, held: held, reported: rv(g.Records[cell])})
		}
	}
	var dir bundle.Version
	if st.Approvers != nil {
		dir = st.Approvers.Version
	}
	for _, name := range sortedKeys(p.rt.cells) {
		c := p.rt.cells[name]
		if _, in := p.cellIn(st, name); !in || c.lastStatusAt.IsZero() || p.cellCutOff(st, name) {
			continue
		}
		if c.bundle != nil {
			out = append(out, mark{name: markBundle + "/" + name, held: heldBundle(st, name), reported: c.bundle.Version,
				stale: c.bundle.Version.Epoch < st.Last.Epoch})
		}
		out = append(out, mark{name: markDirectory + "/" + name, held: dir, reported: c.approvers})
		for _, class := range sortedKeys(c.keysets) {
			var held bundle.Version
			if h, ok := st.heldKeyset(class); ok {
				held = h.Set.Version
			}
			out = append(out, mark{name: markKeyset + "/" + class + "/" + name, held: held, reported: c.keysets[class]})
		}
		out = append(out, mark{name: markCellEpoch + "/" + name, held: heldEpoch, reported: bundle.Version{Epoch: c.epoch}, lone: true})
	}
	return out
}

// view turns marks into the answer of the behind check.
func viewOf(ms []mark) (mgmtapi.MarksView, string) {
	v := mgmtapi.MarksView{Marks: make([]mgmtapi.Mark, 0, len(ms))}
	first := ""
	for _, m := range ms {
		v.Marks = append(v.Marks, m.view())
		if m.behind() {
			v.Behind = true
			if first == "" {
				first = m.name
			}
		}
	}
	return v, first
}

// Behind reports each mark of the behind rule and whether the plane is behind. The plane is behind
// from its start until the first report of envd, and while any reported version is above what the
// plane holds. A bundle version from an epoch below the epoch of the plane does not count.
func (p *Plane) Behind() mgmtapi.MarksView {
	v, _ := viewOf(p.marks(p.snap.Load().st))
	return v
}

// guard refuses a signing step with state_behind while the plane is behind. It lets a change
// through during NewPlane and for a change that sets exempt: the epoch calls and the restores,
// which are the ways out of a state that is behind.
func (t *txn) guard() error {
	if t.p.blocked.Load() {
		return refuse(mgmtapi.ReasonSigningKeyNotInSet, "")
	}
	if t.exempt || !t.p.ready.Load() {
		return nil
	}
	if v, first := viewOf(t.p.marks(t.st)); v.Behind {
		return refuse(mgmtapi.ReasonStateBehind, first)
	}
	return nil
}

// observeBehind reports 1 while the plane is behind and 0 otherwise, and the epoch of the plane.
func (p *Plane) observeBehind(_ context.Context, o metric.Observer) error {
	st := p.snap.Load().st
	var behind int64
	if p.Behind().Behind {
		behind = 1
	}
	o.ObserveInt64(p.stateBehind, behind)
	o.ObserveInt64(p.epochGauge, int64(st.Last.Epoch))
	return nil
}

// reportsSeen refuses with state_behind and detail no_report_since_start until envd and each
// bound, unrevoked cell of the intent sent a report since the start. The epoch calls need it,
// although they skip the value marks: the revocations that envd holds and the epochs that the
// components hold reach the plane only through those reports.
func (p *Plane) reportsSeen(st *State) error {
	if p.cfg.AssumeReport {
		return nil
	}
	p.rmu.Lock()
	defer p.rmu.Unlock()
	missing := p.rep.lastReportAt.IsZero()
	for _, name := range sortedKeys(st.Cells) {
		if _, in := p.cellIn(st, name); !in || p.cellCutOff(st, name) {
			continue
		}
		if c := p.rt.cells[name]; c == nil || c.lastStatusAt.IsZero() {
			missing = true
		}
	}
	if missing {
		return refuse(mgmtapi.ReasonStateBehind, markFirstReport)
	}
	return nil
}

// guardNow is the guard for a path that must refuse before it changes anything.
func (p *Plane) guardNow() error {
	if p.blocked.Load() {
		return refuse(mgmtapi.ReasonSigningKeyNotInSet, "")
	}
	if !p.ready.Load() {
		return nil
	}
	if v, first := viewOf(p.marks(p.snap.Load().st)); v.Behind {
		return refuse(mgmtapi.ReasonStateBehind, first)
	}
	return nil
}
