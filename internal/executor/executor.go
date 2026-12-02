// Package executor is the part of celld that verifies a signed operation, records it with a lease
// and applies it at most once for each operation ID.
package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"k8s.io/client-go/kubernetes"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approvestore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const (
	// DefaultNamespace holds the operation records and the demo log.
	DefaultNamespace = "cell-ops-system"

	leaseTerm  = 60 * time.Second
	renewEvery = 20 * time.Second
	// effectMargin is how long before the lease end the context of an effect ends.
	effectMargin = 5 * time.Second
	maxRecords   = 1000

	// ReasonStoreError is the reason of a local lease_lost that follows a failed API call. A cell
	// never sends it up.
	ReasonStoreError = "store_error"
	// ReasonFenceRange is the reason of a local lease_lost for a lease whose fence epoch is too far
	// above the clock of the cell. A cell never sends it up.
	ReasonFenceRange = "fence_range"
	// ReasonEffectFailed is the reason of a local lease_lost that follows a failed effect. A cell
	// never sends it up.
	ReasonEffectFailed = "effect_failed"
)

// Config holds what an Executor needs.
type Config struct {
	Cell, Env, Pod, PodUID, Namespace string
	Keys                              []ed25519.PublicKey
	Kinds                             map[string]Effect
	Client                            kubernetes.Interface
	Now                               func() time.Time
	Log                               *slog.Logger
	Meter                             metric.Meter
	// Bundle, when set, adds the kind bundle.apply to Kinds.
	Bundle *bundleapply.Applier
	// Approvals, when set, keeps the approver directory and the floor. A nil value turns the
	// intake of record frames off.
	Approvals *approvestore.Store
	// Keysets, when set, keeps the held key sets and the epoch. The record frame then adopts them
	// before it verifies the record, and the record verifies under the held mgmt-keys keys.
	Keysets *keyset.Store
	// KeySource gives the keys that verify operations, read for each operation. Nil takes the held
	// mgmt-keys keys of Keysets with Keys as the pin, or Keys alone while Keysets is nil.
	KeySource bundleapply.KeySource
	// Bundles, when set, writes the trust bundles of the cell after a record verifies.
	Bundles *keyset.BundleWriter
	// PinRoots are the roots of the trust bundle file, which the env-roots pin must equal.
	PinRoots []*x509.Certificate
}

// Executor applies signed operations to one cell.
type Executor struct {
	cfg    Config
	bundle bundleApplier
	// statusTimeout is the one deadline for the reads of a status.
	statusTimeout time.Duration
	results       metric.Int64Counter
	refusedDirs   metric.Int64Counter
	refusedLog    refusedLog
	refusedKeys   metric.Int64Counter
	// bundleMu guards writtenRoots, the digest of the env-roots set that the trust bundles hold.
	bundleMu     sync.Mutex
	writtenRoots string
	// verifiedRoots is the digest of the env-roots set that a verified record vouched for.
	verifiedRoots string

	applied, refused, forged, rolledBack, alreadyApplied atomic.Uint64

	renewEvery time.Duration
	// margin is how long before the lease end the context of an effect ends.
	margin     time.Duration
	afterClaim func()
	// beforeTakeover runs between the read and the update of a takeover.
	beforeTakeover func()
}

// New returns an Executor. A zero Namespace, Kinds, Now, Log or Meter takes its default.
func New(cfg Config) *Executor {
	if cfg.Namespace == "" {
		cfg.Namespace = DefaultNamespace
	}
	if cfg.Kinds == nil {
		cfg.Kinds = DefaultKinds()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if cfg.Meter == nil {
		cfg.Meter = metricnoop.NewMeterProvider().Meter("celld")
	}
	if cfg.KeySource == nil && cfg.Keysets != nil {
		cfg.KeySource = &HeldKeys{Store: cfg.Keysets, Pin: cfg.Keys}
	}
	e := &Executor{cfg: cfg, renewEvery: renewEvery, margin: effectMargin, statusTimeout: statusReadTimeout}
	if cfg.Bundle != nil {
		e.bundle = cfg.Bundle
		e.cfg.Kinds = withBundle(cfg.Kinds, cfg.Bundle)
	}
	e.results, _ = cfg.Meter.Int64Counter("celld.ops.results")
	if cfg.Approvals != nil {
		e.registerApprovals()
	}
	if cfg.Keysets != nil {
		e.registerKeysets()
	}
	return e
}

func (e *Executor) result(opID, outcome, reason string, f op.Fence, sha string) op.Result {
	return op.Result{
		OpID: opID, Cell: e.cfg.Cell, Pod: e.cfg.Pod, Outcome: outcome, Reason: reason,
		Fence: f, At: e.cfg.Now(), EnvelopeSHA256: sha,
	}
}

// finishFinal records the final outcome of an effect, and returns it as the result.
func (e *Executor) finishFinal(ctx context.Context, id string, f op.Fence, sha string, fin *Final) op.Result {
	if !op.IsFinal(fin.Outcome) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "effect gave a final result with a local outcome",
			slog.String("op_id", id), slog.String("outcome", fin.Outcome))
		return e.result(id, op.OutcomeLeaseLost, ReasonEffectFailed, f, sha)
	}
	res := e.result(id, fin.Outcome, fin.Reason, f, sha)
	if fin.Detail == "" || op.ValidDetail(fin.Detail) {
		res.Detail = fin.Detail
	}
	if !e.finish(ctx, id, f, res) {
		return e.result(id, op.OutcomeLeaseLost, op.ReasonLeaseLost, f, sha)
	}
	return res
}

// Execute verifies the envelope, claims its operation, runs the effect and records the result. It
// never returns an error: every failure is a result.
func (e *Executor) Execute(ctx context.Context, envelope []byte, f op.Fence) op.Result {
	res := e.execute(ctx, envelope, f)
	e.count(res)
	e.results.Add(ctx, 1, metric.WithAttributes(
		attribute.String("outcome", res.Outcome), attribute.String("reason", res.Reason)))
	e.cfg.Log.LogAttrs(ctx, slog.LevelInfo, "operation result",
		slog.String("op_id", res.OpID), slog.String("peeked_id", res.PeekedID),
		slog.String("outcome", res.Outcome), slog.String("reason", res.Reason))
	return res
}

func (e *Executor) execute(ctx context.Context, envelope []byte, f op.Fence) op.Result {
	sha := op.EnvelopeSHA256(envelope)
	if f.Epoch > uint64(e.cfg.Now().Unix())+op.MaxFenceAhead {
		// The gateway refuses a hello with an epoch above this bound, so a record with such a fence
		// would lock the cell out of the stream.
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "lease refused: fence epoch is too high",
			slog.Uint64("epoch", f.Epoch), slog.Uint64("counter", f.Counter))
		return e.result("", op.OutcomeLeaseLost, ReasonFenceRange, f, sha)
	}
	o, refusal := e.check(ctx, envelope, f, sha)
	if refusal != nil {
		return *refusal
	}
	if res := e.claim(ctx, o, f, sha); res != nil {
		return *res
	}
	if e.afterClaim != nil {
		e.afterClaim()
	}
	until, err := e.renew(ctx, o.ID, f)
	if err != nil {
		reason := ReasonStoreError
		if errors.Is(err, errNotHeld) {
			reason = op.ReasonLeaseLost
		}
		return e.result(o.ID, op.OutcomeLeaseLost, reason, f, sha)
	}
	effectCtx, stop := e.renewLease(ctx, o.ID, f, until)
	err = e.cfg.Kinds[o.Kind](effectCtx, e, o)
	stop()
	var final *Final
	if errors.As(err, &final) {
		return e.finishFinal(ctx, o.ID, f, sha, final)
	}
	if err != nil {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "effect failed",
			slog.String("op_id", o.ID), slog.String("error", err.Error()))
		return e.result(o.ID, op.OutcomeLeaseLost, ReasonEffectFailed, f, sha)
	}
	res := e.result(o.ID, op.OutcomeApplied, "", f, sha)
	if !e.finish(ctx, o.ID, f, res) {
		return e.result(o.ID, op.OutcomeLeaseLost, op.ReasonLeaseLost, f, sha)
	}
	return res
}

// Counts holds how many results of each kind the executor has returned. ForgedSeen counts the
// refusals for a bad signature or a wrong target (environment or cell). RolledBack and AlreadyApplied
// count the results of those outcomes.
type Counts struct {
	Applied, Refused, ForgedSeen, RolledBack, AlreadyApplied uint64
}

// Counts returns the running totals.
func (e *Executor) Counts() Counts {
	return Counts{Applied: e.applied.Load(), Refused: e.refused.Load(), ForgedSeen: e.forged.Load(),
		RolledBack: e.rolledBack.Load(), AlreadyApplied: e.alreadyApplied.Load()}
}

func (e *Executor) count(res op.Result) {
	switch res.Outcome {
	case op.OutcomeApplied:
		e.applied.Add(1)
	case op.OutcomeRefused:
		e.refused.Add(1)
		// A result of an effect carries a detail, and its set is signed, so it is not a forgery.
		switch res.Reason {
		case op.ReasonSignatureInvalid, op.ReasonWrongTarget, op.ReasonEnvMismatch:
			if res.Detail == "" {
				e.forged.Add(1)
			}
		}
	case op.OutcomeRolledBack:
		e.rolledBack.Add(1)
	case op.OutcomeAlreadyApplied:
		e.alreadyApplied.Add(1)
	}
}
