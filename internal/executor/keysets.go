package executor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// classEpoch and classUnknown are the class labels of a refusal that names no key set class.
	classEpoch   = "epoch"
	classUnknown = "unknown"
	classRecord  = "record"

	// detailKeyState is the detail of a refusal while the stored key set state does not decode.
	detailKeyState = "state"
)

// classOrder is the order of one adoption pass. A pass that makes progress runs again, so a set that
// needs another class to move first applies in a later pass.
var classOrder = []string{keyset.ClassMgmtKeys, keyset.ClassEnvRoots, keyset.ClassRecovery}

// registerKeysets adds the metrics of the key sets. The gauges read memory, so a scrape makes no API
// call.
func (e *Executor) registerKeysets() {
	ks := e.cfg.Keysets
	e.refusedKeys, _ = e.cfg.Meter.Int64Counter("celld.keysets.refused",
		metric.WithDescription("Key sets and epoch statements that celld refused, by class and detail"))
	_, _ = e.cfg.Meter.Int64ObservableGauge("celld.keysets.version",
		metric.WithDescription("Counter of the key set of each class that celld holds"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			for class, v := range ks.Versions() {
				o.Observe(int64(v.Counter), metric.WithAttributes(attribute.String("class", class)))
			}
			return nil
		}))
	_, _ = e.cfg.Meter.Int64ObservableGauge("celld.epoch",
		metric.WithDescription("Epoch that celld holds, which only a statement of the recovery quorum raises"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(int64(ks.Epoch()))
			return nil
		}))
}

// refuseKeyset counts a refusal and logs it, at most once in refusedLogEvery for each class and
// detail. The log line holds no key material.
func (e *Executor) refuseKeyset(ctx context.Context, class, detail, source string, err error) {
	e.refusedKeys.Add(ctx, 1, metric.WithAttributes(attribute.String("class", class), attribute.String("detail", detail)))
	if e.refusedLog.due("keyset/"+class+"/"+detail, e.cfg.Now()) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "keyset_refused",
			slog.String("class", class), slog.String("detail", detail), slog.String("source", source), slog.String("error", err.Error()))
	}
}

// pending is one envelope of a record that has not applied yet.
type pending struct {
	envelope []byte
	held     keyset.Held
	err      error
}

// keysetPass is the key sets and the statement of one record, with what has not applied yet.
type keysetPass struct {
	chains    map[string][]*pending
	statement []byte
	stmtDone  bool
}

// takeKeysets adopts the epoch statement and the key sets of a decoded record. Each one verifies on
// its own signers under the held sets, so nothing here relies on the signature of the record. It
// returns nil when the record is refused as a whole. The caller ends the pass with finishKeysets.
func (e *Executor) takeKeysets(ctx context.Context, c record.Cell) *keysetPass {
	chains, ok := e.groupKeysets(ctx, c)
	if !ok {
		return nil
	}
	p := &keysetPass{chains: chains, statement: bytes.TrimSpace(c.EpochProof)}
	if bytes.Equal(p.statement, []byte("null")) {
		p.statement = nil
	}
	e.runKeysets(ctx, p)
	return p
}

// runKeysets applies what it can until a pass makes no progress. The statement is part of the loop,
// because its signers can be keys of a newer recovery set that the same record carries, and a set of
// a higher epoch needs the statement.
func (e *Executor) runKeysets(ctx context.Context, p *keysetPass) {
	for {
		progress := false
		if len(p.statement) > 0 && !p.stmtDone {
			done, changed := e.takeStatement(ctx, p.statement, false)
			p.stmtDone = done
			progress = changed
		}
		for _, class := range classOrder {
			progress = e.applyChain(ctx, class, p.chains) || progress
		}
		if !progress {
			return
		}
	}
}

// finishKeysets counts and logs what did not apply.
func (e *Executor) finishKeysets(ctx context.Context, p *keysetPass) {
	for _, class := range classOrder {
		if ch := p.chains[class]; len(ch) > 0 {
			e.keysetError(ctx, class, ch[0].err)
		}
	}
	if len(p.statement) > 0 && !p.stmtDone {
		e.takeStatement(ctx, p.statement, true)
	}
}

// groupKeysets parses the key set envelopes of a record and groups them by class, oldest first. A
// record with more than keyset.MaxChain envelopes of one class, or with an envelope that does not
// parse, applies no key set.
func (e *Executor) groupKeysets(ctx context.Context, c record.Cell) (map[string][]*pending, bool) {
	if len(c.KeySets) > len(classOrder)*keyset.MaxChain {
		e.refuseKeyset(ctx, classUnknown, keyset.DetailDecode, "record", errors.New("the record carries too many key set envelopes"))
		return nil, false
	}
	chains := map[string][]*pending{}
	for _, raw := range c.KeySets {
		env := bytes.TrimSpace(raw)
		h, _, err := keyset.Parse(env)
		if err != nil {
			e.refuseKeyset(ctx, classUnknown, keyset.Detail(err), "record", err)
			return nil, false
		}
		chains[h.Set.Class] = append(chains[h.Set.Class], &pending{envelope: env, held: h})
	}
	for class, ch := range chains {
		if len(ch) > keyset.MaxChain {
			e.refuseKeyset(ctx, class, keyset.DetailDecode, "record", errors.New("the record carries too many key set envelopes of one class"))
			return nil, false
		}
		slices.SortStableFunc(ch, func(a, b *pending) int { return a.held.Set.Version.Compare(b.held.Set.Version) })
	}
	return chains, true
}

// applyChain applies the envelopes of one class in version order. An envelope at or below the held
// version is stale, and one at the held version with another payload is a conflict. It stops at the
// first envelope that does not apply, and reports whether the class moved.
func (e *Executor) applyChain(ctx context.Context, class string, chains map[string][]*pending) (moved bool) {
	ks := e.cfg.Keysets
	for len(chains[class]) > 0 {
		p := chains[class][0]
		// An envelope below the held version is routine while it is not the newest of its chain: the
		// record carries what a lagging cell still needs. A newest envelope below the held version
		// goes to Adopt, which refuses it as version.
		if cur, held := ks.Current(class); held && len(chains[class]) > 1 && p.held.Set.Version.Compare(cur) < 0 {
			chains[class] = chains[class][1:]
			continue
		}
		kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
		changed, err := ks.Adopt(kctx, p.envelope, e.cfg.Env)
		cancel()
		switch {
		case errors.Is(err, keyset.ErrWrite):
			e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "key set state write failed; the set stays in memory",
				slog.String("class", class), slog.String("error", err.Error()))
		case err != nil:
			p.err = err
			return moved
		}
		chains[class] = chains[class][1:]
		if changed {
			moved = true
			v, _ := ks.Current(class)
			e.cfg.Log.LogAttrs(ctx, slog.LevelInfo, "keyset_adopted",
				slog.String("class", class), slog.Uint64("epoch", v.Epoch), slog.Uint64("counter", v.Counter))
		}
	}
	return moved
}

// keysetError counts and logs an error of the key set path.
func (e *Executor) keysetError(ctx context.Context, class string, err error) {
	switch {
	case err == nil:
	case errors.Is(err, keyset.ErrRead):
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "key set state read failed", slog.String("error", err.Error()))
	case errors.Is(err, keyset.ErrState):
		e.refuseKeyset(ctx, class, detailKeyState, "record", err)
	default:
		e.refuseKeyset(ctx, class, keyset.Detail(err), "record", err)
	}
}

// takeStatement adopts an epoch statement. It reports whether the statement is held now and whether it
// changed what the cell holds. A refusal counts only when final is true. A statement that the held
// recovery set no longer verifies, at or below the epoch floor, is a state and not a refusal: the cell
// logs it once in a while and the status carries statementMissing.
func (e *Executor) takeStatement(ctx context.Context, statement []byte, final bool) (done, changed bool) {
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	changed, err := e.cfg.Keysets.AdoptStatement(kctx, statement, e.cfg.Env)
	switch {
	case errors.Is(err, keyset.ErrWrite):
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "key set state write failed; the epoch stays in memory", slog.String("error", err.Error()))
	case err != nil:
		if !final {
			return false, false
		}
		if keyset.Detail(err) == keyset.DetailQuorum && e.cfg.Keysets.StatementMissing() && statementEpoch(statement) <= e.cfg.Keysets.Epoch() {
			if e.refusedLog.due("keyset/statement_missing", e.cfg.Now()) {
				e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "epoch_statement_missing",
					slog.Uint64("epoch", e.cfg.Keysets.Epoch()), slog.String("error", err.Error()))
			}
			return false, false
		}
		e.keysetError(ctx, classEpoch, err)
		return false, false
	}
	if changed {
		e.cfg.Log.LogAttrs(ctx, slog.LevelInfo, "keyset_adopted",
			slog.String("class", classEpoch), slog.Uint64("epoch", e.cfg.Keysets.Epoch()))
	}
	return true, changed
}

// statementEpoch reads the epoch of a statement envelope with no signature check, for a log decision
// only. It returns 0 when the envelope does not decode.
func statementEpoch(envelope []byte) uint64 {
	body, _, err := record.Signatures(envelope, keyset.EpochPayloadType)
	if err != nil {
		return 0
	}
	var st keyset.Statement
	if record.DecodeStrict(body, &st) != nil {
		return 0
	}
	return st.Epoch
}

// TakeKeysetPin takes the first set of class from its pin file at the start of celld, while the cell
// holds none. The mgmt-keys pin must hold a key of the operation key pin, and the env-roots pin must
// equal the roots of the trust bundle file. A pin never replaces a held set. It returns an error only
// when the store cannot read the key set state, so the caller can try again.
func (e *Executor) TakeKeysetPin(ctx context.Context, class string, envelope []byte) error {
	ks := e.cfg.Keysets
	if ks == nil {
		return nil
	}
	var match func(keyset.Held) error
	switch class {
	case keyset.ClassMgmtKeys:
		match = keyset.MatchOpKeys(e.cfg.Keys)
	case keyset.ClassEnvRoots:
		match = keyset.MatchRoots(e.cfg.PinRoots)
	}
	check := keyset.MatchClass(class, match)
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	changed, err := ks.Pin(kctx, envelope, e.cfg.Env, check)
	if errors.Is(err, keyset.ErrRead) {
		return err
	}
	switch {
	case errors.Is(err, keyset.ErrWrite):
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "key set state write failed; the set stays in memory", slog.String("error", err.Error()))
	case err != nil:
		e.keysetError(ctx, class, err)
		return nil
	}
	if changed {
		v, _ := ks.Current(class)
		e.cfg.Log.LogAttrs(ctx, slog.LevelInfo, "keyset_adopted", slog.String("class", class), slog.String("source", "pin"),
			slog.Uint64("epoch", v.Epoch), slog.Uint64("counter", v.Counter))
	}
	return nil
}

// verifyRoots records that a verified record vouches for the held env-roots set, and writes it.
func (e *Executor) verifyRoots(ctx context.Context) {
	if e.cfg.Bundles == nil {
		return
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	h, err := e.cfg.Keysets.Set(kctx, keyset.ClassEnvRoots)
	if err != nil || h == nil {
		return
	}
	e.bundleMu.Lock()
	e.verifiedRoots = h.PayloadSHA256
	e.bundleMu.Unlock()
	e.syncBundles(ctx)
}

// syncBundles writes the held env-roots set into the trust bundles while a verified record vouched for
// it. It reads each target again, so a bundle that changed outside celld is corrected, and it patches an
// owner whose restart is due. The status acknowledges the set only after this write succeeded.
func (e *Executor) syncBundles(ctx context.Context) {
	if e.cfg.Bundles == nil || e.cfg.Keysets == nil {
		return
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	h, err := e.cfg.Keysets.Set(kctx, keyset.ClassEnvRoots)
	if err != nil || h == nil {
		return
	}
	e.bundleMu.Lock()
	defer e.bundleMu.Unlock()
	if e.verifiedRoots != h.PayloadSHA256 {
		return
	}
	roots, err := keyset.Roots(*h)
	if err != nil {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "trust bundle roots do not decode", slog.String("error", err.Error()))
		return
	}
	if _, err := e.cfg.Bundles.Write(kctx, roots); err != nil {
		e.writtenRoots = ""
		if e.refusedLog.due("keyset/bundle_write", e.cfg.Now()) {
			e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "trust bundle write failed; celld tries again", slog.String("error", err.Error()))
		}
		return
	}
	e.writtenRoots = h.PayloadSHA256
}

// RunBundles keeps the trust bundles equal to the held env-roots set until ctx ends. At the start it
// takes the held set as vouched, because only a set that passed the key set rules is held. Each
// round writes again while the bundles differ or an owner restart is due.
func (e *Executor) RunBundles(ctx context.Context, every time.Duration) {
	if e.cfg.Bundles == nil || e.cfg.Keysets == nil {
		return
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	if h, err := e.cfg.Keysets.Set(kctx, keyset.ClassEnvRoots); err == nil && h != nil {
		e.bundleMu.Lock()
		e.verifiedRoots = h.PayloadSHA256
		e.bundleMu.Unlock()
	}
	cancel()
	e.syncBundles(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.syncBundles(ctx)
		}
	}
}

// bundlesCurrent reports whether the trust bundles hold the held env-roots set, or celld writes none.
func (e *Executor) bundlesCurrent() bool {
	if e.cfg.Bundles == nil || e.cfg.Keysets == nil {
		return true
	}
	held := e.cfg.Keysets.PayloadSHA(keyset.ClassEnvRoots)
	e.bundleMu.Lock()
	defer e.bundleMu.Unlock()
	return held == "" || e.writtenRoots == held
}
