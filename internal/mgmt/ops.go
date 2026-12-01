package mgmt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const (
	// DefaultOpTTL is the lifetime of an operation when the caller gives none.
	DefaultOpTTL = 10 * time.Minute
	// MaxOpenOps is the most open operations that one environment holds.
	MaxOpenOps = 256
	// OpHistory is the most operations that the state keeps.
	OpHistory = 500
	// opGrace is how long an operation stays served after it expires, so that a cell that is slow
	// to report can still close it.
	opGrace = 60 * time.Second

	// OpAbandoned is the final state of an operation that ended through CloseOp.
	OpAbandoned = "abandoned"
)

// The errors of CloseOp.
var (
	ErrOpUnknown    = errors.New("operation_unknown")
	ErrOpNotExpired = errors.New("operation_not_expired")
	ErrOpFinal      = errors.New("operation_final")
)

// open reports whether the operation has no final result and is not past its grace time.
func (o *OpState) open(now time.Time) bool {
	return o.Final == "" && now.Before(o.ExpiresAt.Add(opGrace))
}

// CreateOp signs an operation for a bound cell and records it. The ID is 128 random bits, and
// KeyEpoch is State.Last.Epoch at the time of signing. A reset or a lost state starts again at
// epoch 1 under a new key and loses every open operation, so a lower epoch never meets a queued
// envelope of the same ID. A zero ttl takes DefaultOpTTL. With serve false the operation is signed
// and recorded but never offered by OpenOps.
func (p *Plane) CreateOp(ctx context.Context, cell, kind string, args json.RawMessage, ttl time.Duration, serve bool) (op.Operation, []byte, error) {
	if err := ctx.Err(); err != nil {
		return op.Operation{}, nil, err
	}
	if ttl == 0 {
		ttl = DefaultOpTTL
	}
	if ttl < op.MinTTL || ttl > op.MaxTTL {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonPayloadInvalid, "ttl")
	}
	if _, ok := p.cellIn(p.snap.Load().st, cell); !ok {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonCellUnknown, "")
	}
	if kind != op.KindDemoAppend {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonPayloadInvalid, "kind_unknown")
	}
	if _, err := op.ParseDemoAppend(args); err != nil {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonPayloadInvalid, "args")
	}
	var (
		o   op.Operation
		env []byte
	)
	err := p.commit(func(t *txn) error {
		if _, ok := p.cellIn(t.st, cell); !ok {
			return refuse(mgmtapi.ReasonCellUnknown, "")
		}
		if t.st.Cells[cell] == nil {
			return refuse(mgmtapi.ReasonNotBound, "")
		}
		var err error
		o, env, err = t.addOp(cell, kind, args, ttl, serve)
		return err
	})
	if err != nil {
		return op.Operation{}, nil, err
	}
	return o, slices.Clone(env), nil
}

// addOp signs an operation for target, records it and marks the state dirty. It refuses at
// MaxOpenOps open operations.
func (t *txn) addOp(target, kind string, args json.RawMessage, ttl time.Duration, serve bool) (op.Operation, []byte, error) {
	if err := t.guard(); err != nil {
		return op.Operation{}, nil, err
	}
	open := 0
	for _, s := range t.st.Ops {
		if s.open(t.now) {
			open++
		}
	}
	if open >= MaxOpenOps {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonRateLimited, "too_many_open_ops")
	}
	id := op.NewID()
	for t.st.Ops[id] != nil {
		id = op.NewID()
	}
	issued := t.now.UTC().Truncate(time.Second)
	o := op.Operation{
		ID: id, Env: t.p.cfg.Intent.Env, Cell: target, Kind: kind, Version: 1, KeyEpoch: t.st.Last.Epoch,
		IssuedAt: issued, ExpiresAt: issued.Add(ttl), Args: slices.Clone(args),
	}
	env, err := op.Sign(o, t.key)
	if err != nil {
		return op.Operation{}, nil, err
	}
	t.st.Ops[id] = &OpState{
		Cell: target, Envelopes: []string{op.EnvelopeSHA256(env)}, Envelope: env, KeyEpoch: o.KeyEpoch,
		IssuedAt: o.IssuedAt, ExpiresAt: o.ExpiresAt, Served: serve,
	}
	t.st.OpOrder = append(t.st.OpOrder, id)
	if !trimOps(t.st, t.now) {
		return op.Operation{}, nil, refuse(mgmtapi.ReasonRateLimited, "too_many_open_ops")
	}
	t.dirty = true
	return o, env, nil
}

// trimOps drops operations until OpHistory remain: the oldest final one first, then the oldest one
// that is no longer open. It never drops an open operation, and reports false when only open
// operations stand in the way.
func trimOps(st *State, now time.Time) bool {
	for len(st.OpOrder) > OpHistory {
		i := slices.IndexFunc(st.OpOrder, func(id string) bool { return st.Ops[id].Final != "" })
		if i < 0 {
			i = slices.IndexFunc(st.OpOrder, func(id string) bool { return !st.Ops[id].open(now) })
		}
		if i < 0 {
			return false
		}
		delete(st.Ops, st.OpOrder[i])
		st.OpOrder = slices.Delete(st.OpOrder, i, i+1)
	}
	return true
}

// OpenOps returns the envelopes of the served operations that have no final result and are not
// past ExpiresAt plus 60 s, and one CellInfo with a fresh nonce for each intent cell. An operation
// past that time gets ExpiredAt. An operation for the control plane is never in Ops: the newest one
// is PlaneBundle, so that it never reaches the queue of the gateway.
func (p *Plane) OpenOps() mgmtapi.OpsBundle {
	now := p.cfg.Now()
	st := p.snap.Load().st
	if slices.ContainsFunc(st.OpOrder, func(id string) bool {
		o := st.Ops[id]
		return o.Final == "" && o.ExpiredAt.IsZero() && !o.open(now)
	}) {
		err := p.commit(func(t *txn) error {
			for _, o := range t.st.Ops {
				if o.Final == "" && o.ExpiredAt.IsZero() && !o.open(t.now) {
					o.ExpiredAt = t.now
					t.dirty = true
				}
			}
			return nil
		})
		if err != nil {
			p.logLimited(context.Background(), slog.LevelError, "expire_ops_failed", "expire_ops_failed", "error", err.Error())
		}
		st = p.snap.Load().st
	}
	cp := p.cfg.Intent.ControlPlaneName()
	b := mgmtapi.OpsBundle{Ops: []json.RawMessage{}, Cells: []mgmtapi.CellInfo{}}
	for _, id := range st.OpOrder {
		o := st.Ops[id]
		if !o.Served || !o.open(now) {
			continue
		}
		if o.Cell == cp {
			b.PlaneBundle = slices.Clone(json.RawMessage(o.Envelope))
			continue
		}
		b.Ops = append(b.Ops, slices.Clone(json.RawMessage(o.Envelope)))
	}
	for _, name := range p.intentNames(st) {
		nonce, exp := p.nonces.Issue(name)
		b.Cells = append(b.Cells, mgmtapi.CellInfo{Name: name, Nonce: nonce, NonceExpiresAt: exp, Bound: st.Cells[name] != nil})
	}
	return b
}

// CloseOp ends an operation that is past ExpiresAt and has no final result with the final state
// abandoned.
func (p *Plane) CloseOp(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.commit(func(t *txn) error {
		o := t.st.Ops[id]
		switch {
		case o == nil:
			return ErrOpUnknown
		case o.Final != "":
			return ErrOpFinal
		case o.open(t.now):
			return ErrOpNotExpired
		}
		o.Final = OpAbandoned
		if o.ExpiredAt.IsZero() {
			o.ExpiredAt = t.now
		}
		t.dirty = true
		return nil
	})
}

// resignOps signs every open operation again under the new key, except a bundle.apply operation
// that is not served: a new key signature over an old version would be input that an applier accepts
// after its mark reset, with the same ID and expiry and
// the key epoch of the new revision. The new digest joins Envelopes, so a result for either
// envelope closes the operation. It runs after t.revise.
func (t *txn) resignOps() error {
	for _, id := range t.st.OpOrder {
		o := t.st.Ops[id]
		if !o.open(t.now) {
			continue
		}
		cur, err := decodeOpUnverified(o.Envelope)
		if err != nil {
			return fmt.Errorf("operation %s: %w", id, err)
		}
		if cur.Kind == op.KindBundleApply && !o.Served {
			continue
		}
		cur.KeyEpoch = t.rev.Epoch
		if cur.Kind == op.KindBundleApply {
			if cur.Args, err = resignAttestation(cur.Args, t.key); err != nil {
				return fmt.Errorf("operation %s: %w", id, err)
			}
		}
		env, err := op.Sign(cur, t.key)
		if err != nil {
			return err
		}
		o.Envelope, o.KeyEpoch = env, cur.KeyEpoch
		if d := op.EnvelopeSHA256(env); !slices.Contains(o.Envelopes, d) {
			o.Envelopes = append(o.Envelopes, d)
		}
	}
	return nil
}

// decodeOpUnverified reads an operation that the plane signed itself, from its own state.
func decodeOpUnverified(envelope []byte) (op.Operation, error) {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return op.Operation{}, err
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return op.Operation{}, err
	}
	var o op.Operation
	return o, json.Unmarshal(body, &o)
}

// OpView is one operation as the admin socket shows it. State is open, expired or final.
type OpView struct {
	ID        string          `json:"id"`
	Cell      string          `json:"cell"`
	Kind      string          `json:"kind,omitempty"`
	State     string          `json:"state"`
	Final     string          `json:"final,omitempty"`
	Served    bool            `json:"served"`
	KeyEpoch  uint64          `json:"keyEpoch"`
	IssuedAt  time.Time       `json:"issuedAt"`
	ExpiresAt time.Time       `json:"expiresAt"`
	ExpiredAt time.Time       `json:"expiredAt,omitzero"`
	ResultAt  time.Time       `json:"resultAt,omitzero"`
	Result    *op.Result      `json:"result,omitempty"`
	Envelopes []string        `json:"envelopes,omitempty"`
	Envelope  json.RawMessage `json:"envelope,omitempty"`
}

// newOpView describes o. The envelopes are left out when withEnvelope is false.
func (p *Plane) newOpView(id string, o *OpState, withEnvelope bool) OpView {
	v := OpView{
		ID: id, Cell: o.Cell, Served: o.Served, KeyEpoch: o.KeyEpoch, IssuedAt: o.IssuedAt, ExpiresAt: o.ExpiresAt,
		ExpiredAt: o.ExpiredAt, ResultAt: o.ResultAt, Result: o.Result, Final: o.Final,
	}
	switch {
	case o.Final != "":
		v.State = "final"
	case o.open(p.cfg.Now()):
		v.State = "open"
	default:
		v.State = "expired"
	}
	if cur, err := decodeOpUnverified(o.Envelope); err == nil {
		v.Kind = cur.Kind
	}
	if withEnvelope {
		v.Envelopes = slices.Clone(o.Envelopes)
		v.Envelope = slices.Clone(json.RawMessage(o.Envelope))
	}
	return v
}

// OpView returns the operation with the ID, with its envelope, or ErrOpUnknown.
func (p *Plane) OpView(id string) (OpView, error) {
	o := p.snap.Load().st.Ops[id]
	if o == nil {
		return OpView{}, ErrOpUnknown
	}
	return p.newOpView(id, o, true), nil
}

// OpViews returns the operations of cell, or every operation when cell is empty, oldest first and
// without envelopes. An unknown cell is an error.
func (p *Plane) OpViews(cell string) ([]OpView, error) {
	st := p.snap.Load().st
	if _, ok := p.cellIn(st, cell); cell != "" && !ok {
		return nil, refuse(mgmtapi.ReasonCellUnknown, "")
	}
	out := []OpView{}
	for _, id := range st.OpOrder {
		if o := st.Ops[id]; cell == "" || o.Cell == cell {
			out = append(out, p.newOpView(id, o, false))
		}
	}
	return out, nil
}
