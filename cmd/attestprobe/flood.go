package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultFloodWorkers = 16
	defaultFloodMix     = "unknown,hold,badtoken"
	defaultSummaryEvery = 10 * time.Second
	errorBackoff        = 100 * time.Millisecond

	floodUnknown  = "unknown"
	floodHold     = "hold"
	floodBadToken = "badtoken"
)

var floodKinds = []string{floodUnknown, floodHold, floodBadToken}

type floodConfig struct {
	on       bool
	workers  int
	duration time.Duration
	mix      string
}

// errHeld is the result of a held attempt: the worker got the challenge and never answered.
var errHeld = errors.New("held")

// checkModes validates the flags of the flood and repeat modes.
func checkModes(fs *flag.FlagSet, cfg config) error {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !cfg.flood.on {
		for _, n := range []string{"workers", "duration", "mix"} {
			if set[n] {
				return fmt.Errorf("--%s needs --flood", n)
			}
		}
	}
	if cfg.repeat == 0 && set["every"] {
		return errors.New("--every needs --repeat")
	}
	if !cfg.flood.on && cfg.repeat == 0 {
		if set["repeat"] {
			return errors.New("--repeat must be positive")
		}
		return nil
	}
	switch {
	case cfg.flood.on && cfg.repeat != 0:
		return errors.New("--flood and --repeat exclude each other")
	case cfg.target != targetSpire:
		return errors.New("--flood and --repeat need --target spire")
	case cfg.repeat < 0:
		return errors.New("--repeat must be positive")
	case cfg.every < 0:
		return errors.New("--every must not be negative")
	}
	if !cfg.flood.on {
		return nil
	}
	if cfg.flood.workers < 1 {
		return errors.New("--workers must be at least 1")
	}
	if cfg.flood.duration <= 0 {
		return errors.New("--duration must be positive with --flood")
	}
	for _, k := range strings.Split(cfg.flood.mix, ",") {
		if !slices.Contains(floodKinds, k) {
			return fmt.Errorf("--mix must list %s, got %q", strings.Join(floodKinds, ", "), k)
		}
	}
	return nil
}

// floodCounts counts attempts by outcome.
type floodCounts struct {
	mu       sync.Mutex
	outcomes map[string]int
}

func (c *floodCounts) add(outcome string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outcomes[outcome]++
}

func (c *floodCounts) snapshot() (map[string]int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	out := make(map[string]int, len(c.outcomes))
	for k, v := range c.outcomes {
		out[k] = v
		total += v
	}
	return out, total
}

// refusalReason returns the reason of a denied line, for example source_busy, or "denied" when the
// message names none.
func refusalReason(line string) string {
	msg := strings.TrimPrefix(line, "denied:")
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	msg = strings.TrimSpace(msg)
	if msg == "" || strings.ContainsAny(msg, " \t") {
		return "denied"
	}
	return msg
}

// runFlood runs the workers until the duration ends and prints one JSON summary line each 10 s,
// then a last line with "final":true. Worker i runs the kind mix[i mod len(mix)]. No kind sends a
// token of another account: the tokens are of the service account of the probe.
func runFlood(ctx context.Context, cfg config, d deps, w io.Writer) error {
	mint, err := newMint(cfg, d)
	if err != nil {
		return err
	}
	mix := strings.Split(cfg.flood.mix, ",")
	every := d.summaryEvery
	if every <= 0 {
		every = defaultSummaryEvery
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.flood.duration)
	defer cancel()
	counts := &floodCounts{outcomes: map[string]int{}}
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < cfg.flood.workers; i++ {
		kind := mix[i%len(mix)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				outcome := floodAttempt(ctx, cfg, d, mint, kind)
				if outcome == "" {
					continue
				}
				counts.add(outcome)
				if outcome == "error" {
					select {
					case <-time.After(errorBackoff):
					case <-ctx.Done():
					}
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if err := writeSummary(w, counts, start, false); err != nil {
				return err
			}
		case <-done:
			return writeSummary(w, counts, start, true)
		}
	}
}

func writeSummary(w io.Writer, c *floodCounts, start time.Time, final bool) error {
	outcomes, total := c.snapshot()
	rec := map[string]any{"elapsed_s": int(time.Since(start).Seconds()), "attempts": total, "outcomes": outcomes}
	if final {
		rec["final"] = true
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

// floodAttempt makes one attestation of a kind and returns its outcome key. It returns "" for an
// attempt that the end of the duration cut short.
func floodAttempt(ctx context.Context, cfg config, d deps, mint func(context.Context, string) (string, error), kind string) string {
	actx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	cell := cfg.cell
	if kind == floodUnknown {
		cell = unknownCell()
	}
	if kind == floodHold {
		mint = func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", errHeld
		}
	}
	stream, closeConn, err := d.dial(actx, cfg)
	if err != nil {
		return failOutcome(ctx, "error")
	}
	defer closeConn()
	type result struct {
		line string
		err  error
	}
	res := make(chan result, 1)
	go func() {
		line, err := attest(actx, stream, cell, mint)
		res <- result{line, err}
	}()
	var r result
	select {
	case r = <-res:
	case <-ctx.Done():
		closeConn()
		r = <-res
	}
	switch {
	case errors.Is(r.err, errHeld):
		return "held"
	case r.err != nil:
		return failOutcome(ctx, "error")
	case strings.HasPrefix(r.line, "denied:"):
		return "denied:" + refusalReason(r.line)
	default:
		return "issued"
	}
}

func failOutcome(ctx context.Context, outcome string) string {
	if ctx.Err() != nil {
		return ""
	}
	return outcome
}

func unknownCell() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "flood-unknown-" + hex.EncodeToString(b)
}

// skiUnknown stands for the SKI of a chain that holds no intermediate beyond the SPIRE CA.
const skiUnknown = "unknown"

// intermediateSKI returns the subject key ID of the staged intermediate: the highest certificate of
// the chain that is not self-signed. The chain is the leaf, the SPIRE CA of the server, then the
// intermediate that the upstream root signed. It returns skiUnknown when no certificate beyond the
// SPIRE CA is in the chain.
func intermediateSKI(chain [][]byte) (string, error) {
	var top *x509.Certificate
	for i := len(chain) - 1; i >= 2; i-- {
		cert, err := x509.ParseCertificate(chain[i])
		if err != nil {
			return "", fmt.Errorf("parse certificate %d of the chain: %w", i, err)
		}
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			continue
		}
		top = cert
		break
	}
	if top == nil || len(top.SubjectKeyId) == 0 {
		return skiUnknown, nil
	}
	return hex.EncodeToString(top.SubjectKeyId), nil
}

// runRepeat attests cfg.repeat times with a pause of cfg.every and prints one line for each:
// issued:<agent ID> ski:<hex>, denied:<message> or error:<message>. A last line counts them.
func runRepeat(ctx context.Context, cfg config, d deps, w io.Writer) error {
	mint, err := newMint(cfg, d)
	if err != nil {
		return err
	}
	var issued, denied, failed int
	for i := 0; i < cfg.repeat; i++ {
		if i > 0 && cfg.every > 0 {
			select {
			case <-time.After(cfg.every):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		line, err := repeatOnce(ctx, cfg, d, mint)
		switch {
		case err != nil:
			failed++
			line = "error:" + strings.ReplaceAll(err.Error(), "\n", " ")
		case strings.HasPrefix(line, "denied:"):
			denied++
		default:
			issued++
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "repeat attempts:%d issued:%d denied:%d errors:%d\n", cfg.repeat, issued, denied, failed); err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d attestations failed", failed, cfg.repeat)
	}
	return nil
}

func repeatOnce(ctx context.Context, cfg config, d deps, mint func(context.Context, string) (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	stream, closeConn, err := d.dial(ctx, cfg)
	if err != nil {
		return "", fmt.Errorf("open the AttestAgent stream to %s: %w", cfg.server, err)
	}
	defer closeConn()
	line, chain, err := attestChain(ctx, stream, cfg.cell, mint)
	if err != nil || !strings.HasPrefix(line, "issued:") {
		return line, err
	}
	ski, err := intermediateSKI(chain)
	if err != nil {
		return "", err
	}
	return line + " ski:" + ski, nil
}
