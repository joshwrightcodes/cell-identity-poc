package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/attestgate"
	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/telemetry"
)

const (
	gateMode      = "attest-gate"
	gateProbeMode = "attest-gate-probe"
	gateName      = "cluster-jwt-gate"
	gateDialWait  = time.Second
)

// gateDeps holds what a test replaces.
type gateDeps struct {
	telemetry func(ctx context.Context, stdout io.Writer) (*telemetry.T, error)
	run       func(ctx context.Context, cfg attestgate.Config) error
}

func realGateDeps() gateDeps {
	return gateDeps{
		telemetry: func(ctx context.Context, stdout io.Writer) (*telemetry.T, error) {
			return telemetry.Start(ctx, gateName, stdout)
		},
		run: attestgate.Run,
	}
}

type gateConfig struct {
	attestgate.Config
	health string
}

func parseGate(args []string) (gateConfig, error) {
	fs := flag.NewFlagSet(gateMode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c gateConfig
	fs.StringVar(&c.Listen, "listen", "0.0.0.0:8082", "address that the gate listens on")
	fs.StringVar(&c.Upstream, "upstream", "127.0.0.1:8081", "address of the SPIRE server")
	fs.IntVar(&c.MaxConns, "max-conns", 256, "open connections of all sources")
	fs.IntVar(&c.SourceConns, "source-conns", 16, "open connections of one source")
	fs.Float64Var(&c.SourceRate, "source-rate", 5, "new connections each second of one source")
	fs.IntVar(&c.SourceBurst, "source-burst", 20, "burst of new connections of one source")
	fs.DurationVar(&c.FirstRecord, "first-record", 5*time.Second, "time to the first byte of a connection")
	fs.StringVar(&c.health, "health", "127.0.0.1:8088", "address of the health endpoint")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	switch {
	case fs.NArg() != 0:
		return c, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case c.MaxConns < 1 || c.SourceConns < 1 || c.SourceBurst < 1:
		return c, errors.New("--max-conns, --source-conns and --source-burst must be positive")
	case c.SourceRate <= 0 || c.FirstRecord <= 0:
		return c, errors.New("--source-rate and --first-record must be positive")
	}
	return c, nil
}

// attestGate runs the attest gate until ctx ends and returns the exit status. Its health endpoint answers 200
// while a dial of the upstream works.
func attestGate(ctx context.Context, args []string, stdout io.Writer, d gateDeps) int {
	cfg, err := parseGate(args)
	if err != nil {
		cli.Fail(stdout, gateName, err)
		return exitConfig
	}
	tel, err := d.telemetry(ctx, stdout)
	if err != nil {
		cli.Fail(stdout, gateName, err)
		return 1
	}
	defer func() {
		fctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
		defer cancel()
		_ = tel.Shutdown(fctx)
	}()
	ln, err := net.Listen("tcp", cfg.health)
	if err != nil {
		cli.Fail(stdout, gateName, fmt.Errorf("health listener: %w", err))
		return 1
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		dd := net.Dialer{Timeout: gateDialWait}
		c, err := dd.DialContext(r.Context(), "tcp", cfg.Upstream)
		if err != nil {
			http.Error(w, "the upstream does not accept connections", http.StatusServiceUnavailable)
			return
		}
		_ = c.Close()
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	cfg.Log, cfg.Meter = tel.Log, tel.Meter
	if err := d.run(ctx, cfg.Config); err != nil {
		cli.Fail(stdout, gateName, err)
		return 1
	}
	return 0
}

// gateProbe asks the health endpoint of the gate and returns 0 when it answers 200, and 1 otherwise. A pod
// runs it as an exec probe, because the endpoint binds the loopback.
func gateProbe(ctx context.Context, args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet(gateProbeMode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	health := fs.String("health", "127.0.0.1:8088", "address of the health endpoint")
	wait := fs.Duration("timeout", 3*time.Second, "time to wait for the answer")
	if err := fs.Parse(args); err != nil {
		cli.Fail(stdout, gateName, err)
		return exitConfig
	}
	if fs.NArg() != 0 || *wait <= 0 {
		cli.Fail(stdout, gateName, errors.New("unexpected argument or a timeout that is not positive"))
		return exitConfig
	}
	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+*health+"/healthz", nil)
	if err != nil {
		cli.Fail(stdout, gateName, err)
		return exitConfig
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cli.Fail(stdout, gateName, err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cli.Fail(stdout, gateName, fmt.Errorf("health answered %d", resp.StatusCode))
		return 1
	}
	return 0
}
