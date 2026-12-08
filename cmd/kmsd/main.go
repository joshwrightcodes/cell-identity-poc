// Command kmsd is the key service on the Mac that plays the cloud KMS. It holds the KEK of each cluster in memory only, reads
// each key from standard input at start, and answers wrap and unwrap over mTLS for the node of a bound cluster.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
	"github.com/joshwrightcodes/cell-identity-poc/internal/telemetry"
)

const (
	defaultListen   = "127.0.0.1:17447"
	defaultSocket   = "build/kms/ctl.sock"
	defaultBindings = "build/kms/bindings.json"
	defaultCache    = "build/kms/keys.env"
)

// Hooks that tests replace.
var startTelemetry = telemetry.Start

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Getenv)
	stop()
	os.Exit(code)
}

// execute runs one command and returns the exit code. Every line on stdout is compact JSON.
func execute(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, getenv func(string) string) int {
	return cli.Run(stdout, "kmsd", func(out io.Writer) error {
		return run(ctx, args, stdin, out, stdout, getenv)
	})
}

func run(ctx context.Context, args []string, stdin io.Reader, out, logOut io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New("usage: kmsd serve [--listen <addr>] [--socket <path>] [--bindings <file>] [--cache <file>] | ctl <command> [--socket <path>]")
	}
	switch args[0] {
	case "serve":
		return serve(ctx, args[1:], stdin, logOut, getenv)
	case "ctl":
		return ctl(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func serve(ctx context.Context, args []string, stdin io.Reader, logOut io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", defaultListen, "address of the mTLS listener")
	socket := fs.String("socket", defaultSocket, "control socket")
	bindings := fs.String("bindings", defaultBindings, "bindings file")
	cache := fs.String("cache", defaultCache, "key cache file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("serve takes no argument")
	}
	ring, err := kms.ReadKeysComplete(stdin)
	if err != nil {
		return fmt.Errorf("read the keys from standard input: %w", err)
	}
	defer ring.Zero()

	log := slog.New(slog.NewJSONHandler(logOut, nil))
	var meter metric.Meter
	if getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != "" {
		t, err := startTelemetry(ctx, "kmsd", logOut)
		if err != nil {
			return fmt.Errorf("start telemetry: %w", err)
		}
		log, meter = t.Log, t.Meter
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := t.Shutdown(sctx); err != nil {
				slog.Warn("telemetry shutdown", "error", err)
			}
		}()
	}
	var metrics *kms.Metrics
	if meter != nil {
		if metrics, err = kms.NewMetrics(meter, ring); err != nil {
			return fmt.Errorf("register the instruments: %w", err)
		}
	}
	var secrets kms.Secrets
	if getenv("POC_SECRET_WRITE_CMD") != "" && getenv("POC_SECRET_READ_CMD") != "" {
		secrets = kms.CmdSecrets{ReadCmd: getenv("POC_SECRET_READ_CMD"), WriteCmd: getenv("POC_SECRET_WRITE_CMD")}
	}
	d, err := kms.NewDaemon(kms.Config{
		Listen: *listen, Socket: *socket, BindingsPath: *bindings, CachePath: *cache,
		Item: getenv("POC_KMS_ITEM"), Secrets: secrets, Log: log, Metrics: metrics,
	}, ring)
	if err != nil {
		return err
	}
	st := d.Handle(ctx, kms.CtlRequest{Cmd: "status"})
	log.Info("serving", "socket", *socket, "listen", *listen, "tls_pin", st.TLSPin, "clusters", clusterNames(st.Clusters))
	return d.Run(ctx)
}

func clusterNames(m map[string]kms.ClusterStatus) []string {
	var out []string
	for name := range m {
		out = append(out, name)
	}
	return out
}

// ctl sends one command to the control socket and prints the answer, which holds public data only.
func ctl(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: kmsd ctl status|bind|create-kek|new-kek|create-tls|promote|retire|retire-tls [--socket <path>] [--cluster <name>] [--key-id <id>] [--ca-file <file>] [--clusters <a,b>]")
	}
	req := kms.CtlRequest{Cmd: args[0]}
	fs := flag.NewFlagSet("ctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socket := fs.String("socket", defaultSocket, "control socket")
	fs.StringVar(&req.Cluster, "cluster", "", "cluster name")
	fs.StringVar(&req.KeyID, "key-id", "", "key_id")
	caFile := fs.String("ca-file", "", "CA certificate PEM file of the cluster")
	clusters := fs.String("clusters", "", "cluster names that status reports, separated by commas")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			return fmt.Errorf("read the CA file: %w", err)
		}
		req.CA = string(b)
	}
	if *clusters != "" {
		req.Clusters = strings.Split(*clusters, ",")
	}
	resp, err := kms.Ctl(ctx, *socket, req)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}
