// Command celld is the cell daemon. It binds the cluster issuer of its cell to the management
// plane through the cell gateway, claims signed operations on a stream to the gateway, applies them
// and reports the results. It also watches the SPIFFE Workload API and logs the SPIFFE ID of its
// X.509 SVID once for each new SVID.
//
//	celld --cell <name> --env <env> --gateway <host:port> --gateway-bind <host:port> \
//	  --gateway-id <spiffe id> --trust-bundle <file> --op-key-dir <dir> --ops-namespace <namespace>
//
// With --bundle-mirror, celld also applies signed bundle sets (operation kind bundle.apply): it reads
// them from the mirror at --bundle-mirror, writes them to the store at --bundle-store with the
// token in --bundle-store-token, and waits up to --bundle-health-timeout for health. All three
// address flags go together. --bundle-mirror also needs --approval-state-configmap, because a cell
// applies a set only under the approval rules.
//
// With --approval-state-configmap <namespace>/<name>, celld keeps the approver directory and the floor
// in that ConfigMap. --approvers-pin names the file of the render pin, which seeds the first
// directory. Later directories come from the signed record of the cell.
//
// With --keyset-state-configmap <namespace>/<name>, celld keeps the held key sets and the epoch in that
// ConfigMap. It takes key sets and the epoch statement from the record frame before it verifies the
// record, and it verifies the record under the held mgmt-keys keys. --keysets-pin-dir names the
// directory of the render pins (recovery.json, mgmt-keys.json and env-roots.json), which seed a class
// that celld holds no set of. --trust-bundle-targets lists <namespace>/<configmap>=<deployment>
// entries: celld writes the held env-roots set into each ConfigMap and restarts its Deployment.
//
// The bind loop and the stream run in their own goroutines and never stop the SVID watch. The
// environment names the pod: POD_NAME, POD_UID, POD_NAMESPACE and SERVICE_ACCOUNT. Each *.pub file
// in --op-key-dir holds the standard base64 of one operation public key.
//
// Every log line is compact JSON on stdout, and logs, traces and metrics also go out as OTLP, as
// package internal/telemetry describes. SPIFFE_ENDPOINT_SOCKET names the Workload API socket.
package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approvestore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bind"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/executor"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/ocistore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/satoken"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spireclient"
	"github.com/joshwrightcodes/cell-identity-poc/internal/telemetry"
	"github.com/joshwrightcodes/cell-identity-poc/internal/trustmetrics"
)

const (
	serviceName = "celld"
	// effectGrace is how long an effect may keep running after SIGTERM. It lies inside the 30 s
	// termination grace period of the pod, and leaves time for the telemetry flush.
	effectGrace = 5 * time.Second
	// shutdownTimeout bounds the whole flush. Each provider has its own shorter timeout inside it.
	shutdownTimeout = 15 * time.Second

	defaultBundleHealthTimeout = 5 * time.Minute
	// defaultBundleRefillEvery is how often celld probes the in-cluster bundle store and refills it.
	defaultBundleRefillEvery = time.Minute
	// defaultRootGuardEvery is how often celld checks the root tag against the signed root.
	defaultRootGuardEvery = 10 * time.Second
	// bundleSyncEvery is how often celld writes the trust bundles again while they differ from the
	// held env-roots set or an owner restart is due.
	bundleSyncEvery = 30 * time.Second
	// bundleStateName names the ConfigMap of the bundle state in the operations namespace.
	bundleStateName = "bundle-state"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal, a second signal ends the process at once, also during the flush.
	context.AfterFunc(ctx, stop)
	code := execute(ctx, os.Args[1:], os.Stdout, deps{
		start: startTelemetry, lookupEnv: os.LookupEnv, kubeClient: inClusterClient, dynamicClient: inClusterDynamic, bindRun: bind.Run,
		streamRun: executor.RunStream,
	})
	stop()
	os.Exit(code)
}

type telemetryStarter func(ctx context.Context, stdout io.Writer) (*telemetry.T, error)

// deps holds what execute takes from its environment, so that tests can replace it.
type deps struct {
	start      telemetryStarter
	lookupEnv  func(string) (string, bool)
	kubeClient func() (kubernetes.Interface, error)
	// dynamicClient serves the bundle applier, and runs only when --bundle-mirror is set.
	dynamicClient func() (dynamic.Interface, error)
	bindRun       func(ctx context.Context, cfg bind.Config) error
	streamRun     func(ctx context.Context, cfg executor.StreamConfig) error
	// newApplier builds the bundle applier. Nil takes newBundleApplier.
	newApplier func(options, kubernetes.Interface, dynamic.Interface, *telemetry.T, bundleapply.Approvals) (*bundleapply.Applier, error)
	// seeExecutor, when set, receives the executor configuration before the executor starts.
	seeExecutor func(executor.Config)
	// effectGrace is how long an effect may run after the first signal. Zero takes effectGrace.
	effectGrace time.Duration
}

// options are the settings that the flags and the environment give.
type options struct {
	cell, env, gateway, gatewayBind, trustBundle, opKeyDir, opsNamespace string
	gatewayID                                                            spiffeid.ID
	bundleMirror, bundleStore, bundleStoreToken                          string
	bundleHealthTimeout, bundleRefillEvery                               time.Duration
	bundleRefillSet                                                      bool
	rootGuardEvery                                                       time.Duration
	rootGuardSet                                                         bool
	approversPin                                                         string
	approvalNS, approvalName                                             string
	keysetsPinDir, keysetNS, keysetName                                  string
	bundleTargets                                                        []keyset.BundleTarget
	// keySource, when set, gives the engine the held mgmt-keys keys and the held epoch.
	keySource bundleapply.KeySource
	pod       struct{ name, uid, namespace, serviceAccount string }
}

func parseOptions(args []string, lookupEnv func(string) (string, bool)) (options, error) {
	var o options
	var gatewayID, approvalState, keysetState, bundleTargets string
	fs := flag.NewFlagSet("celld", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.cell, "cell", "", "name of this cell")
	fs.StringVar(&o.env, "env", "", "environment of this cell")
	fs.StringVar(&o.gateway, "gateway", "", "address of the gateway stream listener as <host>:<port>")
	fs.StringVar(&o.gatewayBind, "gateway-bind", "", "address of the gateway bind listener as <host>:<port>")
	fs.StringVar(&gatewayID, "gateway-id", "", "SPIFFE ID of the cell gateway")
	fs.StringVar(&o.trustBundle, "trust-bundle", "", "PEM trust bundle of the environment")
	fs.StringVar(&o.opKeyDir, "op-key-dir", "", "directory with one *.pub file for each operation public key")
	fs.StringVar(&o.opsNamespace, "ops-namespace", "", "namespace of the operation records")
	fs.StringVar(&o.bundleMirror, "bundle-mirror", "", "address of the bundle mirror as <host>:<port>; turns on bundle.apply")
	fs.StringVar(&o.bundleStore, "bundle-store", "", "address of the in-cluster bundle store as <host>:<port>")
	fs.StringVar(&o.bundleStoreToken, "bundle-store-token", "", "file with the projected token for the bundle store")
	fs.DurationVar(&o.bundleHealthTimeout, "bundle-health-timeout", defaultBundleHealthTimeout, "time that a new bundle set has to become healthy")
	fs.DurationVar(&o.bundleRefillEvery, "bundle-refill-every", defaultBundleRefillEvery, "time between probes of the bundle store, which refills it after a loss; 0 turns the probe off")
	fs.DurationVar(&o.rootGuardEvery, "root-guard-every", defaultRootGuardEvery, "time between checks of the root tag, which the guard moves back after a foreign sync; 0 turns the guard off")
	fs.StringVar(&o.approversPin, "approvers-pin", "", "file with the approver directory envelope of the render pin; the file may be absent")
	fs.StringVar(&approvalState, "approval-state-configmap", "", "ConfigMap that holds the approver directory and the floor, as <namespace>/<name>; turns on approver directories")
	fs.StringVar(&o.keysetsPinDir, "keysets-pin-dir", "", "directory with the key set pins recovery.json, mgmt-keys.json and env-roots.json; a file may be absent")
	fs.StringVar(&keysetState, "keyset-state-configmap", "", "ConfigMap that holds the key sets and the epoch, as <namespace>/<name>; turns on key set intake")
	fs.StringVar(&bundleTargets, "trust-bundle-targets", "", "<namespace>/<configmap>=<deployment> entries, separated by commas: the trust bundles that celld writes and the Deployments that it restarts")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	fs.Visit(func(f *flag.Flag) {
		o.bundleRefillSet = o.bundleRefillSet || f.Name == "bundle-refill-every"
		o.rootGuardSet = o.rootGuardSet || f.Name == "root-guard-every"
	})
	if err := checkBundleFlags(o); err != nil {
		return o, err
	}
	if approvalState != "" {
		ns, name, ok := strings.Cut(approvalState, "/")
		if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
			return o, errors.New("--approval-state-configmap must be <namespace>/<name>")
		}
		o.approvalNS, o.approvalName = ns, name
	}
	if o.bundleMirror != "" && o.approvalName == "" {
		return o, errors.New("--bundle-mirror needs --approval-state-configmap")
	}
	if o.approversPin != "" && o.approvalName == "" {
		return o, errors.New("--approvers-pin needs --approval-state-configmap")
	}
	if keysetState != "" {
		ns, name, ok := strings.Cut(keysetState, "/")
		if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
			return o, errors.New("--keyset-state-configmap must be <namespace>/<name>")
		}
		o.keysetNS, o.keysetName = ns, name
	}
	if o.keysetsPinDir != "" && o.keysetName == "" {
		return o, errors.New("--keysets-pin-dir needs --keyset-state-configmap")
	}
	if bundleTargets != "" {
		if o.keysetName == "" {
			return o, errors.New("--trust-bundle-targets needs --keyset-state-configmap")
		}
		targets, err := keyset.ParseTargets(bundleTargets)
		if err != nil {
			return o, fmt.Errorf("--trust-bundle-targets: %w", err)
		}
		o.bundleTargets = targets
	}
	for _, f := range []struct{ name, value string }{
		{"cell", o.cell}, {"env", o.env}, {"gateway", o.gateway}, {"gateway-bind", o.gatewayBind},
		{"gateway-id", gatewayID}, {"trust-bundle", o.trustBundle}, {"op-key-dir", o.opKeyDir},
		{"ops-namespace", o.opsNamespace},
	} {
		if f.value == "" {
			return o, fmt.Errorf("--%s is required", f.name)
		}
	}
	id, err := spiffeid.FromString(gatewayID)
	if err != nil {
		return o, fmt.Errorf("--gateway-id: %w", err)
	}
	o.gatewayID = id
	for _, e := range []struct {
		name string
		dst  *string
	}{
		{satoken.EnvPodName, &o.pod.name}, {satoken.EnvPodUID, &o.pod.uid}, {satoken.EnvPodNamespace, &o.pod.namespace}, {satoken.EnvServiceAccount, &o.pod.serviceAccount},
	} {
		v, ok := lookupEnv(e.name)
		if !ok || v == "" {
			return o, fmt.Errorf("environment variable %s is required", e.name)
		}
		*e.dst = v
	}
	return o, nil
}

// loadOpKeys reads every *.pub file in dir: the standard base64 of one ed25519 public key.
func loadOpKeys(dir string) ([]ed25519.PublicKey, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("--op-key-dir: %w", err)
	}
	var keys []ed25519.PublicKey
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("--op-key-dir: %w", err)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("--op-key-dir: %s is not the base64 of a %d byte key", e.Name(), ed25519.PublicKeySize)
		}
		keys = append(keys, ed25519.PublicKey(key))
	}
	if len(keys) == 0 {
		return nil, errors.New("--op-key-dir: no *.pub file")
	}
	return keys, nil
}

// checkBundleFlags makes sure that the bundle flags are all set or all unset, and that they hold values.
func checkBundleFlags(o options) error {
	if o.bundleMirror == "" {
		if o.bundleStore != "" || o.bundleStoreToken != "" || o.bundleRefillSet || o.rootGuardSet {
			return errors.New("--bundle-store, --bundle-store-token, --bundle-refill-every and --root-guard-every need --bundle-mirror")
		}
		return nil
	}
	if o.bundleStore == "" || o.bundleStoreToken == "" {
		return errors.New("--bundle-mirror needs --bundle-store and --bundle-store-token")
	}
	if o.bundleHealthTimeout <= 0 {
		return errors.New("--bundle-health-timeout must be positive")
	}
	if o.bundleRefillEvery < 0 {
		return errors.New("--bundle-refill-every must not be negative")
	}
	if o.rootGuardEvery < 0 {
		return errors.New("--root-guard-every must not be negative")
	}
	return nil
}

// tokenFromFile returns a function that reads the token in path each time it runs, so that a token
// that the kubelet rotates takes effect at once.
func tokenFromFile(path string) func() (string, error) {
	return func() (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read the bundle store token: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", errors.New("the bundle store token file is empty")
		}
		return tok, nil
	}
}

// bundleKeys returns a function that reads the operation keys in dir again on each call. Bundle
// attestations carry the signature of the management plane key, which also signs operations. A failed
// read is an error, so the engine leaves the operation open and tries it again later.
func bundleKeys(dir string) func() ([]crypto.PublicKey, error) {
	return func() ([]crypto.PublicKey, error) {
		keys, err := loadOpKeys(dir)
		if err != nil {
			return nil, err
		}
		out := make([]crypto.PublicKey, 0, len(keys))
		for _, k := range keys {
			out = append(out, k)
		}
		return out, nil
	}
}

// newBundleApplier builds the applier of bundle.apply: it reads from the mirror, writes to the
// in-cluster store with the projected token, and keeps its state in the operations namespace.
func newBundleApplier(o options, kube kubernetes.Interface, dyn dynamic.Interface, tel *telemetry.T, approvals bundleapply.Approvals) (*bundleapply.Applier, error) {
	cfg, err := bundleConfig(o, kube, dyn, tel, approvals)
	if err != nil {
		return nil, err
	}
	return bundleapply.New(cfg), nil
}

// bundleConfig returns the engine configuration that the flags give. A nil approvals keeps the
// rules of M8.
func bundleConfig(o options, kube kubernetes.Interface, dyn dynamic.Interface, tel *telemetry.T, approvals bundleapply.Approvals) (bundleapply.Config, error) {
	mirror, err := ocistore.New(ocistore.Client{Base: o.bundleMirror})
	if err != nil {
		return bundleapply.Config{}, fmt.Errorf("--bundle-mirror: %w", err)
	}
	store, err := ocistore.New(ocistore.Client{Base: o.bundleStore, Token: tokenFromFile(o.bundleStoreToken), WriteOnly: true})
	if err != nil {
		return bundleapply.Config{}, fmt.Errorf("--bundle-store: %w", err)
	}
	return bundleapply.Config{
		Role: "cell", Env: o.env, Target: o.cell, Holder: o.pod.name,
		Mirror: mirror, Store: store, Dynamic: dyn, Client: kube,
		Policy: bundle.DefaultPolicy(), Keys: bundleKeys(o.opKeyDir), KeySource: o.keySource,
		State:         &bundleapply.ConfigMapStore{Client: kube, Namespace: o.opsNamespace, Name: bundleStateName, MadeBy: "celld"},
		Approvals:     approvals,
		HealthTimeout: o.bundleHealthTimeout,
		Log:           tel.Log, Tracer: tel.Tracer, Meter: tel.Meter,
	}, nil
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

func inClusterClient() (kubernetes.Interface, error) {
	rc, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster configuration: %w", err)
	}
	return kubernetes.NewForConfig(rc)
}

func inClusterDynamic() (dynamic.Interface, error) {
	rc, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster configuration: %w", err)
	}
	return dynamic.NewForConfig(rc)
}

// execute runs celld until ctx ends and returns the exit code. A failure is one JSON error line
// on stdout.
func execute(ctx context.Context, args []string, stdout io.Writer, d deps) int {
	opts, err := parseOptions(args, d.lookupEnv)
	if err != nil {
		cli.Fail(stdout, "celld", err)
		return 1
	}
	keys, err := loadOpKeys(opts.opKeyDir)
	if err != nil {
		cli.Fail(stdout, "celld", err)
		return 1
	}
	kube, err := d.kubeClient()
	if err != nil {
		cli.Fail(stdout, "celld", err)
		return 1
	}
	tel, err := d.start(ctx, stdout)
	if err != nil {
		cli.Fail(stdout, "celld", fmt.Errorf("start telemetry: %w", err))
		return 1
	}
	defer func() {
		// ctx may have ended, so the flush gets a context of its own.
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := tel.Shutdown(ctx); err != nil {
			slog.New(slog.NewJSONHandler(stdout, nil)).Warn("telemetry shutdown", "error", err.Error())
		}
	}()

	attempts, err := tel.Meter.Int64Counter("celld.bind.attempts",
		metric.WithDescription("Bind attempts of celld, by result"))
	if err != nil {
		tel.Log.Error("celld failed", "error", fmt.Sprintf("create counter: %v", err))
		return 1
	}
	w, err := newSVIDWatcher(tel)
	if err != nil {
		tel.Log.Error("celld failed", "error", err.Error())
		return 1
	}
	if err := trustmetrics.Register(tel.Meter, func() []trustmetrics.Chain {
		return trustChains(w, opts)
	}); err != nil {
		tel.Log.Error("celld failed", "error", err.Error())
		return 1
	}
	tokens := satoken.PodTokenFunc(kube.CoreV1(), opts.pod.namespace, opts.pod.serviceAccount, opts.pod.name, opts.pod.uid)
	execCfg := executor.Config{
		Cell: opts.cell, Env: opts.env, Pod: opts.pod.name, PodUID: opts.pod.uid, Namespace: opts.opsNamespace,
		Keys: keys, Client: kube, Log: tel.Log, Meter: tel.Meter,
	}
	var store *approvestore.Store
	if opts.approvalName != "" {
		store = &approvestore.Store{Client: kube, Namespace: opts.approvalNS, Name: opts.approvalName, Env: opts.env, Keys: keys, Log: tel.Log}
		execCfg.Approvals = store
	}
	if opts.keysetName != "" {
		roots, err := loadPEM(opts.trustBundle)
		if err != nil {
			cli.Fail(stdout, "celld", err)
			return 1
		}
		execCfg.PinRoots = roots
		ks := &keyset.Store{Client: kube, Namespace: opts.keysetNS, Name: opts.keysetName, Env: opts.env, Log: tel.Log}
		if store != nil {
			ks.Directory = store
			store.HeldKeys = ks.HeldMgmtKeys
		}
		execCfg.Keysets = ks
		held := &executor.HeldKeys{Store: ks, Pin: keys}
		execCfg.KeySource, opts.keySource = held, held
		if len(opts.bundleTargets) > 0 {
			execCfg.Bundles = &keyset.BundleWriter{Client: kube, Targets: opts.bundleTargets, Log: tel.Log}
		}
	}
	var applier *bundleapply.Applier
	if opts.bundleMirror != "" {
		dyn, err := d.dynamicClient()
		if err != nil {
			tel.Log.Error("celld failed", "error", err.Error())
			return 1
		}
		var approvals bundleapply.Approvals
		if store != nil {
			approvals = store
		}
		build := d.newApplier
		if build == nil {
			build = newBundleApplier
		}
		if applier, err = build(opts, kube, dyn, tel, approvals); err != nil {
			tel.Log.Error("celld failed", "error", err.Error())
			return 1
		}
		execCfg.Bundle = applier
	}
	if d.seeExecutor != nil {
		d.seeExecutor(execCfg)
	}
	exec := executor.New(execCfg)
	if err := takeKeysetPins(ctx, opts.keysetsPinDir, exec, tel.Log); err != nil {
		tel.Log.Error("celld failed", "error", err.Error())
		return 1
	}
	if err := takePin(ctx, opts.approversPin, exec, tel.Log); err != nil {
		tel.Log.Error("celld failed", "error", err.Error())
		return 1
	}
	bundle := bind.FileBundle(opts.trustBundle, opts.gatewayID.TrustDomain())

	bgCtx, stopBackground := context.WithCancel(ctx)
	grace := d.effectGrace
	if grace <= 0 {
		grace = effectGrace
	}
	// An effect that runs at SIGTERM gets a few more seconds to finish and write its record.
	effectCtx, stopEffect := context.WithCancel(context.WithoutCancel(ctx))
	stopGrace := context.AfterFunc(bgCtx, func() { time.AfterFunc(grace, stopEffect) })
	var background sync.WaitGroup
	defer func() {
		stopBackground()
		background.Wait()
		stopGrace()
		stopEffect()
	}()
	if execCfg.Bundles != nil {
		background.Go(func() { exec.RunBundles(bgCtx, bundleSyncEvery) })
	}
	if applier != nil && opts.bundleRefillEvery > 0 {
		background.Go(func() { applier.RunRefill(bgCtx, opts.bundleRefillEvery) })
	}
	if applier != nil && opts.rootGuardEvery > 0 {
		background.Go(func() { applier.RunGuard(bgCtx, opts.rootGuardEvery) })
	}
	background.Add(2)
	go func() {
		defer background.Done()
		cfg := bind.Config{
			Cell: opts.cell, Upstream: opts.gatewayBind, Log: tel.Log,
			TLS:    bind.ClientTLS(bundle, opts.gatewayID),
			Tokens: tokens,
			Tracer: tel.Tracer,
			Observe: func(ctx context.Context, result string) {
				attempts.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
			},
		}
		if err := d.bindRun(bgCtx, cfg); err != nil && bgCtx.Err() == nil {
			tel.Log.Error("bind stopped", "error", err.Error())
		}
	}()
	go func() {
		defer background.Done()
		cfg := executor.StreamConfig{
			Cell: opts.cell, Upstream: opts.gateway, Log: tel.Log, Tracer: tel.Tracer,
			TLS:   executor.StreamTLS(w, bundle, opts.gatewayID),
			Meter: tel.Meter, SVIDUpdates: w.signal, Tokens: tokens, Exec: exec, EffectCtx: effectCtx,
			Status: executor.NewStatus(opts.cell, opts.pod.name, opts.pod.uid, buildVersion(), w.expiry, exec),
		}
		if err := d.streamRun(bgCtx, cfg); err != nil && bgCtx.Err() == nil {
			tel.Log.Error("stream stopped", "error", err.Error())
		}
	}()

	tel.Log.Info("watching the workload api", "socket", os.Getenv("SPIFFE_ENDPOINT_SOCKET"))
	if err := workloadapi.WatchX509Context(ctx, w, spireclient.ClientOptions()...); err != nil && ctx.Err() == nil {
		tel.Log.Error("celld failed", "error", fmt.Sprintf("watch the workload api: %v", err))
		return 1
	}
	tel.Log.Info("stopped")
	return 0
}

const pinTries = 5

// pinWait is the gap between two reads of the approval state at the start.
var pinWait = 2 * time.Second

// takePin gives the directory of the render pin to the executor. A pin file that is absent or empty
// is no pin: the mount is optional, and the render writes it only when mgmtd holds a directory. A
// pin that the cell refuses is counted and logged, and celld starts without it. A state that does
// not decode is logged, each set fails with an error and does not apply, and celld keeps running. A failed read of the approval
// state is tried again, and then ends the start, because a cell that cannot read its state would
// take a pin as its first directory.
func takePin(ctx context.Context, path string, exec *executor.Executor, log *slog.Logger) error {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(strings.TrimSpace(string(raw))) == 0) {
		log.Info("no approvers pin", "path", path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("--approvers-pin: %w", err)
	}
	for i := 1; ; i++ {
		err = exec.TakePin(ctx, []byte(strings.TrimSpace(string(raw))))
		if err == nil {
			return nil
		}
		if i == pinTries {
			return fmt.Errorf("take the approvers pin: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pinWait):
		}
	}
}

// loadPEM reads the certificates of a PEM file.
func loadPEM(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--trust-bundle: %w", err)
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("--trust-bundle: %w", err)
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, errors.New("--trust-bundle: no certificate")
	}
	return out, nil
}

// pinClasses lists the pin files of --keysets-pin-dir in the order that celld takes them: the recovery
// set first, because the others adopt under its quorum.
var pinClasses = []string{keyset.ClassRecovery, keyset.ClassMgmtKeys, keyset.ClassEnvRoots}

// takeKeysetPins gives the key set pins in dir to the executor. A file that is absent or empty is no
// pin for its class. A pin that the cell refuses is counted and logged, and celld starts without it.
// A failed read of the key set state is tried again, and then ends the start.
func takeKeysetPins(ctx context.Context, dir string, exec *executor.Executor, log *slog.Logger) error {
	if dir == "" {
		return nil
	}
	for _, class := range pinClasses {
		path := filepath.Join(dir, class+".json")
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) || (err == nil && len(strings.TrimSpace(string(raw))) == 0) {
			log.Info("no key set pin", "class", class)
			continue
		}
		if err != nil {
			return fmt.Errorf("--keysets-pin-dir: %w", err)
		}
		for i := 1; ; i++ {
			err = exec.TakeKeysetPin(ctx, class, []byte(strings.TrimSpace(string(raw))))
			if err == nil {
				break
			}
			if i == pinTries {
				return fmt.Errorf("take the %s pin: %w", class, err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pinWait):
			}
		}
	}
	return nil
}

// svidWatcher logs each new default X.509 SVID once, as "x509 svid updated", and counts it. The
// Workload API also sends an update when only the bundle changes, so the watcher compares the
// SPIFFE ID and the serial number. After a gap, a watch error or an update without an SVID, the
// watcher logs the next SVID again. A known SVID then logs as "x509 svid held", with no count and
// no span, so the log always shows whether celld holds an SVID now.
type svidWatcher struct {
	tel     *telemetry.T
	counter metric.Int64Counter
	mu      sync.Mutex
	last    string
	gap     bool
	current *x509svid.SVID
	// signal gets one value for each new SVID. A value that nobody has read yet is not repeated.
	signal chan struct{}
	now    func() time.Time
}

func newSVIDWatcher(tel *telemetry.T) (*svidWatcher, error) {
	counter, err := tel.Meter.Int64Counter("celld.svid.updates",
		metric.WithDescription("New X.509 SVIDs that celld received from the Workload API"))
	if err != nil {
		return nil, fmt.Errorf("create counter: %w", err)
	}
	w := &svidWatcher{tel: tel, counter: counter, signal: make(chan struct{}, 1), now: time.Now}
	_, err = tel.Meter.Float64ObservableGauge("celld.svid.remaining",
		metric.WithUnit("s"),
		metric.WithDescription("Seconds until the current X.509 SVID expires, 0 after expiry or while celld holds none"),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			o.Observe(w.remaining())
			return nil
		}))
	if err != nil {
		return nil, fmt.Errorf("create gauge: %w", err)
	}
	_, err = tel.Meter.Float64ObservableGauge("celld.svid.lifetime",
		metric.WithUnit("s"),
		metric.WithDescription("Seconds between NotBefore and NotAfter of the current X.509 SVID, 0 while celld holds none"),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			o.Observe(w.lifetime())
			return nil
		}))
	if err != nil {
		return nil, fmt.Errorf("create gauge: %w", err)
	}
	return w, nil
}

// trustChains returns the chain of the current SVID and the roots of the --trust-bundle file.
func trustChains(w *svidWatcher, opts options) []trustmetrics.Chain {
	return append(w.chain(), trustmetrics.FileChain(opts.gatewayID.TrustDomain().String(), trustmetrics.SourceBundle, opts.trustBundle)...)
}

// lifetime returns the seconds from NotBefore to NotAfter of the current SVID, or 0 while there is none.
func (w *svidWatcher) lifetime() float64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.current == nil {
		return 0
	}
	leaf := w.current.Certificates[0]
	return leaf.NotAfter.Sub(leaf.NotBefore).Seconds()
}

// chain returns the certificate chain of the current SVID, or no chain while there is none.
func (w *svidWatcher) chain() []trustmetrics.Chain {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.current == nil {
		return nil
	}
	return trustmetrics.SVIDChain(w.current.ID.TrustDomain().String(), w.current.Certificates)
}

// remaining returns the seconds until the current SVID expires. It is 0 after expiry and while
// celld holds no SVID, and never negative.
func (w *svidWatcher) remaining() float64 {
	exp := w.expiry()
	if exp.IsZero() {
		return 0
	}
	return max(0, exp.Sub(w.now()).Seconds())
}

func (w *svidWatcher) OnX509ContextUpdate(c *workloadapi.X509Context) {
	// DefaultSVID panics on an empty list.
	var svid *x509svid.SVID
	if c != nil && len(c.SVIDs) > 0 {
		svid = c.DefaultSVID()
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if svid == nil || len(svid.Certificates) == 0 {
		w.gap = true
		w.tel.Log.Warn("workload api update without an svid")
		return
	}
	w.current = svid
	leaf := svid.Certificates[0]
	id := svid.ID.String()
	key := id + "/" + leaf.SerialNumber.String()
	attrs := []any{"spiffe_id", id, "serial", leaf.SerialNumber.Text(16), "not_after", leaf.NotAfter.UTC().Format(time.RFC3339)}
	switch {
	case key == w.last && !w.gap:
		return
	case key == w.last:
		w.gap = false
		w.tel.Log.Info("x509 svid held", attrs...)
		return
	}
	w.last, w.gap = key, false
	select {
	case w.signal <- struct{}{}:
	default:
	}

	ctx, span := w.tel.Tracer.Start(context.Background(), "x509 svid update",
		trace.WithAttributes(attribute.String("spiffe.id", id)))
	defer span.End()
	w.counter.Add(ctx, 1, metric.WithAttributes(attribute.String("spiffe.id", id)))
	w.tel.Log.InfoContext(ctx, "x509 svid updated", attrs...)
}

// GetX509SVID returns the current SVID, and an error while the Workload API has sent none.
func (w *svidWatcher) GetX509SVID() (*x509svid.SVID, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.current == nil {
		return nil, errors.New("the Workload API has sent no SVID")
	}
	return w.current, nil
}

// expiry returns the NotAfter time of the current SVID, or the zero time when there is none.
func (w *svidWatcher) expiry() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.current == nil {
		return time.Time{}
	}
	return w.current.Certificates[0].NotAfter
}

// OnX509ContextWatchError logs the error and marks a gap, so the next SVID logs again.
func (w *svidWatcher) OnX509ContextWatchError(err error) {
	if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return
	}
	w.mu.Lock()
	w.gap = true
	w.mu.Unlock()
	w.tel.Log.Warn("workload api watch failed", "error", err.Error())
}

func startTelemetry(ctx context.Context, stdout io.Writer) (*telemetry.T, error) {
	return telemetry.Start(ctx, serviceName, stdout)
}
