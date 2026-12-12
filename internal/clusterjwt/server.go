package clusterjwt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	"github.com/joshwrightcodes/cell-identity-poc/internal/lograte"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/revoke"
	envspec "github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// PluginName is the name of the NodeAttestor plugin and the path segment of the agent ID.
const PluginName = "cluster_jwt"

// Reasons that the server adds to the reasons of Validate.
const (
	UnknownCell      Reason = "unknown_cell"
	RateLimited      Reason = "rate_limited"
	TooManyPending   Reason = "too_many_pending"
	ChallengeTimeout Reason = "challenge_timeout"
	Abandoned        Reason = "challenge_abandoned"
	NotConfigured    Reason = "not_configured"
	SourceMissing    Reason = "source_missing"
	SourceBusy       Reason = "source_busy"
	SourceLimited    Reason = "source_limited"
	// Internal marks a failure of the server itself, such as a nonce that cannot be generated.
	Internal Reason = "internal"
)

const (
	attestationsName   = "cluster_jwt.attestations"
	sourcesLimitedName = "cluster_jwt.sources.limited"
	cellUnknown        = "unknown"
	resultAccepted     = "accepted"
	resultRefused      = "refused"
	reasonNone         = "none"
)

const (
	defaultRate           = 2.0
	defaultBurst          = 10
	defaultInflight       = 8
	defaultTimeout        = "30s"
	defaultReload         = "10s"
	maxLoggedSources      = 256
	defaultSourceInflight = 2
	defaultSourceFailures = 10
	defaultSourceRefill   = "6s"
	defaultMaxSources     = 4096
	minReload             = time.Second
	repeatWindow          = 5 * time.Minute
	recordSuffix          = ".dsse.json"
	maxKIDLogLength       = 64
	maxRecordFileLen      = 1 << 20
)

var (
	cellNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	podUIDRE   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// pluginConfig is the HCL configuration of the plugin.
type pluginConfig struct {
	Env              string   `hcl:"env"`
	TrustDomain      string   `hcl:"trust_domain"`
	RecordsDir       string   `hcl:"records_dir"`
	RecordPublicKeys []string `hcl:"record_public_keys"`
	// OperatorPublicKeys pins the keys that sign local revocations: none, one, or two during a rotation.
	OperatorPublicKeys []string `hcl:"operator_public_keys"`
	PerCellRate        float64  `hcl:"per_cell_rate"`
	PerCellBurst       int      `hcl:"per_cell_burst"`
	PerCellInflight    int      `hcl:"per_cell_inflight"`
	ChallengeTimeout   string   `hcl:"challenge_timeout"`
	ReloadInterval     string   `hcl:"reload_interval"`
	MarksFile          string   `hcl:"marks_file"`
	HintConfigMap      string   `hcl:"hint_configmap"`
	HintMinInterval    string   `hcl:"hint_min_interval"`
	PerSourceInflight  int      `hcl:"per_source_inflight"`
	PerSourceFailures  int      `hcl:"per_source_failures"`
	PerSourceRefill    string   `hcl:"per_source_refill"`
	RequireSource      bool     `hcl:"require_source"`
	LimitsFile         string   `hcl:"limits_file"`
	MaxSources         int      `hcl:"max_sources"`
}

var configKeys = map[string]bool{
	"env": true, "trust_domain": true, "records_dir": true, "record_public_keys": true, "operator_public_keys": true,
	"per_cell_rate": true, "per_cell_burst": true, "per_cell_inflight": true, "challenge_timeout": true,
	"reload_interval": true, "marks_file": true, "hint_configmap": true, "hint_min_interval": true,
	"per_source_inflight": true, "per_source_failures": true, "per_source_refill": true, "require_source": true,
	"limits_file": true, "max_sources": true,
}

// state is the immutable result of one Configure call.
type state struct {
	env         string
	trustDomain string
	timeout     time.Duration
	records     map[string]record.Cell
	// spec is the revision of the spec that the load read, or zero when there was none.
	spec envspec.Revision
	// digests holds the digest of the signed payload of each record.
	digests map[string]string
	dir     string
	keys    []ed25519.PublicKey
	// operatorKeys verify the local revocations. With none, the overlay stays empty.
	operatorKeys []ed25519.PublicKey
	// overlay holds the verified local revocations by cell. It only refuses cells that have a record.
	overlay        revoke.Held
	overlayRefused int
	reloadEvery    time.Duration
	marksFile      string
	rate           float64
	burst          int
	maxInflight    int
	limit          *limiter
	gate           *gate
	// sources holds the failure buckets and the in-flight caps of the sources. requireSource refuses an
	// attestation that has no usable source.
	sources       *sourceLimits
	requireSource bool
	// hintCM is the ConfigMap that receives hints, or empty when hints are off.
	hintCM    string
	hintEvery time.Duration
}

// Plugin is the SPIRE server NodeAttestor of type cluster_jwt.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	now    func() time.Time
	log    hclog.Logger
	st     atomic.Pointer[state]
	active atomic.Int64

	// tick and stop drive the reload goroutine. A nil tick means a real ticker. Close ends the
	// goroutine and stops the ticker.
	tick      <-chan time.Time
	stop      <-chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	// tickMu guards ticker and started.
	tickMu  sync.Mutex
	ticker  *time.Ticker
	started bool

	// markMu guards the fields below. They only grow for the process life.
	markMu sync.Mutex
	// marks holds the highest revision that any accepted spec gave each cell.
	marks map[string]envspec.Revision
	// retired holds the cells whose mark came from the retired list of a spec.
	retired  map[string]bool
	specMark envspec.Revision
	// noted holds the refusals that the last load logged, so a repeated refusal is logged once.
	noted map[string]bool
	// marksPath is the file that holds the marks. It is set by the first Configure and stays. The
	// marks are ready after the file is read, or found absent, or when the plugin keeps them in memory.
	marksPath   string
	marksReady  bool
	marksDirty  bool
	marksWarned bool
	// lim limits the log lines that a fault repeats on every tick.
	lim *lograte.Limiter
	// srcLim limits the source_limited lines, so many sources cannot suppress the fault lines of lim.
	srcLim *lograte.Limiter

	// Test seams. They stay nil in production.
	afterResolve func()
	afterLoad    func()
	afterReload  func()
	beforeStore  func()
	afterHint    func()
	// nonce replaces the nonce generator.
	nonce func() (string, error)
	// newHints builds the hint writer for a ConfigMap.
	newHints func(cm string) (HintWriter, error)
	// newConfigMaps builds the client that the default hint writer uses.
	newConfigMaps func() (corev1client.ConfigMapsGetter, error)
	// hintTick replaces the ticker that retries pending hints. hintExit closes when the hint goroutine ends.
	hintTick <-chan time.Time
	hintExit chan struct{}
	// loops counts the running reload goroutines. tickEvery is the interval in effect, in nanoseconds.
	loops     atomic.Int32
	tickEvery atomic.Int64

	// attestations counts each finished Attest call. It stays nil until SetMeter.
	attestations metric.Int64Counter

	// hintCh carries the cells that need a hint to the writing goroutine. hintMu guards hintStarted.
	hintCh      chan string
	hintLim     *lograte.Limiter
	hintMu      sync.Mutex
	hintStarted bool
}

// New returns a plugin that is not configured yet. It reloads the records on a real ticker.
func New() *Plugin {
	p := &Plugin{now: time.Now, log: hclog.NewNullLogger(), done: make(chan struct{})}
	p.lim = lograte.New(repeatWindow, 32, func() time.Time { return p.now() })
	p.srcLim = lograte.New(repeatWindow, maxLoggedSources, func() time.Time { return p.now() })
	p.hintLim = lograte.New(hintLogWindow, 8, func() time.Time { return p.now() })
	p.hintCh = make(chan string, hintQueueSize)
	p.newHints = p.defaultHintWriter
	p.newConfigMaps = inClusterConfigMaps
	p.hintExit = make(chan struct{})
	return p
}

// newWithTicker returns a plugin that reloads the records on each value of tick until stop closes.
func newWithTicker(tick <-chan time.Time, stop <-chan struct{}) *Plugin {
	p := New()
	p.tick, p.stop = tick, stop
	return p
}

// SetLogger receives the logger that SPIRE writes.
func (p *Plugin) SetLogger(l hclog.Logger) { p.log = l }

// SetMeter creates the attestation counter on the meter. Call it before the first attestation.
func (p *Plugin) SetMeter(m metric.Meter) error {
	c, err := m.Int64Counter(attestationsName,
		metric.WithUnit("{attestation}"),
		metric.WithDescription("Attestations that the cluster_jwt plugin finished, by cell, result and reason"))
	if err != nil {
		return fmt.Errorf("attestation counter: %w", err)
	}
	p.attestations = c
	_, err = m.Int64ObservableGauge(sourcesLimitedName,
		metric.WithUnit("{source}"),
		metric.WithDescription("Sources whose failure bucket is empty"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			if st := p.st.Load(); st != nil {
				o.Observe(int64(st.sources.limited()))
			}
			return nil
		}))
	if err != nil {
		return fmt.Errorf("sources gauge: %w", err)
	}
	return nil
}

// outcome is what one Attest call adds to the counter. The cell stays "unknown" until a record matches.
type outcome struct {
	cell   string
	reason Reason
	// src is the source of the attestation, and sources holds its buckets. Both stay zero until the source check passes.
	src     netip.Addr
	sources *sourceLimits
	// ctx is the context of the stream. free marks a refusal that is only a transport error of a
	// cancelled stream, which takes no failure token.
	ctx  context.Context
	free bool
}

// count adds one finished attestation. The cell label holds the name of a loaded record or "unknown".
func (p *Plugin) count(o *outcome, err error) {
	if p.attestations == nil {
		return
	}
	result, reason := resultAccepted, reasonNone
	if err != nil {
		result, reason = resultRefused, string(o.reason)
	}
	cell := o.cell
	if cell == "" {
		cell = cellUnknown
	}
	p.attestations.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("cell", cell),
		attribute.String("result", result),
		attribute.String("reason", reason),
	))
}

// Validate checks a configuration without applying it.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	if _, err := p.build(req.GetHclConfiguration(), req.GetCoreConfiguration().GetTrustDomain(), false, nil); err != nil {
		return &configv1.ValidateResponse{Valid: false, Notes: []string{err.Error()}}, nil
	}
	return &configv1.ValidateResponse{Valid: true}, nil
}

// maxConfigureAttempts bounds the retries of a Configure that a reload overtakes.
const maxConfigureAttempts = 4

// Configure loads the signed cell records and applies the configuration. It stores the state with a
// compare-and-swap from the state that it loaded against, so a reload that swapped in between cannot be
// overwritten with records that the marks have since refused. A Configure that loses retries.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	var st *state
	var loaded int
	var loadErr error
	var replaced *sourceLimits
	var first bool
	for attempt := 1; ; attempt++ {
		old := p.st.Load()
		var err error
		st, err = p.build(req.GetHclConfiguration(), req.GetCoreConfiguration().GetTrustDomain(), true, old)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "cluster_jwt: %v", err)
		}
		if old != nil && old.rate == st.rate && old.burst == st.burst && old.maxInflight == st.maxInflight {
			st.limit, st.gate = old.limit, old.gate
		}
		loaded, loadErr, replaced, first = 0, nil, nil, old == nil
		switch {
		case old != nil && old.sources.cfg == st.sources.cfg:
			st.sources = old.sources
		case old != nil:
			kept := map[netip.Addr]sourceState{}
			for _, b := range old.sources.snapshot() {
				kept[b.IP] = b
			}
			st.sources.seed(kept)
			// Charges that in-flight attestations make on the old instance after this snapshot are lost, and
			// the new gate does not count their slots.
			replaced = old.sources
		case st.sources.cfg.path != "":
			var saved map[netip.Addr]sourceState
			saved, loadErr = loadLimits(st.sources.cfg.path, p.now())
			st.sources.seed(saved)
			loaded = len(saved)
		}
		if p.beforeStore != nil {
			p.beforeStore()
		}
		if p.st.CompareAndSwap(old, st) {
			break
		}
		if attempt == maxConfigureAttempts {
			return nil, status.Error(codes.Aborted, "cluster_jwt: the state changed during every attempt to configure")
		}
	}
	if replaced != nil {
		replaced.close()
	}
	if loadErr != nil {
		p.log.Warn("limits_file_invalid", "file", st.sources.cfg.path, "reason", loadErr.Error())
	}
	if first && st.sources.cfg.path != "" {
		p.log.Info("limits loaded", "sources", loaded)
	}
	p.applyInterval(st.reloadEvery)
	p.startHints(st)
	p.log.Info("configured", "env", st.env, "records", len(st.records), "spec_epoch", st.spec.Epoch, "spec_counter", st.spec.Counter, "overlay", len(st.overlay), "overlay_refused", st.overlayRefused, "reload_interval", st.reloadEvery.String(), "hint_configmap", st.hintCM, "hint_min_interval", st.hintEvery.String())
	return &configv1.ConfigureResponse{}, nil
}

// build parses the configuration and loads the records. Only a build with commit set raises the marks.
// The old state is the base of the load when the directory and the keys stay the same.
func (p *Plugin) build(text, coreTrustDomain string, commit bool, old *state) (*state, error) {
	st, err := p.parse(text, coreTrustDomain)
	if err != nil {
		return nil, err
	}
	var base *state
	if commit && old != nil && old.dir == st.dir && slices.EqualFunc(old.keys, st.keys, func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
		base = old
	}
	snap, err := p.load(st, base, commit)
	if err != nil {
		return nil, err
	}
	st.records, st.digests, st.spec = snap.records, snap.digests, snap.spec
	st.overlay, st.overlayRefused = snap.overlay, snap.overlayRefused
	return st, nil
}

func (p *Plugin) parse(text, coreTrustDomain string) (*state, error) {
	cfg := pluginConfig{PerCellRate: defaultRate, PerCellBurst: defaultBurst, PerCellInflight: defaultInflight, ChallengeTimeout: defaultTimeout, ReloadInterval: defaultReload, HintMinInterval: defaultHintInterval,
		PerSourceInflight: defaultSourceInflight, PerSourceFailures: defaultSourceFailures, PerSourceRefill: defaultSourceRefill,
		RequireSource: true, MaxSources: defaultMaxSources}
	if err := hcl.Decode(&cfg, text); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	var raw map[string]any
	if err := hcl.Decode(&raw, text); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	for k := range raw {
		if !configKeys[k] {
			return nil, fmt.Errorf("unknown setting %q", k)
		}
	}
	if cfg.TrustDomain == "" {
		cfg.TrustDomain = coreTrustDomain
	}
	switch {
	case cfg.Env == "":
		return nil, errors.New("env is required")
	case cfg.TrustDomain == "":
		return nil, errors.New("trust_domain is required")
	case coreTrustDomain != "" && cfg.TrustDomain != coreTrustDomain:
		return nil, errors.New("trust_domain differs from the server trust domain")
	case cfg.RecordsDir == "":
		return nil, errors.New("records_dir is required")
	case cfg.PerCellRate <= 0:
		return nil, errors.New("per_cell_rate must be above zero")
	case cfg.PerCellBurst < 1:
		return nil, errors.New("per_cell_burst must be at least 1")
	case cfg.PerCellInflight < 1:
		return nil, errors.New("per_cell_inflight must be at least 1")
	case cfg.PerSourceInflight < 1:
		return nil, errors.New("per_source_inflight must be at least 1")
	case cfg.PerSourceFailures < 1:
		return nil, errors.New("per_source_failures must be at least 1")
	case cfg.MaxSources < 1:
		return nil, errors.New("max_sources must be at least 1")
	}
	refill, err := time.ParseDuration(cfg.PerSourceRefill)
	if err != nil || refill <= 0 {
		return nil, errors.New("per_source_refill must be a positive duration such as 6s")
	}
	timeout, err := time.ParseDuration(cfg.ChallengeTimeout)
	if err != nil || timeout <= 0 {
		return nil, errors.New("challenge_timeout must be a positive duration such as 30s")
	}
	every, err := time.ParseDuration(cfg.ReloadInterval)
	if err != nil || (every != 0 && every < minReload) {
		return nil, errors.New("reload_interval must be 0s or a duration of at least 1s")
	}
	keys, err := parseKeys(cfg.RecordPublicKeys)
	if err != nil {
		return nil, err
	}
	var opKeys []ed25519.PublicKey
	for i, k := range cfg.OperatorPublicKeys {
		if k == "" || strings.Contains(k, "\n") {
			return nil, fmt.Errorf("operator_public_keys[%d] is empty or holds a line break", i)
		}
	}
	if len(cfg.OperatorPublicKeys) > 0 {
		opKeys, err = revoke.ParseKeys([]byte(strings.Join(cfg.OperatorPublicKeys, "\n")))
		if err != nil {
			return nil, fmt.Errorf("operator_public_keys: %w", err)
		}
	}
	if _, _, err := parseHintConfigMap(cfg.HintConfigMap); err != nil {
		return nil, err
	}
	hintEvery, err := parseHintInterval(cfg.HintMinInterval)
	if err != nil {
		return nil, err
	}
	return &state{
		hintCM: cfg.HintConfigMap, hintEvery: hintEvery,
		env: cfg.Env, trustDomain: cfg.TrustDomain, timeout: timeout,
		dir: cfg.RecordsDir, keys: keys, operatorKeys: opKeys, reloadEvery: every, marksFile: cfg.MarksFile,
		rate: cfg.PerCellRate, burst: cfg.PerCellBurst, maxInflight: cfg.PerCellInflight,
		limit:         newLimiter(cfg.PerCellRate, cfg.PerCellBurst, p.now),
		gate:          newGate(cfg.PerCellInflight),
		requireSource: cfg.RequireSource,
		sources: newSourceLimits(sourceConfig{failures: cfg.PerSourceFailures, refill: refill, inflight: cfg.PerSourceInflight, max: cfg.MaxSources, path: cfg.LimitsFile},
			func() time.Time { return p.now() }, func(msg string, kv ...any) { p.log.Warn(msg, kv...) }),
	}, nil
}

func parseKeys(in []string) ([]ed25519.PublicKey, error) {
	if len(in) == 0 {
		return nil, errors.New("record_public_keys needs at least one key")
	}
	keys := make([]ed25519.PublicKey, 0, len(in))
	for i, s := range in {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("record_public_keys[%d] is not a base64 Ed25519 public key", i)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

// Attest challenges the agent with a fresh nonce and checks the token that answers it.
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	var o outcome
	err := p.attest(stream, &o)
	p.count(&o, err)
	return err
}

func (p *Plugin) attest(stream nodeattestorv1.NodeAttestor_AttestServer, o *outcome) error {
	p.active.Add(1)
	defer p.active.Add(-1)

	st := p.st.Load()
	if st == nil {
		return p.deny(o, "", "", NotConfigured)
	}
	src, ok := sourceFrom(stream.Context())
	switch {
	case !ok && st.requireSource:
		return p.deny(o, "", "", SourceMissing)
	case !ok:
		src = sharedSource
	}
	o.src, o.sources, o.ctx = src, st.sources, stream.Context()
	if !st.sources.allow(src) {
		return p.deny(o, "", "", SourceLimited)
	}
	if !st.sources.acquire(src) {
		return p.deny(o, "", "", SourceBusy)
	}
	defer st.sources.release(src)
	first, err := stream.Recv()
	if err != nil {
		return p.denyTransport(o, "", Malformed)
	}
	var payload Payload
	if err := decodeStrict(first.GetPayload(), &payload); err != nil {
		return p.deny(o, "", "", Malformed)
	}
	rec, ok := st.records[payload.Cell]
	if !ok {
		return p.deny(o, logCell(payload.Cell), "", UnknownCell)
	}
	o.cell = rec.Name
	if rec.Revoked {
		return p.deny(o, rec.Name, "", Revoked, "source", SourceRecord)
	}
	if _, held := st.overlay[rec.Name]; held {
		return p.deny(o, rec.Name, "", Revoked, "source", SourceOverlay)
	}
	if !st.gate.acquire(rec.Name) {
		return p.deny(o, rec.Name, "", TooManyPending)
	}
	defer st.gate.release(rec.Name)

	mint := newNonce
	if p.nonce != nil {
		mint = p.nonce
	}
	nonce, err := mint()
	if err != nil {
		p.log.Error("nonce generation failed", "error", err.Error())
		o.reason = Internal
		return status.Error(codes.Internal, "cluster_jwt: internal")
	}
	if err := stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_Challenge{Challenge: []byte(nonce)}}); err != nil {
		return p.denyTransport(o, rec.Name, Abandoned)
	}
	sent := time.Now()
	reply, reason := recvWithin(stream, st.timeout)
	if reason == Abandoned {
		return p.denyTransport(o, rec.Name, reason)
	}
	if reason != "" {
		return p.deny(o, rec.Name, "", reason)
	}
	// replyMS is the time from the challenge to the reply, which challenge_timeout bounds.
	replyMS := time.Since(sent).Milliseconds()
	var resp Response
	if err := decodeStrict(reply.GetChallengeResponse(), &resp); err != nil {
		return p.deny(o, rec.Name, "", Malformed, "challenge_reply_ms", replyMS)
	}
	kid := tokenKID(resp.Token)
	claims, err := Validate(rec, resp.Token, st.env, nonce, p.now())
	if err != nil {
		reason := ReasonOf(err)
		if reason == UnknownKID {
			p.queueHint(st, rec.Name)
		}
		return p.deny(o, rec.Name, kid, reason, "challenge_reply_ms", replyMS)
	}
	if !podUIDRE.MatchString(claims.PodUID) {
		return p.deny(o, rec.Name, kid, Malformed, "challenge_reply_ms", replyMS)
	}
	if !st.limit.allow(rec.Name) {
		return p.deny(o, rec.Name, kid, RateLimited, "challenge_reply_ms", replyMS)
	}

	id := fmt.Sprintf("spiffe://%s/spire/agent/%s/%s/%s/%s", st.trustDomain, PluginName, rec.Name, claims.PodUID, nonceHash(nonce))
	p.log.Info("attested", "cell", rec.Name, "kid", kid, "namespace", claims.Namespace, "service_account", claims.ServiceAccount,
		"agent_id", id, "challenge_reply_ms", replyMS, "source_ip", src.String())
	err = stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_AgentAttributes{
		AgentAttributes: &nodeattestorv1.AgentAttributes{
			SpiffeId: id,
			SelectorValues: []string{
				"cell:" + rec.Name,
				"ns:" + claims.Namespace,
				"sa:" + claims.Namespace + ":" + claims.ServiceAccount,
			},
			CanReattest: false,
		},
	}})
	if err != nil {
		o.reason = Abandoned
	}
	return err
}

// recvWithin reads the next request, or returns the reason it could not. The reading goroutine ends
// when gRPC cancels the stream after Attest returns.
func recvWithin(stream nodeattestorv1.NodeAttestor_AttestServer, d time.Duration) (*nodeattestorv1.AttestRequest, Reason) {
	type result struct {
		req *nodeattestorv1.AttestRequest
		err error
	}
	ch := make(chan result, 1)
	go func() {
		req, err := stream.Recv()
		ch <- result{req, err}
	}()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, Abandoned
		}
		return r.req, ""
	case <-timer.C:
		return nil, ChallengeTimeout
	case <-stream.Context().Done():
		return nil, Abandoned
	}
}

func newNonce() (string, error) {
	b := make([]byte, NonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// deny logs the refusal with any extra key and value pairs, and returns the gRPC error. It never
// receives the token.
func (p *Plugin) deny(o *outcome, cell, kid string, reason Reason, extra ...any) error {
	o.reason = reason
	kv := append([]any{"reason", string(reason), "cell", cell, "kid", kid}, extra...)
	if o.src.IsValid() {
		kv = append(kv, "source_ip", o.src.String())
	}
	if o.sources != nil && chargesSource(reason) && !o.free {
		o.sources.charge(o.src)
	}
	if reason == SourceLimited {
		_, ok, suppressed, _ := p.srcLim.Allow(o.src.String())
		if !ok {
			return status.Error(codes.PermissionDenied, "cluster_jwt: "+string(reason))
		}
		if suppressed > 0 {
			kv = append(kv, "suppressed", suppressed)
		}
	}
	p.log.Warn("attestation refused", kv...)
	return status.Error(codes.PermissionDenied, "cluster_jwt: "+string(reason))
}

// denyTransport refuses after a failed Recv or Send. It takes no failure token when the stream context
// ended, because the server or the client cancelled the stream. Every refusal of a decoded message goes
// through deny and charges whatever the stream state.
func (p *Plugin) denyTransport(o *outcome, cell string, reason Reason) error {
	o.free = o.ctx.Err() != nil
	return p.deny(o, cell, "", reason)
}

// chargesSource reports whether a refusal takes a failure token of its source. The faults of the server and
// the refusals that happen before or because of a limit take none.
func chargesSource(r Reason) bool {
	switch r {
	case NotConfigured, SourceMissing, SourceLimited, SourceBusy, TooManyPending, RateLimited, Internal:
		return false
	}
	return true
}

func logCell(s string) string {
	if len(s) > maxKIDLogLength {
		return s[:maxKIDLogLength]
	}
	return s
}

// tokenKID returns the key ID from the unverified token header, for logs only.
func tokenKID(token string) string {
	head, _, ok := strings.Cut(token, ".")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ""
	}
	var h struct {
		KID string `json:"kid"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return logCell(h.KID)
}
