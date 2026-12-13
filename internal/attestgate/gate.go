// Package attestgate is a layer 4 gate in front of the SPIRE server. It caps the connections of each
// source before TLS, refuses a connection that does not start as TLS in time, and passes the source
// address to the server in a PROXY protocol version 2 header.
package attestgate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/joshwrightcodes/cell-identity-poc/internal/connlimit"
	"github.com/joshwrightcodes/cell-identity-poc/internal/lograte"
)

// Refusal reasons.
const (
	ReasonSourceConns = "source_conns"
	ReasonSourceRate  = "source_rate"
	ReasonNotTLS      = "not_tls"
	ReasonSlowStart   = "slow_start"
	ReasonUpstream    = "upstream"
)

var refusalReasons = []string{ReasonSourceConns, ReasonSourceRate, ReasonNotTLS, ReasonSlowStart, ReasonUpstream}

const (
	logWindow    = 10 * time.Second
	minBackoff   = 5 * time.Millisecond
	maxBackoff   = time.Second
	tlsHandshake = 0x16
	dialTimeout  = 3 * time.Second
)

// Config holds the settings of the gate. Now supplies the time of the rate buckets, and nil means time.Now.
type Config struct {
	Listen, Upstream string
	MaxConns         int
	SourceConns      int
	SourceRate       float64
	SourceBurst      int
	FirstRecord      time.Duration
	Now              func() time.Time
	Log              *slog.Logger
	Meter            metric.Meter
}

func (c *Config) validate() error {
	switch {
	case c.Listen == "" || c.Upstream == "":
		return errors.New("attestgate: Listen and Upstream are required")
	case c.MaxConns < 1 || c.SourceConns < 1 || c.SourceBurst < 1:
		return errors.New("attestgate: MaxConns, SourceConns and SourceBurst must be positive")
	case c.SourceRate <= 0 || c.FirstRecord <= 0:
		return errors.New("attestgate: SourceRate and FirstRecord must be positive")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if c.Meter == nil {
		c.Meter = noop.NewMeterProvider().Meter("attestgate")
	}
	return nil
}

// Run listens on cfg.Listen and serves until ctx ends. It returns nil after a clean stop.
func Run(ctx context.Context, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("attestgate: listen: %w", err)
	}
	return serve(ctx, ln, cfg)
}

type gate struct {
	cfg      Config
	rates    *rates
	open     metric.Int64UpDownCounter
	refusals metric.Int64Counter
	logLimit *lograte.Limiter
	wg       sync.WaitGroup
}

// refuse counts a refusal and logs it, at most one line for each reason in each window.
func (g *gate) refuse(reason string, src netip.Addr) {
	g.refusals.Add(context.Background(), 1, metric.WithAttributes(attribute.String("reason", reason)))
	if _, ok, suppressed, _ := g.logLimit.Allow(reason); ok {
		g.cfg.Log.Warn("connection refused", "reason", reason, "source", src.String(), "suppressed", suppressed)
	}
}

// serve runs the gate on ln, which it owns.
func serve(ctx context.Context, ln net.Listener, cfg Config) error {
	if err := cfg.validate(); err != nil {
		ln.Close()
		return err
	}
	g := &gate{cfg: cfg, rates: newRates(cfg.SourceRate, cfg.SourceBurst, cfg.Now), logLimit: lograte.New(logWindow, len(refusalReasons), time.Now)}
	var err error
	if g.open, err = cfg.Meter.Int64UpDownCounter("attestgate.connections.open", metric.WithDescription("Connections that the gate holds open")); err != nil {
		ln.Close()
		return err
	}
	if g.refusals, err = cfg.Meter.Int64Counter("attestgate.refusals", metric.WithDescription("Connections that the gate refused, by reason")); err != nil {
		ln.Close()
		return err
	}
	limited := connlimit.ListenPerSourceRefuse(ln, cfg.MaxConns, cfg.SourceConns, 0, 0, nil, func(src netip.Addr) { g.refuse(ReasonSourceConns, src.Unmap()) })
	go func() {
		<-ctx.Done()
		limited.Close()
	}()
	cfg.Log.Info("attest gate started", "listen", ln.Addr().String(), "upstream", cfg.Upstream)
	var backoff time.Duration
	for {
		c, err := limited.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				g.wg.Wait()
				return nil
			}
			backoff = min(max(2*backoff, minBackoff), maxBackoff)
			cfg.Log.Warn("accept failed", "error", err.Error(), "retry_in", backoff.String())
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			continue
		}
		backoff = 0
		g.open.Add(ctx, 1)
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			defer g.open.Add(context.Background(), -1)
			g.handle(ctx, c)
		}()
	}
}

func addrOf(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort()
	}
	if a == nil {
		return netip.AddrPort{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// handle reads the first byte of c, and forwards the connection when it starts as TLS. Its first call on c
// marks the connection as admitted.
func (g *gate) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(g.cfg.FirstRecord)); err != nil {
		return
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	src := addrOf(c.RemoteAddr())
	ip := src.Addr().Unmap()
	if !g.rates.take(ip) {
		g.refuse(ReasonSourceRate, ip)
		return
	}
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			g.refuse(ReasonSlowStart, ip)
		}
		return
	}
	if first[0] != tlsHandshake {
		g.refuse(ReasonNotTLS, ip)
		return
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	d := net.Dialer{Timeout: dialTimeout}
	up, err := d.DialContext(ctx, "tcp", g.cfg.Upstream)
	if err != nil {
		g.refuse(ReasonUpstream, ip)
		return
	}
	defer up.Close()
	defer context.AfterFunc(ctx, func() { up.Close() })()
	var head bytes.Buffer
	if err := WriteProxyV2(&head, src, addrOf(c.LocalAddr())); err != nil {
		g.refuse(ReasonUpstream, ip)
		return
	}
	head.Write(first)
	if _, err := up.Write(head.Bytes()); err != nil {
		g.refuse(ReasonUpstream, ip)
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(up, c); err != nil {
			up.Close()
			return
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, up)
		c.Close()
		up.Close()
	}()
	wg.Wait()
}
