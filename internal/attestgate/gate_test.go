package attestgate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// fakeUpstream is a listener that decodes the PROXY header of each connection and then echoes bytes.
type fakeUpstream struct {
	ln      net.Listener
	headers chan [2]netip.AddrPort
	accepts atomic.Int32
}

func startUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpstream{ln: ln, headers: make(chan [2]netip.AddrPort, 64)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.accepts.Add(1)
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				var hd [2]netip.AddrPort
				if b, err := br.Peek(1); err == nil && b[0] == '\r' {
					src, dst, err := readProxyV2(br)
					if err != nil {
						return
					}
					hd = [2]netip.AddrPort{src, dst}
				}
				u.headers <- hd
				_, _ = io.Copy(c, br)
			}()
		}
	}()
	return u
}

type harness struct {
	addr   string
	reader *metric.ManualReader
}

func startGate(t *testing.T, network, listen, upstream string, mod func(*Config)) *harness {
	t.Helper()
	ln, err := net.Listen(network, listen)
	if err != nil {
		t.Skipf("no %s listener: %v", network, err)
	}
	reader := metric.NewManualReader()
	cfg := Config{
		Upstream: upstream, MaxConns: 64, SourceConns: 16, SourceRate: 1000, SourceBurst: 1000,
		FirstRecord: 2 * time.Second, Meter: metric.NewMeterProvider(metric.WithReader(reader)).Meter("test"),
	}
	cfg.Listen = ln.Addr().String()
	if mod != nil {
		mod(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("serve did not stop")
		}
	})
	return &harness{addr: ln.Addr().String(), reader: reader}
}

// refusals returns the counts of attestgate.refusals by reason, and the value of attestgate.connections.open.
func (h *harness) read(t *testing.T) (map[string]int64, int64) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	refusals, open := map[string]int64{}, int64(0)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					if m.Name == "attestgate.connections.open" {
						open += dp.Value
					}
					if m.Name == "attestgate.refusals" {
						v, _ := dp.Attributes.Value("reason")
						refusals[v.AsString()] += dp.Value
					}
				}
			}
		}
	}
	return refusals, open
}

func (h *harness) waitRefusals(t *testing.T, reason string, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := h.read(t)
		if got[reason] == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("refusals %v, want %s=%d", got, reason, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dial(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// echo sends the TLS first byte and reads it back through the gate and the upstream.
func echo(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte{0x16}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil || b[0] != 0x16 {
		t.Fatalf("echo: %v %x", err, b)
	}
}

// closed reports whether the gate closes c with no data inside the wait.
func closed(c net.Conn, wait time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 1))
	ne, isNet := err.(net.Error)
	return err != nil && !(isNet && ne.Timeout())
}

func TestGateWritesProxyHeader(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ network, listen string }{
		"ipv4": {"tcp4", "127.0.0.1:0"},
		"ipv6": {"tcp6", "[::1]:0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := startUpstream(t)
			h := startGate(t, tc.network, tc.listen, up.ln.Addr().String(), nil)
			c := dial(t, tc.network, h.addr)
			echo(t, c)
			select {
			case hd := <-up.headers:
				if want := netip.MustParseAddrPort(c.LocalAddr().String()); hd[0] != want {
					t.Fatalf("source %v, want %v", hd[0], want)
				}
				if want := netip.MustParseAddrPort(h.addr); hd[1] != want {
					t.Fatalf("destination %v, want %v", hd[1], want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream saw no header")
			}
		})
	}
}

func TestGateForwardsBytesUnchanged(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), nil)
	c := dial(t, "tcp4", h.addr)
	payload := make([]byte, 200_000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	payload[0] = 0x16
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes that return differ from the bytes sent")
	}
}

func TestGateSourceConnsCap(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), func(c *Config) { c.SourceConns = 2 })
	a, b := dial(t, "tcp4", h.addr), dial(t, "tcp4", h.addr)
	echo(t, a)
	echo(t, b)
	over := dial(t, "tcp4", h.addr)
	if !closed(over, 2*time.Second) {
		t.Fatal("a third connection of one source stayed open")
	}
	h.waitRefusals(t, ReasonSourceConns, 1)
	if got := up.accepts.Load(); got != 2 {
		t.Fatalf("upstream accepted %d connections, want 2", got)
	}
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c := dial(t, "tcp4", h.addr)
		if _, err := c.Write([]byte{0x16}); err == nil {
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("a freed slot is not reused")
		}
	}
}

func TestGateSourceRate(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	var mu sync.Mutex
	now := time.Unix(5000, 0)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), func(c *Config) {
		c.SourceRate, c.SourceBurst = 1, 2
		c.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	})
	for range 2 {
		echo(t, dial(t, "tcp4", h.addr))
	}
	over := dial(t, "tcp4", h.addr)
	_, _ = over.Write([]byte{0x16})
	if !closed(over, 2*time.Second) {
		t.Fatal("a connection above the rate stayed open")
	}
	h.waitRefusals(t, ReasonSourceRate, 1)
	if got := up.accepts.Load(); got != 2 {
		t.Fatalf("upstream accepted %d connections, want 2", got)
	}
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	echo(t, dial(t, "tcp4", h.addr))
}

func TestGateNotTLSRefused(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), nil)
	c := dial(t, "tcp4", h.addr)
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if !closed(c, 2*time.Second) {
		t.Fatal("a connection that does not start as TLS stayed open")
	}
	h.waitRefusals(t, ReasonNotTLS, 1)
	if got := up.accepts.Load(); got != 0 {
		t.Fatalf("upstream accepted %d connections, want 0", got)
	}
}

func TestGateSlowStartRefused(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), func(c *Config) { c.FirstRecord = 150 * time.Millisecond })
	c := dial(t, "tcp4", h.addr)
	start := time.Now()
	if !closed(c, 3*time.Second) {
		t.Fatal("a connection with no first byte stayed open")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("the gate waited %v for the first byte", el)
	}
	h.waitRefusals(t, ReasonSlowStart, 1)
	if got := up.accepts.Load(); got != 0 {
		t.Fatalf("upstream accepted %d connections, want 0", got)
	}
}

func TestGateUpstreamDown(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	h := startGate(t, "tcp4", "127.0.0.1:0", dead, nil)
	c := dial(t, "tcp4", h.addr)
	if _, err := c.Write([]byte{0x16}); err != nil {
		t.Fatal(err)
	}
	if !closed(c, 3*time.Second) {
		t.Fatal("a connection stayed open with no upstream")
	}
	h.waitRefusals(t, ReasonUpstream, 1)
}

func TestGateTelemetry(t *testing.T) {
	t.Parallel()
	up := startUpstream(t)
	h := startGate(t, "tcp4", "127.0.0.1:0", up.ln.Addr().String(), func(c *Config) { c.SourceConns = 1 })
	a := dial(t, "tcp4", h.addr)
	echo(t, a)
	if _, open := h.read(t); open != 1 {
		t.Fatalf("open %d, want 1", open)
	}
	nt := dial(t, "tcp4", h.addr)
	if !closed(nt, 2*time.Second) {
		t.Fatal("second connection of the source stayed open")
	}
	h.waitRefusals(t, ReasonSourceConns, 1)
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, open := h.read(t); open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("open connections did not return to 0")
		}
		time.Sleep(10 * time.Millisecond)
	}
	got, _ := h.read(t)
	if len(got) != 1 {
		t.Fatalf("refusals %v", got)
	}
}

func TestGateHasNoBlockInput(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if d.Name.IsExported() && recvExported(d) {
						got = append(got, "func "+d.Name.Name)
					}
				case *ast.GenDecl:
					for _, sp := range d.Specs {
						switch sp := sp.(type) {
						case *ast.TypeSpec:
							if sp.Name.IsExported() {
								got = append(got, "type "+sp.Name.Name)
							}
						case *ast.ValueSpec:
							for _, n := range sp.Names {
								if n.IsExported() {
									got = append(got, "value "+n.Name)
								}
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(got)
	want := []string{
		"func Run", "func WriteProxyV2", "type Config",
		"value ReasonNotTLS", "value ReasonSlowStart", "value ReasonSourceConns", "value ReasonSourceRate", "value ReasonUpstream",
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("exported API %v, want %v", got, want)
	}
	ct := reflect.TypeOf(Config{})
	for i := range ct.NumField() {
		f := ct.Field(i)
		if f.Type.Kind() == reflect.Func && f.Name != "Now" {
			t.Errorf("Config.%s is a function, and Config takes no outcome or block input", f.Name)
		}
	}
}

// recvExported reports whether d is a plain function or a method of an exported type.
func recvExported(d *ast.FuncDecl) bool {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return true
	}
	t := d.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	id, ok := t.(*ast.Ident)
	return ok && id.IsExported()
}
