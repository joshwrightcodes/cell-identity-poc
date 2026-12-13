package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/metric/noop"

	"github.com/joshwrightcodes/cell-identity-poc/internal/attestgate"
	"github.com/joshwrightcodes/cell-identity-poc/internal/telemetry"
)

func gateTestDeps(run func(context.Context, attestgate.Config) error) gateDeps {
	return gateDeps{
		telemetry: func(context.Context, io.Writer) (*telemetry.T, error) {
			return &telemetry.T{
				Log:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
				Meter:    noop.NewMeterProvider().Meter("test"),
				Shutdown: func(context.Context) error { return nil },
			}, nil
		},
		run: run,
	}
}

func TestAttestGateMode(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		c, err := parseGate(nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.Listen != "0.0.0.0:8082" || c.Upstream != "127.0.0.1:8081" || c.MaxConns != 256 || c.SourceConns != 16 ||
			c.SourceRate != 5 || c.SourceBurst != 20 || c.FirstRecord != 5*time.Second || c.health != "127.0.0.1:8088" {
			t.Fatalf("defaults %+v", c)
		}
	})
	t.Run("plan arguments", func(t *testing.T) {
		c, err := parseGate(strings.Fields("--listen 0.0.0.0:8082 --upstream 127.0.0.1:8081 --max-conns 256 --source-conns 16 --source-rate 5 --source-burst 20 --first-record 5s --health 127.0.0.1:8088"))
		if err != nil || c.SourceBurst != 20 || c.FirstRecord != 5*time.Second {
			t.Fatalf("%+v, %v", c, err)
		}
	})
	t.Run("flags reach the gate", func(t *testing.T) {
		var got attestgate.Config
		addr := freeAddr(t)
		d := gateTestDeps(func(_ context.Context, cfg attestgate.Config) error { got = cfg; return nil })
		args := []string{"--listen", "127.0.0.1:9", "--upstream", "127.0.0.1:10", "--max-conns", "7", "--source-conns", "3",
			"--source-rate", "2.5", "--source-burst", "4", "--first-record", "250ms", "--health", addr}
		if code := attestGate(context.Background(), args, io.Discard, d); code != 0 {
			t.Fatalf("code %d", code)
		}
		if got.Listen != "127.0.0.1:9" || got.Upstream != "127.0.0.1:10" || got.MaxConns != 7 || got.SourceConns != 3 ||
			got.SourceRate != 2.5 || got.SourceBurst != 4 || got.FirstRecord != 250*time.Millisecond || got.Log == nil || got.Meter == nil {
			t.Fatalf("config %+v", got)
		}
	})
	t.Run("bad flags", func(t *testing.T) {
		for _, args := range [][]string{
			{"extra"}, {"--nope"}, {"--max-conns", "0"}, {"--source-conns", "0"}, {"--source-rate", "0"},
			{"--source-burst", "0"}, {"--first-record", "0s"},
		} {
			var out bytes.Buffer
			d := gateTestDeps(func(context.Context, attestgate.Config) error { t.Error("gate ran"); return nil })
			if code := attestGate(context.Background(), args, &out, d); code != exitConfig {
				t.Errorf("args %v: code %d, want %d; output %s", args, code, exitConfig, out.String())
			}
		}
	})
}

func TestGateHealth(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	d := gateTestDeps(func(ctx context.Context, _ attestgate.Config) error { <-ctx.Done(); return nil })
	go func() {
		done <- attestGate(ctx, []string{"--upstream", up.Addr().String(), "--health", addr}, io.Discard, d)
	}()
	status := func() int {
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := http.Get("http://" + addr + "/healthz")
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if got := status(); got != http.StatusOK {
		t.Fatalf("status %d with the upstream up, want 200", got)
	}
	up.Close()
	if got := status(); got != http.StatusServiceUnavailable {
		t.Fatalf("status %d with the upstream down, want 503", got)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the gate did not stop")
	}
}

func TestAttestGateProbeMode(t *testing.T) {
	serve := func(code int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(code)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"healthy":       {[]string{"--health", serve(200)}, 0},
		"unhealthy":     {[]string{"--health", serve(503)}, 1},
		"nothing there": {[]string{"--health", freeAddr(t)}, 1},
		"bad flag":      {[]string{"--nope"}, exitConfig},
		"extra":         {[]string{"extra"}, exitConfig},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if got := gateProbe(context.Background(), tc.args, &out); got != tc.want {
				t.Fatalf("code %d, want %d; output %s", got, tc.want, out.String())
			}
		})
	}
}
