// Command cluster-jwt-server is the SPIRE server half of the cluster_jwt NodeAttestor.
//
// With no arguments it runs as an external SPIRE plugin. SPIRE starts it and speaks gRPC to it
// over go-plugin, and the plugin logs through the SPIRE logger. With the argument "install <dir>"
// it copies its own binary into dir, so that an init container in a distroless image can hand
// the plugin to the SPIRE server container.
//
// With the argument "ban-agents" it runs the ban container that sits next to the SPIRE server. It reads the
// cells that the plugin refuses from the server configuration and bans their agents through the SPIRE
// server API:
//
//	cluster-jwt-server ban-agents [--server-config /run/spire/config/server.conf]
//	  [--socket /run/spire/sockets/api.sock] [--every 10s] [--health 127.0.0.1:8086]
//
// The trust domain comes from the server configuration. The marks file that the configuration names has
// to be readable at the same path in this container. Without it the container does not apply the
// rollback marks of the plugin: after a restore to an older spec it can ban a cell that the plugin
// admits. The deployment mounts the data directory read-only.
//
// With the argument "attest-gate" it runs the gate in front of the SPIRE server. It caps the open and the new
// connections of each source, refuses a connection whose first byte is not a TLS handshake record within a
// time limit, and passes the source address to the server in a PROXY protocol version 2 header:
//
//	cluster-jwt-server attest-gate [--listen 0.0.0.0:8082] [--upstream 127.0.0.1:8081] [--max-conns 256]
//	  [--source-conns 16] [--source-rate 5] [--source-burst 20] [--first-record 5s] [--health 127.0.0.1:8088]
//
// The health endpoint answers 200 while a dial of the upstream works. The argument "attest-gate-probe" asks
// that endpoint and exits 0 or 1, for an exec probe: cluster-jwt-server attest-gate-probe [--health addr].
//
// With the argument "stage" it runs as an init step in each SPIRE server pod. It copies the intermediate key and
// certificate of that server, picked by the ordinal at the end of the pod name, and the root certificate to
// intermediate.key, intermediate.crt and root.crt in the target directory. With --datastore it also writes a pgpass
// file (mode 0600) from the password file of that directory. Without --datastore it removes any pgpass file in the target:
//
//	cluster-jwt-server stage --pod spire-server-1 --upstream dir --to dir [--pod-prefix spire-server] [--datastore dir]
//	  [--db-host h] [--db-port p] [--db-name n] [--db-user u]
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/joshwrightcodes/cell-identity-poc/internal/clusterjwt"
	"github.com/joshwrightcodes/cell-identity-poc/internal/install"
	"github.com/joshwrightcodes/cell-identity-poc/internal/telemetry"
)

const binaryName = "cluster-jwt-server"

// pluginFlushTimeout stays below the 2 s that go-plugin waits for a graceful exit before it kills the plugin.
const pluginFlushTimeout = 1500 * time.Millisecond

func main() {
	if len(os.Args) > 1 && os.Args[1] == banMode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := banAgents(ctx, os.Args[2:], os.Stdout, realBanDeps())
		stop()
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == gateMode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := attestGate(ctx, os.Args[2:], os.Stdout, realGateDeps())
		stop()
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == gateProbeMode {
		os.Exit(gateProbe(context.Background(), os.Args[2:], os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == stageMode {
		os.Exit(stage(os.Args[2:], os.Stdout))
	}
	if len(os.Args) > 1 {
		os.Exit(install.Run(binaryName, os.Args[1:], os.Stdout, os.Executable))
	}
	p := clusterjwt.New()
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" {
		// Stdout carries the go-plugin handshake, so telemetry writes its own log lines to stderr.
		// go-plugin replaces os.Stderr when Serve starts, so the code keeps the real descriptor.
		stderr := os.Stderr
		tel, err := telemetry.Start(context.Background(), binaryName, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "cluster-jwt-server: start telemetry:", err)
			os.Exit(1)
		}
		if err := p.SetMeter(tel.Meter); err != nil {
			fmt.Fprintln(stderr, "cluster-jwt-server:", err)
			os.Exit(1)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), pluginFlushTimeout)
			defer cancel()
			if err := tel.Shutdown(sctx); err != nil {
				fmt.Fprintln(stderr, "cluster-jwt-server: telemetry shutdown:", err)
			}
		}()
	}
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
